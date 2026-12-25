"""Qdrant adapter: named dense vector "dense" plus, with `sparse_bm25`, a sparse vector "bm25" whose
IDF Qdrant applies server-side (Modifier.IDF). Hybrid with rrf uses Qdrant's own fusion
(prefetch both, RrfQuery with k = rrf_k); weighted fusion is done in Python.
"""
import uuid

from ..stores import (BaseKnowledgeStore, METADATA_KEYS, check_name, distance_to_score, fuse,
                      lazy_import, normalise_rrf, passage_from_meta)
from . import sparse

POINT_NAMESPACE = uuid.UUID("6f1c2b4e-8d0a-4d1e-9a51-2c4b7e9f0a11")


class QdrantKnowledgeStore(BaseKnowledgeStore):
    store_type = "qdrant"
    extra = "qdrant"
    DISTANCES = {"cosine": "COSINE", "dot": "DOT", "l2": "EUCLID"}

    def _models(self):
        return lazy_import("qdrant_client.models", self.extra)

    def _get_client(self):
        if self._client is None:
            qdrant_client = lazy_import("qdrant_client", self.extra)
            self._client = qdrant_client.AsyncQdrantClient(
                url=self.conn("url", "http://localhost:6333"),
                api_key=self.conn("api_key"),
                prefer_grpc=bool(self.conn("prefer_grpc", False)),
                grpc_port=int(self.conn("grpc_port", 6334)),
                timeout=int(self.conn("timeout", 30)),
            )
        return self._client

    async def ping(self):
        await self._get_client().get_collections()

    def _quantization(self, m):
        kind = self.idx("quantization", "none")
        if kind == "scalar":
            return m.ScalarQuantization(scalar=m.ScalarQuantizationConfig(type=m.ScalarType.INT8, always_ram=True))
        if kind == "product":
            return m.ProductQuantization(product=m.ProductQuantizationConfig(compression=m.CompressionRatio.X16,
                                                                             always_ram=True))
        if kind == "binary":
            return m.BinaryQuantization(binary=m.BinaryQuantizationConfig(always_ram=True))
        return None

    async def ensure_index(self, *, collection, dimension, index):
        check_name(collection)
        self._use_index(index)
        m = self._models()
        client = self._get_client()
        if await client.collection_exists(collection_name=collection):
            return
        dense = m.VectorParams(
            size=int(dimension),
            distance=getattr(m.Distance, self.DISTANCES[self.idx("metric", "cosine")]),
            hnsw_config=m.HnswConfigDiff(m=int(self.idx("hnsw_m", 16)),
                                         ef_construct=int(self.idx("hnsw_ef_construction", 100))),
            quantization_config=self._quantization(m),
            on_disk=bool(self.idx("on_disk", False)),
        )
        sparse_cfg = {"bm25": m.SparseVectorParams(modifier=m.Modifier.IDF)} if self.idx("sparse_bm25", True) else None
        await client.create_collection(
            collection_name=collection,
            vectors_config={"dense": dense},
            sparse_vectors_config=sparse_cfg,
            shard_number=int(self.idx("shard_number", 1)),
            replication_factor=int(self.idx("replication_factor", 1)),
        )
        await client.create_payload_index(
            collection_name=collection, field_name="accountId",
            field_schema=m.KeywordIndexParams(type=m.KeywordIndexType.KEYWORD, is_tenant=True))
        for name in ("sourceId", "title", "tags"):
            await client.create_payload_index(collection_name=collection, field_name=name,
                                              field_schema=m.PayloadSchemaType.KEYWORD)

    async def upsert(self, *, collection, chunks, vectors):
        check_name(collection)
        m = self._models()
        use_sparse = bool(self.idx("sparse_bm25", True))
        points = []
        for chunk, vec in zip(chunks, vectors):
            vector = {"dense": list(vec)}
            if use_sparse:
                indices, values = sparse.document_vector(chunk.text)
                if indices:
                    vector["bm25"] = m.SparseVector(indices=indices, values=values)
            payload = {k: chunk.metadata.get(k) for k in METADATA_KEYS}
            payload.update(chunkId=chunk.chunk_id, text=chunk.text)
            points.append(m.PointStruct(id=str(uuid.uuid5(POINT_NAMESPACE, f"{collection}/{chunk.chunk_id}")),
                                        vector=vector, payload=payload))
        for start in range(0, len(points), 256):
            await self._get_client().upsert(collection_name=collection, points=points[start:start + 256], wait=True)
        return len(points)

    def _filter(self, m, tenant, flt):
        must = [m.FieldCondition(key="accountId", match=m.MatchValue(value=tenant.account_id)),
                m.FieldCondition(key="sourceId", match=m.MatchAny(any=list(tenant.source_ids)))]
        if flt.titles:
            must.append(m.FieldCondition(key="title", match=m.MatchAny(any=list(flt.titles))))
        if flt.tags:
            must.append(m.FieldCondition(key="tags", match=m.MatchAny(any=list(flt.tags))))
        return m.Filter(must=must)

    async def delete_source(self, *, collection, account_id, source_id):
        m = self._models()
        client = self._get_client()
        if not await client.collection_exists(collection_name=check_name(collection)):
            return 0
        flt = m.Filter(must=[m.FieldCondition(key="accountId", match=m.MatchValue(value=account_id)),
                             m.FieldCondition(key="sourceId", match=m.MatchValue(value=source_id))])
        count = (await client.count(collection_name=collection, count_filter=flt, exact=True)).count
        if count:
            await client.delete(collection_name=collection, points_selector=m.FilterSelector(filter=flt), wait=True)
        return int(count)

    def _search_params(self, m, params):
        return m.SearchParams(
            hnsw_ef=int(self.param(params, "hnsw_ef")),
            exact=bool(self.param(params, "exact")),
            quantization=m.QuantizationSearchParams(rescore=bool(self.param(params, "quantization_rescore"))),
        )

    async def _points(self, collection, **kwargs):
        client = self._get_client()
        if not await client.collection_exists(collection_name=collection):
            return []
        res = await client.query_points(collection_name=collection, with_payload=True, **kwargs)
        return list(getattr(res, "points", res) or [])

    def _passages(self, points, score_fn, with_vectors):
        out = []
        for pt in points:
            payload = pt.payload or {}
            vec = None
            if with_vectors and pt.vector is not None:
                vec = pt.vector.get("dense") if isinstance(pt.vector, dict) else pt.vector
            out.append(passage_from_meta(payload, text=payload.get("text") or "", score=score_fn(pt.score),
                                         chunk_id=str(pt.id), vector=vec))
        return out

    def _vector_score(self, raw):
        metric = self.idx("metric", "cosine")
        return distance_to_score(raw, "l2") if metric == "l2" else float(raw)

    def _need_sparse(self):
        if not self.idx("sparse_bm25", True):
            raise ValueError("Qdrant keyword and hybrid search need 'sparse_bm25' enabled on the index.")

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors):
        m = self._models()
        points = await self._points(collection, query=list(vector), using="dense", limit=n,
                                    query_filter=self._filter(m, tenant, flt),
                                    search_params=self._search_params(m, params),
                                    with_vectors=["dense"] if with_vectors else False)
        return self._passages(points, self._vector_score, with_vectors)

    async def _keyword(self, collection, text, n, tenant, params, flt, with_vectors):
        self._need_sparse()
        m = self._models()
        indices, values = sparse.query_vector(text)
        if not indices:
            return []
        points = await self._points(collection, query=m.SparseVector(indices=indices, values=values), using="bm25",
                                    limit=n, query_filter=self._filter(m, tenant, flt),
                                    with_vectors=["dense"] if with_vectors else False)
        return self._passages(points, float, with_vectors)

    async def _hybrid(self, collection, vector, text, n, tenant, params, flt, search, with_vectors):
        self._need_sparse()
        if search["fusion"] != "rrf":
            vec = await self._vector(collection, vector, n, tenant, params, flt, with_vectors)
            kw = await self._keyword(collection, text, n, tenant, params, flt, with_vectors)
            return fuse(vec, kw, fusion="weighted", hybrid_alpha=search["hybrid_alpha"])
        m = self._models()
        qfilter = self._filter(m, tenant, flt)
        indices, values = sparse.query_vector(text)
        prefetch = [m.Prefetch(query=list(vector), using="dense", filter=qfilter, limit=n,
                               params=self._search_params(m, params))]
        if indices:
            prefetch.append(m.Prefetch(query=m.SparseVector(indices=indices, values=values), using="bm25",
                                       filter=qfilter, limit=n))
        rrf_k = int(search["rrf_k"])
        points = await self._points(collection, prefetch=prefetch, query=m.RrfQuery(rrf=m.Rrf(k=rrf_k)),
                                    query_filter=qfilter, limit=n,
                                    with_vectors=["dense"] if with_vectors else False)
        return self._passages(points, lambda s: normalise_rrf(s, rrf_k), with_vectors)
