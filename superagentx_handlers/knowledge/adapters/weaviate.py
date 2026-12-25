"""Weaviate adapter (client v4, gRPC + HTTP): one collection per tenant collection with a self-provided
vector, BM25 keyword search and Weaviate's own hybrid fusion (relativeScore with alpha for weighted;
ranked for rrf when rrf_k is 60, the k Weaviate uses; any other rrf_k is fused in Python).

Weaviate has no per-query ef: `hnsw_ef` is applied to the collection's index config (collection-wide)
the first time a query asks for a value different from the current one.
"""
from urllib.parse import urlparse

from ..stores import (BaseKnowledgeStore, METADATA_KEYS, check_name, distance_to_score, fuse, lazy_import,
                      normalise_rrf, passage_from_meta)

WEAVIATE_RRF_K = 60
RETURN_PROPS = ["text", "accountId", "sourceId", "chunkId", "title", "page", "heading", "tags"]


def class_name(collection: str) -> str:
    name = check_name(collection).replace("-", "_")
    return name[0].upper() + name[1:]


class WeaviateKnowledgeStore(BaseKnowledgeStore):
    store_type = "weaviate"
    extra = "weaviate"
    DISTANCES = {"cosine": "COSINE", "dot": "DOT", "l2-squared": "L2_SQUARED", "hamming": "HAMMING",
                 "manhattan": "MANHATTAN"}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._connected = self._client is not None
        self._ef_applied: dict[str, int] = {}

    async def _get_client(self):
        if self._client is None:
            weaviate = lazy_import("weaviate", self.extra)
            from weaviate.classes.init import AdditionalConfig, Auth, Timeout
            url = urlparse(self.conn("url", "http://localhost:8080"))
            secure = url.scheme == "https"
            timeout = int(self.conn("timeout", 30))
            api_key = self.conn("api_key")
            self._client = weaviate.use_async_with_custom(
                http_host=url.hostname or "localhost", http_port=url.port or (443 if secure else 80),
                http_secure=secure, grpc_host=url.hostname or "localhost",
                grpc_port=int(self.conn("grpc_port", 50051)), grpc_secure=secure,
                auth_credentials=Auth.api_key(api_key) if api_key else None,
                additional_config=AdditionalConfig(timeout=Timeout(init=timeout, query=timeout, insert=timeout)),
            )
        if not self._connected:
            await self._client.connect()
            self._connected = True
        return self._client

    async def close(self):
        if self._client is not None and self._connected:
            await self._client.close()
            self._connected = False

    async def ping(self):
        client = await self._get_client()
        if not await client.is_ready():
            raise ConnectionError("Weaviate is not ready.")

    def _vector_index(self):
        from weaviate.classes.config import Configure, VectorDistances
        distance = getattr(VectorDistances, self.DISTANCES[self.idx("metric", "cosine")])
        quant = self.idx("quantization", "none")
        q = Configure.VectorIndex.Quantizer
        quantizer = {"pq": q.pq, "bq": q.bq, "sq": q.sq}.get(quant)
        index_type = self.idx("index_type", "hnsw")
        hnsw_kwargs = dict(distance_metric=distance, max_connections=int(self.idx("hnsw_m", 32)),
                           ef_construction=int(self.idx("hnsw_ef_construction", 128)))
        if index_type == "flat":
            if quant not in ("none", "bq"):
                raise ValueError("Weaviate flat indexes support only binary quantization (bq).")
            return Configure.VectorIndex.flat(distance_metric=distance, quantizer=q.bq() if quant == "bq" else None)
        if index_type == "dynamic":
            return Configure.VectorIndex.dynamic(
                distance_metric=distance,
                hnsw=Configure.VectorIndex.hnsw(**hnsw_kwargs, quantizer=quantizer() if quantizer else None),
                flat=Configure.VectorIndex.flat(distance_metric=distance))
        return Configure.VectorIndex.hnsw(**hnsw_kwargs, quantizer=quantizer() if quantizer else None)

    async def ensure_index(self, *, collection, dimension, index):
        self._use_index(index)
        from weaviate.classes.config import Configure, DataType, Property, Tokenization
        client = await self._get_client()
        name = class_name(collection)
        if await client.collections.exists(name):
            return
        field = Tokenization.FIELD
        await client.collections.create(
            name,
            properties=[
                Property(name="text", data_type=DataType.TEXT),
                Property(name="accountId", data_type=DataType.TEXT, tokenization=field),
                Property(name="knowledgeBaseId", data_type=DataType.TEXT, tokenization=field),
                Property(name="sourceId", data_type=DataType.TEXT, tokenization=field),
                Property(name="chunkId", data_type=DataType.TEXT, tokenization=field),
                Property(name="title", data_type=DataType.TEXT, tokenization=field),
                Property(name="heading", data_type=DataType.TEXT, tokenization=field, index_searchable=False),
                Property(name="page", data_type=DataType.INT),
                Property(name="tags", data_type=DataType.TEXT_ARRAY, tokenization=field),
            ],
            vector_config=Configure.Vectors.self_provided(vector_index_config=self._vector_index()),
            replication_config=Configure.replication(factor=int(self.idx("replicas", 1))),
        )

    async def upsert(self, *, collection, chunks, vectors):
        from weaviate.classes.data import DataObject
        from weaviate.util import generate_uuid5
        client = await self._get_client()
        col = client.collections.get(class_name(collection))
        objects = []
        for chunk, vec in zip(chunks, vectors):
            props = {k: chunk.metadata.get(k) for k in METADATA_KEYS if chunk.metadata.get(k) is not None}
            props.update(chunkId=chunk.chunk_id, text=chunk.text)
            objects.append(DataObject(properties=props, vector=list(vec),
                                      uuid=generate_uuid5(f"{collection}/{chunk.chunk_id}")))
        for start in range(0, len(objects), 200):
            res = await col.data.insert_many(objects[start:start + 200])
            if getattr(res, "has_errors", False):
                raise RuntimeError("Weaviate rejected some chunks.")
        return len(objects)

    @staticmethod
    def _filter(tenant, flt):
        from weaviate.classes.query import Filter
        f = (Filter.by_property("accountId").equal(tenant.account_id)
             & Filter.by_property("sourceId").contains_any(list(tenant.source_ids)))
        if flt.titles:
            f = f & Filter.by_property("title").contains_any(list(flt.titles))
        if flt.tags:
            f = f & Filter.by_property("tags").contains_any(list(flt.tags))
        return f

    async def delete_source(self, *, collection, account_id, source_id):
        from weaviate.classes.query import Filter
        client = await self._get_client()
        name = class_name(collection)
        if not await client.collections.exists(name):
            return 0
        where = Filter.by_property("accountId").equal(account_id) & Filter.by_property("sourceId").equal(source_id)
        res = await client.collections.get(name).data.delete_many(where=where)
        return int(getattr(res, "successful", 0) or 0)

    async def _collection(self, collection, params):
        client = await self._get_client()
        name = class_name(collection)
        if not await client.collections.exists(name):
            return None
        col = client.collections.get(name)
        ef = params.get("hnsw_ef")
        if ef is not None and self.idx("index_type", "hnsw") == "hnsw" and self._ef_applied.get(name) != int(ef):
            from weaviate.classes.config import Reconfigure
            await col.config.update(vector_config=Reconfigure.Vectors.update(
                name="default", vector_index_config=Reconfigure.VectorIndex.hnsw(ef=int(ef))))
            self._ef_applied[name] = int(ef)
        return col

    def _passages(self, objects, score_fn, with_vectors):
        out = []
        for obj in objects:
            props = obj.properties or {}
            vec = None
            if with_vectors and obj.vector:
                vec = obj.vector.get("default") if isinstance(obj.vector, dict) else obj.vector
            out.append(passage_from_meta(props, text=props.get("text") or "", score=score_fn(obj.metadata),
                                         chunk_id=str(obj.uuid), vector=vec))
        return out

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors):
        from weaviate.classes.query import MetadataQuery
        col = await self._collection(collection, params)
        if col is None:
            return []
        res = await col.query.near_vector(near_vector=list(vector), limit=n, filters=self._filter(tenant, flt),
                                          return_metadata=MetadataQuery(distance=True),
                                          return_properties=RETURN_PROPS, include_vector=with_vectors)
        metric = self.idx("metric", "cosine")
        return self._passages(res.objects, lambda md: distance_to_score(md.distance or 0.0, metric), with_vectors)

    async def _keyword(self, collection, text, n, tenant, params, flt, with_vectors):
        from weaviate.classes.query import MetadataQuery
        col = await self._collection(collection, params)
        if col is None:
            return []
        res = await col.query.bm25(query=text, limit=n, filters=self._filter(tenant, flt),
                                   return_metadata=MetadataQuery(score=True),
                                   return_properties=RETURN_PROPS, include_vector=with_vectors)
        return self._passages(res.objects, lambda md: float(md.score or 0.0), with_vectors)

    async def _hybrid(self, collection, vector, text, n, tenant, params, flt, search, with_vectors):
        from weaviate.classes.query import HybridFusion, MetadataQuery
        weighted = search["fusion"] == "weighted"
        if not weighted and int(search["rrf_k"]) != WEAVIATE_RRF_K:
            vec = await self._vector(collection, vector, n, tenant, params, flt, with_vectors)
            kw = await self._keyword(collection, text, n, tenant, params, flt, with_vectors)
            return fuse(vec, kw, fusion="rrf", rrf_k=search["rrf_k"])
        col = await self._collection(collection, params)
        if col is None:
            return []
        res = await col.query.hybrid(
            query=text, vector=list(vector), alpha=float(search["hybrid_alpha"]) if weighted else 0.5,
            fusion_type=HybridFusion.RELATIVE_SCORE if weighted else HybridFusion.RANKED,
            limit=n, filters=self._filter(tenant, flt), return_metadata=MetadataQuery(score=True),
            return_properties=RETURN_PROPS, include_vector=with_vectors)
        if weighted:
            return self._passages(res.objects, lambda md: float(md.score or 0.0), with_vectors)
        # Ranked fusion weighs each list by alpha (0.5 here), so its maximum is 1 / (k + 1).
        return self._passages(res.objects, lambda md: normalise_rrf(md.score or 0.0, WEAVIATE_RRF_K, lists=1),
                              with_vectors)
