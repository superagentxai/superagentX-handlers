"""Milvus adapter (2.5+): one collection per tenant collection with a dense vector field and, with
`bm25`, Milvus's built-in BM25 function (server-side analyzer) filling a sparse field. Hybrid uses
Milvus's own `hybrid_search` with RRFRanker(rrf_k) or WeightedRanker(alpha, 1 - alpha).

Filters use Milvus filter templating (`filter_params`), so values are never pasted into expressions.
`page` is stored as -1 when unknown.
"""
from ..stores import (BaseKnowledgeStore, check_name, distance_to_score, lazy_import, normalise_rrf,
                      passage_from_meta, run_sync)

OUTPUT_FIELDS = ["text", "accountId", "sourceId", "chunkId", "title", "page", "heading", "tags"]
MAX_VARCHAR = 65535


class MilvusKnowledgeStore(BaseKnowledgeStore):
    store_type = "milvus"
    extra = "milvus"

    def _get_client(self):
        if self._client is None:
            pymilvus = lazy_import("pymilvus", self.extra)
            self._client = pymilvus.MilvusClient(
                uri=self.conn("uri", "http://localhost:19530"), token=self.conn("token") or "",
                db_name=self.conn("db_name", "default"))
        return self._client

    async def ping(self):
        await run_sync(self._get_client().list_collections)

    def _index_params(self):
        index_type = self.idx("index_type", "HNSW")
        if index_type == "HNSW":
            return {"M": int(self.idx("hnsw_m", 16)), "efConstruction": int(self.idx("hnsw_ef_construction", 200))}
        if index_type in ("IVF_FLAT", "IVF_SQ8"):
            return {"nlist": int(self.idx("ivf_nlist", 1024))}
        if index_type == "IVF_PQ":
            return {"nlist": int(self.idx("ivf_nlist", 1024)), "m": int(self.idx("pq_m", 16))}
        return {}

    async def ensure_index(self, *, collection, dimension, index):
        check_name(collection)
        self._use_index(index)
        pymilvus = lazy_import("pymilvus", self.extra)
        client = self._get_client()
        if await run_sync(client.has_collection, collection_name=collection):
            return
        DataType = pymilvus.DataType
        bm25 = bool(self.idx("bm25", True))
        schema = client.create_schema(auto_id=False, enable_dynamic_field=False)
        schema.add_field("id", DataType.VARCHAR, is_primary=True, max_length=512)
        schema.add_field("text", DataType.VARCHAR, max_length=MAX_VARCHAR, enable_analyzer=bm25)
        schema.add_field("embedding", DataType.FLOAT_VECTOR, dim=int(dimension))
        for name, length in (("accountId", 64), ("knowledgeBaseId", 64), ("sourceId", 128), ("chunkId", 256),
                             ("title", 1024), ("heading", 1024)):
            schema.add_field(name, DataType.VARCHAR, max_length=length)
        schema.add_field("page", DataType.INT64)
        schema.add_field("tags", DataType.ARRAY, element_type=DataType.VARCHAR, max_capacity=64, max_length=256)
        if bm25:
            schema.add_field("sparse", DataType.SPARSE_FLOAT_VECTOR)
            schema.add_function(pymilvus.Function(name="text_bm25", function_type=pymilvus.FunctionType.BM25,
                                                  input_field_names=["text"], output_field_names=["sparse"]))
        index_params = client.prepare_index_params()
        index_params.add_index(field_name="embedding", index_type=self.idx("index_type", "HNSW"),
                               metric_type=self.idx("metric", "COSINE"), params=self._index_params())
        if bm25:
            index_params.add_index(field_name="sparse", index_type="SPARSE_INVERTED_INDEX", metric_type="BM25")
        index_params.add_index(field_name="accountId", index_type="INVERTED")
        index_params.add_index(field_name="sourceId", index_type="INVERTED")
        await run_sync(client.create_collection, collection_name=collection, schema=schema,
                       index_params=index_params, shards_num=int(self.idx("shards_num", 1)))

    async def upsert(self, *, collection, chunks, vectors):
        rows = []
        for chunk, vec in zip(chunks, vectors):
            md = chunk.metadata
            rows.append({
                "id": chunk.chunk_id, "text": chunk.text[:MAX_VARCHAR], "embedding": list(vec),
                "accountId": md.get("accountId") or "", "knowledgeBaseId": md.get("knowledgeBaseId") or "",
                "sourceId": md.get("sourceId") or "", "chunkId": chunk.chunk_id,
                "title": (md.get("title") or "")[:1024], "heading": (md.get("heading") or "")[:1024],
                "page": md.get("page") if md.get("page") is not None else -1,
                "tags": list(md.get("tags") or [])[:64],
            })
        if rows:
            await run_sync(self._get_client().upsert, collection_name=check_name(collection), data=rows)
        return len(rows)

    async def delete_source(self, *, collection, account_id, source_id):
        client = self._get_client()
        if not await run_sync(client.has_collection, collection_name=check_name(collection)):
            return 0
        res = await run_sync(client.delete, collection_name=collection,
                             filter="accountId == {account} and sourceId == {source}",
                             filter_params={"account": account_id, "source": source_id})
        return int((res or {}).get("delete_count") or 0)

    @staticmethod
    def _filter(tenant, flt):
        expr = "accountId == {account} and sourceId in {sources}"
        values = {"account": tenant.account_id, "sources": list(tenant.source_ids)}
        if flt.titles:
            expr += " and title in {titles}"
            values["titles"] = list(flt.titles)
        if flt.tags:
            expr += " and ARRAY_CONTAINS_ANY(tags, {tags})"
            values["tags"] = list(flt.tags)
        return expr, values

    def _dense_params(self, params):
        index_type = self.idx("index_type", "HNSW")
        inner = {}
        if index_type == "HNSW":
            inner["ef"] = int(self.param(params, "hnsw_ef"))
        elif index_type.startswith("IVF"):
            inner["nprobe"] = int(self.param(params, "nprobe"))
        return {"metric_type": self.idx("metric", "COSINE"), "params": inner}

    def _passages(self, hits, score_fn, with_vectors):
        out = []
        for hit in hits or []:
            entity = hit.get("entity") or {}
            out.append(passage_from_meta(entity, text=entity.get("text") or "",
                                         score=score_fn(hit.get("distance", 0.0)),
                                         chunk_id=hit.get("id"),
                                         vector=entity.get("embedding") if with_vectors else None))
        return out

    def _dense_score(self, raw):
        return distance_to_score(raw, "l2") if self.idx("metric", "COSINE") == "L2" else float(raw)

    def _need_bm25(self):
        if not self.idx("bm25", True):
            raise ValueError("Milvus keyword and hybrid search need 'bm25' enabled on the index.")

    async def _exists(self, collection):
        return await run_sync(self._get_client().has_collection, collection_name=collection)

    def _outputs(self, with_vectors):
        return OUTPUT_FIELDS + (["embedding"] if with_vectors else [])

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors):
        if not await self._exists(collection):
            return []
        expr, values = self._filter(tenant, flt)
        res = await run_sync(self._get_client().search, collection_name=collection, data=[list(vector)],
                             anns_field="embedding", limit=n, filter=expr, filter_params=values,
                             search_params=self._dense_params(params), output_fields=self._outputs(with_vectors),
                             consistency_level=self.param(params, "consistency_level"))
        return self._passages(res[0] if res else [], self._dense_score, with_vectors)

    async def _keyword(self, collection, text, n, tenant, params, flt, with_vectors):
        self._need_bm25()
        if not await self._exists(collection):
            return []
        expr, values = self._filter(tenant, flt)
        res = await run_sync(self._get_client().search, collection_name=collection, data=[text],
                             anns_field="sparse", limit=n, filter=expr, filter_params=values,
                             search_params={"metric_type": "BM25"}, output_fields=self._outputs(with_vectors),
                             consistency_level=self.param(params, "consistency_level"))
        return self._passages(res[0] if res else [], float, with_vectors)

    async def _hybrid(self, collection, vector, text, n, tenant, params, flt, search, with_vectors):
        self._need_bm25()
        pymilvus = lazy_import("pymilvus", self.extra)
        if not await self._exists(collection):
            return []
        expr, values = self._filter(tenant, flt)
        reqs = [
            pymilvus.AnnSearchRequest(data=[list(vector)], anns_field="embedding", param=self._dense_params(params),
                                      limit=n, expr=expr, expr_params=values),
            pymilvus.AnnSearchRequest(data=[text], anns_field="sparse", param={"metric_type": "BM25"},
                                      limit=n, expr=expr, expr_params=values),
        ]
        if search["fusion"] == "weighted":
            alpha = float(search["hybrid_alpha"])
            ranker, score_fn = pymilvus.WeightedRanker(alpha, 1.0 - alpha), float
        else:
            rrf_k = int(search["rrf_k"])
            ranker, score_fn = pymilvus.RRFRanker(rrf_k), (lambda s: normalise_rrf(s, rrf_k))
        res = await run_sync(self._get_client().hybrid_search, collection_name=collection, reqs=reqs,
                             ranker=ranker, limit=n, output_fields=self._outputs(with_vectors),
                             consistency_level=self.param(params, "consistency_level"))
        return self._passages(res[0] if res else [], score_fn, with_vectors)
