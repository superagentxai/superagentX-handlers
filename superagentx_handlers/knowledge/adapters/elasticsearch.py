"""Elasticsearch adapter: `dense_vector` field with the chosen similarity and index_options
(hnsw / int8_hnsw / int4_hnsw / bbq_hnsw / flat), approximate kNN with `num_candidates` and the tenant
filter inside the kNN clause, BM25 `match` for keyword search. Hybrid fuses both lists in Python
(the `rrf` retriever needs a paid licence on many clusters).
"""
from ..stores import BaseKnowledgeStore, METADATA_KEYS, check_name, lazy_import, passage_from_meta

SOURCE = ["text", "sourceId", "chunkId", "accountId", "title", "page", "heading", "tags"]


class ElasticsearchKnowledgeStore(BaseKnowledgeStore):
    store_type = "elasticsearch"
    extra = "elasticsearch"

    def _get_client(self):
        if self._client is None:
            es = lazy_import("elasticsearch", self.extra)
            kwargs = {"verify_certs": bool(self.conn("verify_certs", True))}
            if self.conn("cloud_id"):
                kwargs["cloud_id"] = self.conn("cloud_id")
            else:
                kwargs["hosts"] = [self.conn("url", "http://localhost:9200")]
            if self.conn("api_key"):
                kwargs["api_key"] = self.conn("api_key")
            elif self.conn("username"):
                kwargs["basic_auth"] = (self.conn("username"), self.conn("password") or "")
            self._client = es.AsyncElasticsearch(**kwargs)
        return self._client

    async def ping(self):
        if not await self._get_client().ping():
            raise ConnectionError("Elasticsearch did not answer the ping.")

    async def ensure_index(self, *, collection, dimension, index):
        check_name(collection)
        self._use_index(index)
        client = self._get_client()
        if await client.indices.exists(index=collection):
            return
        index_type = self.idx("index_type", "hnsw")
        options = {"type": index_type}
        if index_type != "flat":
            options.update(m=int(self.idx("hnsw_m", 16)), ef_construction=int(self.idx("hnsw_ef_construction", 100)))
        mappings = {"properties": {
            "embedding": {"type": "dense_vector", "dims": int(dimension), "index": True,
                          "similarity": self.idx("metric", "cosine"), "index_options": options},
            "text": {"type": "text"},
            "accountId": {"type": "keyword"}, "knowledgeBaseId": {"type": "keyword"},
            "sourceId": {"type": "keyword"}, "chunkId": {"type": "keyword"},
            "title": {"type": "keyword"}, "heading": {"type": "keyword"},
            "tags": {"type": "keyword"}, "page": {"type": "integer"},
        }}
        settings = {"number_of_shards": int(self.idx("shards", 1)), "number_of_replicas": int(self.idx("replicas", 1))}
        await client.indices.create(index=collection, settings=settings, mappings=mappings)

    async def upsert(self, *, collection, chunks, vectors):
        check_name(collection)
        ops = []
        for chunk, vec in zip(chunks, vectors):
            ops.append({"index": {"_index": collection, "_id": chunk.chunk_id}})
            ops.append({**{k: chunk.metadata.get(k) for k in METADATA_KEYS}, "chunkId": chunk.chunk_id,
                        "text": chunk.text, "embedding": list(vec)})
        if ops:
            res = await self._get_client().bulk(operations=ops, refresh=True)
            if res.get("errors"):
                raise RuntimeError("Elasticsearch rejected some chunks.")
        return len(chunks)

    @staticmethod
    def _filter(tenant, flt) -> list[dict]:
        out = [{"term": {"accountId": tenant.account_id}}, {"terms": {"sourceId": list(tenant.source_ids)}}]
        if flt.titles:
            out.append({"terms": {"title": list(flt.titles)}})
        if flt.tags:
            out.append({"terms": {"tags": list(flt.tags)}})
        return out

    async def delete_source(self, *, collection, account_id, source_id):
        query = {"bool": {"filter": [{"term": {"accountId": account_id}}, {"term": {"sourceId": source_id}}]}}
        try:
            res = await self._get_client().delete_by_query(index=check_name(collection), query=query, refresh=True)
        except Exception as ex:
            if type(ex).__name__ == "NotFoundError" or "index_not_found" in str(ex):
                return 0
            raise
        return int(res.get("deleted") or 0)

    async def _search(self, collection, with_vectors, **body):
        try:
            res = await self._get_client().search(
                index=collection, source=SOURCE + (["embedding"] if with_vectors else []), **body)
        except Exception as ex:
            if type(ex).__name__ == "NotFoundError" or "index_not_found" in str(ex):
                return []
            raise
        res = res.body if hasattr(res, "body") else res
        out = []
        for hit in (res.get("hits") or {}).get("hits") or []:
            src = hit.get("_source") or {}
            out.append(passage_from_meta(src, text=src.get("text") or "", score=hit.get("_score") or 0.0,
                                         chunk_id=hit.get("_id"),
                                         vector=src.get("embedding") if with_vectors else None))
        return out

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors):
        knn = {"field": "embedding", "query_vector": list(vector), "k": n,
               "num_candidates": max(n, int(self.param(params, "num_candidates"))),
               "filter": {"bool": {"filter": self._filter(tenant, flt)}}}
        return await self._search(collection, with_vectors, knn=knn, size=n)

    async def _keyword(self, collection, text, n, tenant, params, flt, with_vectors):
        query = {"bool": {"must": [{"match": {"text": text}}], "filter": self._filter(tenant, flt)}}
        return await self._search(collection, with_vectors, query=query, size=n)
