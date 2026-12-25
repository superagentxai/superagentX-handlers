"""Pinecone adapter.

Index: with `index_host` set, that existing index is used (shared by collections, kept apart by the
`collection` and tenant metadata filters); otherwise one serverless index per collection is created
(`cloud`, `region`, `metric`, `deletion_protection`), named `kb-<sha256(collection)[:40]>` because
Pinecone index names are at most 45 lowercase letters, digits and hyphens.

Namespace: always the account id, for writes, deletes and queries; a step cannot choose another
(contract 9.5 L1). The account filter is sent as well.

Keyword / hybrid: with `sparse_bm25`, each vector carries client-side BM25-style sparse values
(see `sparse.py`; Pinecone adds no IDF). Hybrid needs metric `dotproduct`: weighted fusion is Pinecone's
own sparse-dense query (dense scaled by alpha, sparse by 1 - alpha); rrf runs a dense and a sparse
query and fuses them in Python. Keyword-only sends a zero dense vector with the sparse one.

Serverless indexes cannot delete by metadata filter, so delete_source lists ids by prefix
`<collection>#<sourceId>-` and deletes those.
"""
import hashlib

from ..stores import (BaseKnowledgeStore, METADATA_KEYS, check_name, distance_to_score, fuse, lazy_import,
                      passage_from_meta, run_sync)
from . import sparse


def index_name(collection: str) -> str:
    return "kb-" + hashlib.sha256(check_name(collection).encode("utf-8")).hexdigest()[:40]


class PineconeKnowledgeStore(BaseKnowledgeStore):
    store_type = "pinecone"
    extra = "pinecone"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._indexes: dict[str, object] = {}
        self._dimension: int | None = None

    def _get_client(self):
        if self._client is None:
            pinecone = lazy_import("pinecone", self.extra)
            self._client = pinecone.Pinecone(api_key=self.conn("api_key"))
        return self._client

    async def _open_index(self, collection):
        key = self.conn("index_host") or index_name(collection)
        if key not in self._indexes:
            client = self._get_client()
            if self.conn("index_host"):
                self._indexes[key] = client.Index(host=self.conn("index_host"))
            else:
                if not await run_sync(client.has_index, key):
                    return None
                self._indexes[key] = client.Index(name=key)
        return self._indexes[key]

    async def ping(self):
        await run_sync(self._get_client().list_indexes)

    async def ensure_index(self, *, collection, dimension, index):
        check_name(collection)
        self._use_index(index)
        self._dimension = int(dimension)
        if self.conn("index_host"):
            return
        name = index_name(collection)
        client = self._get_client()
        if await run_sync(client.has_index, name):
            return
        pinecone = lazy_import("pinecone", self.extra)
        await run_sync(
            client.create_index, name=name, dimension=int(dimension), metric=self.idx("metric", "cosine"),
            spec=pinecone.ServerlessSpec(cloud=self.conn("cloud", "aws"), region=self.conn("region", "us-east-1")),
            deletion_protection="enabled" if self.idx("deletion_protection", False) else "disabled",
        )

    @staticmethod
    def _vector_id(collection, chunk_id):
        return f"{collection}#{chunk_id}"

    async def upsert(self, *, collection, chunks, vectors):
        idx = await self._open_index(collection)
        if idx is None:
            raise RuntimeError("Pinecone index does not exist; call ensure_index first.")
        use_sparse = bool(self.idx("sparse_bm25", True))
        by_ns: dict[str, list] = {}
        for chunk, vec in zip(chunks, vectors):
            meta = {k: chunk.metadata.get(k) for k in METADATA_KEYS if chunk.metadata.get(k) not in (None, [])}
            meta.update(chunkId=chunk.chunk_id, text=chunk.text, collection=collection)
            item = {"id": self._vector_id(collection, chunk.chunk_id), "values": list(vec), "metadata": meta}
            if use_sparse:
                indices, values = sparse.document_vector(chunk.text)
                if indices:
                    item["sparse_values"] = {"indices": indices, "values": values}
            by_ns.setdefault(chunk.metadata.get("accountId") or "", []).append(item)
        for namespace, items in by_ns.items():
            for start in range(0, len(items), 100):
                await run_sync(idx.upsert, vectors=items[start:start + 100], namespace=namespace,
                               show_progress=False)
        return len(chunks)

    async def delete_source(self, *, collection, account_id, source_id):
        idx = await self._open_index(collection)
        if idx is None:
            return 0
        prefix = self._vector_id(collection, f"{source_id}-")
        ids: list[str] = []
        for page in await run_sync(lambda: list(idx.list(prefix=prefix, namespace=account_id))):
            if hasattr(page, "vectors"):
                ids.extend(v.id for v in page.vectors)
            else:
                ids.extend(page)
        for start in range(0, len(ids), 1000):
            await run_sync(idx.delete, ids=ids[start:start + 1000], namespace=account_id)
        return len(ids)

    @staticmethod
    def _filter(collection, tenant, flt) -> dict:
        clauses = [{"collection": {"$eq": collection}}, {"accountId": {"$eq": tenant.account_id}},
                   {"sourceId": {"$in": list(tenant.source_ids)}}]
        if flt.titles:
            clauses.append({"title": {"$in": list(flt.titles)}})
        if flt.tags:
            clauses.append({"tags": {"$in": list(flt.tags)}})
        return {"$and": clauses}

    async def _query(self, collection, tenant, params, flt, n, with_vectors, score_fn, **query):
        idx = await self._open_index(collection)
        if idx is None:
            return []
        res = await run_sync(idx.query, top_k=int(n), filter=self._filter(collection, tenant, flt),
                             include_metadata=True, include_values=bool(with_vectors),
                             namespace=tenant.account_id, **query)
        matches = res.get("matches") if isinstance(res, dict) else getattr(res, "matches", None)
        out = []
        for m in matches or []:
            get = m.get if isinstance(m, dict) else (lambda k, d=None, _m=m: getattr(_m, k, d))
            meta = get("metadata") or {}
            out.append(passage_from_meta(meta, text=meta.get("text") or "", score=score_fn(get("score") or 0.0),
                                         chunk_id=get("id"), vector=get("values") if with_vectors else None))
        return out

    def _dense_score(self, raw):
        return distance_to_score(raw, "l2") if self.idx("metric", "cosine") == "euclidean" else float(raw)

    def _need_sparse(self):
        if not self.idx("sparse_bm25", True):
            raise ValueError("Pinecone keyword and hybrid search need 'sparse_bm25' enabled on the index.")
        if self.idx("metric", "cosine") != "dotproduct":
            raise ValueError("Pinecone keyword and hybrid search need the metric 'dotproduct'.")

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors):
        return await self._query(collection, tenant, params, flt, n, with_vectors, self._dense_score,
                                 vector=list(vector))

    async def _keyword(self, collection, text, n, tenant, params, flt, with_vectors):
        self._need_sparse()
        indices, values = sparse.query_vector(text)
        if not indices:
            return []
        dimension = self._dimension or await self._describe_dimension(collection)
        return await self._query(collection, tenant, params, flt, n, with_vectors, float,
                                 vector=[0.0] * dimension, sparse_vector={"indices": indices, "values": values})

    async def _describe_dimension(self, collection) -> int:
        idx = await self._open_index(collection)
        stats = await run_sync(idx.describe_index_stats)
        dim = stats.get("dimension") if isinstance(stats, dict) else getattr(stats, "dimension", None)
        self._dimension = int(dim)
        return self._dimension

    async def _hybrid(self, collection, vector, text, n, tenant, params, flt, search, with_vectors):
        self._need_sparse()
        if search["fusion"] != "weighted":
            vec = await self._vector(collection, vector, n, tenant, params, flt, with_vectors)
            kw = await self._keyword(collection, text, n, tenant, params, flt, with_vectors)
            return fuse(vec, kw, fusion="rrf", rrf_k=search["rrf_k"])
        alpha = float(search["hybrid_alpha"])
        indices, values = sparse.query_vector(text)
        query = {"vector": [float(x) * alpha for x in vector]}
        if indices:
            query["sparse_vector"] = {"indices": indices, "values": [v * (1.0 - alpha) for v in values]}
        return await self._query(collection, tenant, params, flt, n, with_vectors, float, **query)
