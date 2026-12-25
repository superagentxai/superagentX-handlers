"""Redis (RediSearch / Redis Stack) adapter: one search index per tenant collection over HASH keys
`<collection>:<chunkId>`, a VECTOR field (HNSW / FLAT / SVS-VAMANA, FLOAT32 / FLOAT16 / BFLOAT16),
case-sensitive TAG fields for the tenant filter and a TEXT field for BM25 keyword search. Hybrid
fuses both lists in Python.

KNN queries pass `EF_RUNTIME` (hnsw_ef). When the step sets a minimum score, the vector query is a
VECTOR_RANGE query with that radius and `EPSILON` (HNSW only), sorted by distance, instead of KNN.
Every value goes in escaped (tags) or as a query parameter (vectors).
"""
import re
import struct

from ..stores import BaseKnowledgeStore, check_name, distance_to_score, lazy_import, passage_from_meta
from . import sparse

TAG_ESCAPE_RE = re.compile(r"([^A-Za-z0-9_])")
RETURN_FIELDS = ["text", "accountId", "sourceId", "chunkId", "title", "page", "heading", "tags"]
TITLE_SEPARATOR = "|"


def escape_tag(value: str) -> str:
    return TAG_ESCAPE_RE.sub(r"\\\1", str(value))


def tag_clause(field: str, values: list[str]) -> str:
    return f"@{field}:{{{' | '.join(escape_tag(v) for v in values)}}}"


def _decode(value):
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


class RedisKnowledgeStore(BaseKnowledgeStore):
    store_type = "redis"
    extra = "redis"

    def _get_client(self):
        if self._client is None:
            redis_asyncio = lazy_import("redis.asyncio", self.extra)
            self._client = redis_asyncio.Redis.from_url(
                self.conn("url", "redis://localhost:6379"), username=self.conn("username"),
                password=self.conn("password"), decode_responses=False)
        return self._client

    async def ping(self):
        await self._get_client().ping()

    def _pack(self, vector) -> bytes:
        datatype = self.idx("datatype", "FLOAT32")
        if datatype == "FLOAT16":
            return struct.pack(f"<{len(vector)}e", *[float(x) for x in vector])
        if datatype == "BFLOAT16":
            words = struct.unpack(f"<{len(vector)}I", struct.pack(f"<{len(vector)}f", *[float(x) for x in vector]))
            return struct.pack(f"<{len(vector)}H", *[w >> 16 for w in words])
        return struct.pack(f"<{len(vector)}f", *[float(x) for x in vector])

    def _unpack(self, raw: bytes) -> list[float]:
        datatype = self.idx("datatype", "FLOAT32")
        if datatype == "FLOAT16":
            return list(struct.unpack(f"<{len(raw) // 2}e", raw))
        if datatype == "BFLOAT16":
            halves = struct.unpack(f"<{len(raw) // 2}H", raw)
            return list(struct.unpack(f"<{len(halves)}f", struct.pack(f"<{len(halves)}I", *[h << 16 for h in halves])))
        return list(struct.unpack(f"<{len(raw) // 4}f", raw))

    async def _exists(self, collection) -> bool:
        try:
            await self._get_client().ft(collection).info()
            return True
        except Exception as ex:
            if "unknown index name" in str(ex).lower() or "no such index" in str(ex).lower():
                return False
            raise

    async def ensure_index(self, *, collection, dimension, index):
        check_name(collection)
        self._use_index(index)
        lazy_import("redis", self.extra)
        from redis.commands.search.field import NumericField, TagField, TextField, VectorField
        try:
            from redis.commands.search.index_definition import IndexDefinition, IndexType
        except ImportError:  # redis-py < 6
            from redis.commands.search.indexDefinition import IndexDefinition, IndexType
        if await self._exists(collection):
            return
        algorithm = self.idx("index_type", "HNSW")
        attrs = {"TYPE": self.idx("datatype", "FLOAT32"), "DIM": int(dimension),
                 "DISTANCE_METRIC": self.idx("metric", "COSINE")}
        if algorithm == "HNSW":
            attrs.update(M=int(self.idx("hnsw_m", 16)), EF_CONSTRUCTION=int(self.idx("hnsw_ef_construction", 200)))
        schema = (
            TextField("text"),
            TagField("accountId", case_sensitive=True),
            TagField("knowledgeBaseId", case_sensitive=True),
            TagField("sourceId", case_sensitive=True),
            TagField("chunkId", case_sensitive=True),
            TagField("title", separator=TITLE_SEPARATOR, case_sensitive=True),
            TagField("tags", separator=",", case_sensitive=True),
            NumericField("page"),
            VectorField("embedding", algorithm, attrs),
        )
        await self._get_client().ft(collection).create_index(
            schema, definition=IndexDefinition(prefix=[f"{collection}:"], index_type=IndexType.HASH))

    async def upsert(self, *, collection, chunks, vectors):
        check_name(collection)
        pipe = self._get_client().pipeline(transaction=False)
        for chunk, vec in zip(chunks, vectors):
            md = chunk.metadata
            mapping = {
                "text": chunk.text, "accountId": md.get("accountId") or "",
                "knowledgeBaseId": md.get("knowledgeBaseId") or "", "sourceId": md.get("sourceId") or "",
                "chunkId": chunk.chunk_id, "title": md.get("title") or "", "heading": md.get("heading") or "",
                "page": md.get("page") if md.get("page") is not None else -1,
                "tags": ",".join(md.get("tags") or []), "embedding": self._pack(vec),
            }
            pipe.hset(f"{collection}:{chunk.chunk_id}", mapping=mapping)
        await pipe.execute()
        return len(chunks)

    @staticmethod
    def _filter(tenant, flt) -> str:
        parts = [tag_clause("accountId", [tenant.account_id]), tag_clause("sourceId", list(tenant.source_ids))]
        if flt.titles:
            parts.append(tag_clause("title", list(flt.titles)))
        if flt.tags:
            parts.append(tag_clause("tags", list(flt.tags)))
        return " ".join(parts)

    async def delete_source(self, *, collection, account_id, source_id):
        from redis.commands.search.query import Query
        if not await self._exists(check_name(collection)):
            return 0
        client = self._get_client()
        q = f"{tag_clause('accountId', [account_id])} {tag_clause('sourceId', [source_id])}"
        deleted = 0
        while True:
            res = await client.ft(collection).search(Query(q).no_content().paging(0, 500).dialect(2))
            keys = [doc.id for doc in res.docs]
            if not keys:
                return deleted
            removed = int(await client.delete(*keys))
            if removed <= 0:
                # The index still lists keys that are already gone (or cannot be deleted): stop, never loop.
                return deleted
            deleted += removed

    def _passages(self, docs, score_fn, with_vectors):
        out = []
        for doc in docs:
            meta = {f: _decode(getattr(doc, f, None)) for f in RETURN_FIELDS}
            vec = getattr(doc, "embedding", None) if with_vectors else None
            out.append(passage_from_meta(meta, text=meta.get("text") or "", score=score_fn(doc),
                                         chunk_id=meta.get("chunkId") or _decode(doc.id),
                                         vector=self._unpack(vec) if isinstance(vec, bytes) else None))
        return out

    async def query(self, **kwargs):
        # The minimum score turns the vector query into a VECTOR_RANGE query (see module docstring).
        search = kwargs.get("search") or {}
        if search.get("min_score") is not None:
            kwargs["params"] = {**(kwargs.get("params") or {}), "_min_score": float(search["min_score"])}
        return await super().query(**kwargs)

    def _radius(self, min_score: float) -> float:
        metric = self.idx("metric", "COSINE")
        if metric == "L2":
            return (1.0 / max(min_score, 1e-6)) - 1.0
        return 1.0 - min_score

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors):
        from redis.commands.search.query import Query
        if not await self._exists(collection):
            return []
        algorithm = self.idx("index_type", "HNSW")
        query_params = {"vec": self._pack(vector)}
        where = self._filter(tenant, flt)
        if params.get("_min_score") is not None:
            query_params["radius"] = self._radius(params["_min_score"])
            attrs = "$YIELD_DISTANCE_AS: dist"
            if algorithm == "HNSW":
                attrs = "$EPSILON: $eps; " + attrs
                query_params["eps"] = float(self.param(params, "epsilon"))
            qs = f"@embedding:[VECTOR_RANGE $radius $vec]=>{{{attrs}}} {where}"
        else:
            runtime = ""
            if algorithm == "HNSW":
                runtime = " EF_RUNTIME $ef"
                query_params["ef"] = int(self.param(params, "hnsw_ef"))
            qs = f"({where})=>[KNN {int(n)} @embedding $vec{runtime} AS dist]"
        fields = RETURN_FIELDS + ["dist"] + (["embedding"] if with_vectors else [])
        q = Query(qs).sort_by("dist").return_fields(*fields).paging(0, int(n)).dialect(2)
        res = await self._get_client().ft(collection).search(q, query_params=query_params)
        metric = self.idx("metric", "COSINE")
        return self._passages(res.docs, lambda d: distance_to_score(float(_decode(d.dist)), metric), with_vectors)

    async def _keyword(self, collection, text, n, tenant, params, flt, with_vectors):
        from redis.commands.search.query import Query
        if not await self._exists(collection):
            return []
        terms = [escape_tag(t) for t in sparse.tokens(text)]
        if not terms:
            return []
        qs = f"@text:({' | '.join(terms)}) {self._filter(tenant, flt)}"
        fields = RETURN_FIELDS + (["embedding"] if with_vectors else [])
        q = Query(qs).scorer("BM25").with_scores().return_fields(*fields).paging(0, int(n)).dialect(2)
        res = await self._get_client().ft(collection).search(q)
        return self._passages(res.docs, lambda d: float(getattr(d, "score", 0.0) or 0.0), with_vectors)
