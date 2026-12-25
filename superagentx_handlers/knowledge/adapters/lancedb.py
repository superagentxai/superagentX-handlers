"""LanceDB adapter (async API): one table per tenant collection at `uri` (local folder, s3:// or db://).

Vector index (IVF_PQ / IVF_HNSW_SQ / IVF_HNSW_PQ with num_partitions, num_sub_vectors) needs
training data, so it is built after an upsert once the table holds at least max(256, num_partitions)
rows; until then, and for "flat", LanceDB searches exhaustively. With `fts_index` a full-text index on
`text` is (re)built after each upsert. Hybrid uses LanceDB's own rerankers: RRFReranker(K=rrf_k) or
LinearCombinationReranker(weight=alpha). Filters are SQL with quoted, escaped literals.
"""
from ..stores import BaseKnowledgeStore, check_name, distance_to_score, lazy_import, passage_from_meta

COLUMNS = ["chunkId", "accountId", "sourceId", "title", "page", "heading", "tags", "text"]
MIN_INDEX_ROWS = 256


def sql_str(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def sql_list(values: list[str]) -> str:
    return ", ".join(sql_str(v) for v in values)


class LanceDBKnowledgeStore(BaseKnowledgeStore):
    store_type = "lancedb"
    extra = "lancedb"

    async def _db(self):
        if self._client is None:
            lancedb = lazy_import("lancedb", self.extra)
            kwargs = {"region": self.conn("region", "us-east-1")}
            if self.conn("api_key"):
                kwargs["api_key"] = self.conn("api_key")
            self._client = await lancedb.connect_async(self.conn("uri", "./data/lancedb"), **kwargs)
        return self._client

    @staticmethod
    async def _table_names(db) -> list[str]:
        if hasattr(db, "list_tables"):
            res = await db.list_tables()
            return list(getattr(res, "tables", res))
        return list(await db.table_names())

    async def _table(self, collection):
        db = await self._db()
        if check_name(collection) not in await self._table_names(db):
            return None
        return await db.open_table(collection)

    async def ping(self):
        await self._table_names(await self._db())

    def _schema(self, dimension):
        pa = lazy_import("pyarrow", self.extra)
        return pa.schema([
            pa.field("chunkId", pa.string(), nullable=False),
            pa.field("accountId", pa.string(), nullable=False),
            pa.field("knowledgeBaseId", pa.string()),
            pa.field("sourceId", pa.string(), nullable=False),
            pa.field("title", pa.string()),
            pa.field("page", pa.int32()),
            pa.field("heading", pa.string()),
            pa.field("tags", pa.list_(pa.string())),
            pa.field("text", pa.string()),
            pa.field("vector", pa.list_(pa.float32(), int(dimension))),
        ])

    async def ensure_index(self, *, collection, dimension, index):
        self._use_index(index)
        index_type = self.idx("index_type", "IVF_PQ")
        if index_type in ("IVF_PQ", "IVF_HNSW_PQ") and int(dimension) % int(self.idx("num_sub_vectors", 96)):
            raise ValueError("LanceDB num_sub_vectors must divide the embedding dimension.")
        db = await self._db()
        if check_name(collection) in await self._table_names(db):
            return
        await db.create_table(collection, schema=self._schema(dimension))

    def _vector_config(self):
        from lancedb.index import HnswPq, HnswSq, IvfPq
        metric = self.idx("metric", "cosine")
        parts = int(self.idx("num_partitions", 256))
        subs = int(self.idx("num_sub_vectors", 96))
        index_type = self.idx("index_type", "IVF_PQ")
        if index_type == "IVF_PQ":
            return IvfPq(distance_type=metric, num_partitions=parts, num_sub_vectors=subs)
        if index_type == "IVF_HNSW_SQ":
            return HnswSq(distance_type=metric, num_partitions=parts)
        if index_type == "IVF_HNSW_PQ":
            return HnswPq(distance_type=metric, num_partitions=parts, num_sub_vectors=subs)
        return None

    async def upsert(self, *, collection, chunks, vectors):
        pa = lazy_import("pyarrow", self.extra)
        table = await self._table(collection)
        if table is None:
            raise RuntimeError("LanceDB table does not exist; call ensure_index first.")
        if not chunks:
            return 0
        rows = [{
            "chunkId": c.chunk_id, "accountId": c.metadata.get("accountId"),
            "knowledgeBaseId": c.metadata.get("knowledgeBaseId"), "sourceId": c.metadata.get("sourceId"),
            "title": c.metadata.get("title"), "page": c.metadata.get("page"), "heading": c.metadata.get("heading"),
            "tags": list(c.metadata.get("tags") or []), "text": c.text, "vector": [float(x) for x in v],
        } for c, v in zip(chunks, vectors)]
        data = pa.Table.from_pylist(rows, schema=self._schema(len(vectors[0])))
        await table.merge_insert("chunkId").when_matched_update_all().when_not_matched_insert_all().execute(data)
        await self._build_indexes(table)
        return len(rows)

    async def _build_indexes(self, table):
        from lancedb.index import FTS
        indexed = {col for ix in await table.list_indices() for col in (getattr(ix, "columns", None) or [])}
        config = self._vector_config()
        if config is not None and "vector" not in indexed:
            if await table.count_rows() >= max(MIN_INDEX_ROWS, int(self.idx("num_partitions", 256))):
                await table.create_index("vector", config=config)
        if self.idx("fts_index", True):
            await table.create_index("text", config=FTS(), replace=True)

    async def delete_source(self, *, collection, account_id, source_id):
        table = await self._table(collection)
        if table is None:
            return 0
        where = f"accountId = {sql_str(account_id)} AND sourceId = {sql_str(source_id)}"
        count = await table.count_rows(where)
        if count:
            await table.delete(where)
        return int(count)

    @staticmethod
    def _where(tenant, flt) -> str:
        clauses = [f"accountId = {sql_str(tenant.account_id)}", f"sourceId IN ({sql_list(tenant.source_ids)})"]
        if flt.titles:
            clauses.append(f"title IN ({sql_list(flt.titles)})")
        if flt.tags:
            clauses.append(f"array_has_any(tags, [{sql_list(flt.tags)}])")
        return " AND ".join(clauses)

    def _tune(self, q, params):
        q = q.nprobes(int(self.param(params, "nprobes")))
        refine = self.param(params, "refine_factor")
        if refine is not None:
            q = q.refine_factor(int(refine))
        return q

    @staticmethod
    def _passages(rows, score_fn, with_vectors):
        return [passage_from_meta(r, text=r.get("text") or "", score=score_fn(r), chunk_id=r.get("chunkId"),
                                  vector=r.get("vector") if with_vectors else None) for r in rows]

    @staticmethod
    def _select(with_vectors):
        return COLUMNS + (["vector"] if with_vectors else [])

    def _need_fts(self):
        if not self.idx("fts_index", True):
            raise ValueError("LanceDB keyword and hybrid search need 'fts_index' enabled on the index.")

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors):
        table = await self._table(collection)
        if table is None:
            return []
        metric = self.idx("metric", "cosine")
        q = (table.query().nearest_to(list(vector)).column("vector").distance_type(metric)
             .where(self._where(tenant, flt)).select(self._select(with_vectors)).limit(int(n)))
        rows = await self._tune(q, params).to_list()
        return self._passages(rows, lambda r: distance_to_score(r.get("_distance", 0.0), metric), with_vectors)

    async def _keyword(self, collection, text, n, tenant, params, flt, with_vectors):
        self._need_fts()
        table = await self._table(collection)
        if table is None:
            return []
        q = (table.query().nearest_to_text(text).where(self._where(tenant, flt))
             .select(self._select(with_vectors)).limit(int(n)))
        rows = await q.to_list()
        return self._passages(rows, lambda r: float(r.get("_score", 0.0) or 0.0), with_vectors)

    async def _hybrid(self, collection, vector, text, n, tenant, params, flt, search, with_vectors):
        self._need_fts()
        from lancedb.rerankers import LinearCombinationReranker, RRFReranker
        table = await self._table(collection)
        if table is None:
            return []
        if search["fusion"] == "weighted":
            reranker = LinearCombinationReranker(weight=float(search["hybrid_alpha"]))

            def score_fn(r):
                return float(r.get("_relevance_score", 0.0) or 0.0)
        else:
            rrf_k = int(search["rrf_k"])
            reranker = RRFReranker(K=rrf_k)

            def score_fn(r):
                # Scaled like `fuse` (maximum 2 / (k + 1)); capped since LanceDB may rank from 0.
                return round(min(1.0, float(r.get("_relevance_score", 0.0) or 0.0) * (rrf_k + 1) / 2), 4)
        q = (table.query().nearest_to(list(vector)).column("vector").distance_type(self.idx("metric", "cosine"))
             .nearest_to_text(text).where(self._where(tenant, flt)).select(self._select(with_vectors))
             .limit(int(n)).rerank(reranker))
        rows = await self._tune(q, params).to_list()
        return self._passages(rows, score_fn, with_vectors)
