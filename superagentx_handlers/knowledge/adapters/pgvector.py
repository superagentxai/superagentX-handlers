"""PgVector adapter: one table per tenant collection in `schema`, a `vector(dimension)` column with an
HNSW or IVFFlat index (or none for "flat"), and a stored `tsvector` column (GIN index) for keyword
search with `websearch_to_tsquery` (query words OR-ed) and `ts_rank_cd`. Hybrid fuses both lists in Python.

Identifiers are validated and quoted with psycopg.sql; every value is a bound parameter.
HNSW and IVFFlat on the `vector` type index at most 2000 dimensions (pgvector limit).
"""
import re

from ..stores import BaseKnowledgeStore, check_name, distance_to_score, lazy_import, passage_from_meta
from . import sparse

TS_CONFIG_RE = re.compile(r"^[a-z_]{1,63}$")
COLUMNS = "chunk_id, account_id, source_id, title, page, heading, tags, text"


class PgVectorKnowledgeStore(BaseKnowledgeStore):
    store_type = "pgvector"
    extra = "pgvector"
    # metric -> (distance operator, operator class)
    OPS = {"cosine": ("<=>", "vector_cosine_ops"), "dot": ("<#>", "vector_ip_ops"), "l2": ("<->", "vector_l2_ops")}

    def _sql(self):
        return lazy_import("psycopg.sql", self.extra)

    async def _connect(self):
        if self._client is not None:
            return self._client
        psycopg = lazy_import("psycopg", self.extra)
        pgvector_psycopg = lazy_import("pgvector.psycopg", self.extra)
        conn = await psycopg.AsyncConnection.connect(
            host=self.conn("host", "localhost"), port=int(self.conn("port", 5432)),
            dbname=self.conn("database", "postgres"), user=self.conn("user", "postgres"),
            password=self.conn("password"), sslmode=self.conn("sslmode", "prefer"),
            autocommit=True,  # writes run inside explicit conn.transaction() blocks
        )
        try:
            await pgvector_psycopg.register_vector_async(conn)
        except Exception:
            pass  # the extension may not exist yet (first ensure_index); vectors are sent as text anyway
        return conn

    async def _close(self, conn):
        if conn is not self._client:
            await conn.close()

    def _table(self, collection):
        sql = self._sql()
        schema = check_name(self.conn("schema", "public"), "schema")
        return sql.Identifier(schema, check_name(collection))

    @staticmethod
    def _vec(vector) -> str:
        return "[" + ",".join(repr(float(x)) for x in vector) + "]"

    async def ping(self):
        conn = await self._connect()
        try:
            await conn.execute("SELECT 1")
        finally:
            await self._close(conn)

    async def ensure_index(self, *, collection, dimension, index):
        self._use_index(index)
        sql = self._sql()
        table = self._table(collection)
        ts_config = self.idx("text_search_config", "english")
        if not TS_CONFIG_RE.match(ts_config):
            raise ValueError("Invalid text_search_config.")
        op, opclass = self.OPS[self.idx("metric", "cosine")]
        index_type = self.idx("index_type", "hnsw")
        conn = await self._connect()
        try:
            async with conn.transaction():
                await conn.execute("CREATE EXTENSION IF NOT EXISTS vector")
                await conn.execute(sql.SQL(
                    "CREATE TABLE IF NOT EXISTS {t} ("
                    " chunk_id text PRIMARY KEY, account_id text NOT NULL, knowledge_base_id text,"
                    " source_id text NOT NULL, title text, page integer, heading text, tags text[],"
                    " text text NOT NULL, embedding vector({dim}) NOT NULL,"
                    " tsv tsvector GENERATED ALWAYS AS (to_tsvector({cfg}::regconfig, text)) STORED)"
                ).format(t=table, dim=sql.Literal(int(dimension)), cfg=sql.Literal(ts_config)))
                name = check_name(collection)
                await conn.execute(sql.SQL("CREATE INDEX IF NOT EXISTS {i} ON {t} (account_id, source_id)").format(
                    i=sql.Identifier(f"{name}_tenant_idx"), t=table))
                await conn.execute(sql.SQL("CREATE INDEX IF NOT EXISTS {i} ON {t} USING gin (tsv)").format(
                    i=sql.Identifier(f"{name}_tsv_idx"), t=table))
                if index_type == "hnsw":
                    await conn.execute(sql.SQL(
                        "CREATE INDEX IF NOT EXISTS {i} ON {t} USING hnsw (embedding {ops}) "
                        "WITH (m = {m}, ef_construction = {ef})").format(
                        i=sql.Identifier(f"{name}_vec_idx"), t=table, ops=sql.SQL(opclass),
                        m=sql.Literal(int(self.idx("hnsw_m", 16))),
                        ef=sql.Literal(int(self.idx("hnsw_ef_construction", 64)))))
                elif index_type == "ivfflat":
                    await conn.execute(sql.SQL(
                        "CREATE INDEX IF NOT EXISTS {i} ON {t} USING ivfflat (embedding {ops}) "
                        "WITH (lists = {lists})").format(
                        i=sql.Identifier(f"{name}_vec_idx"), t=table, ops=sql.SQL(opclass),
                        lists=sql.Literal(int(self.idx("ivf_lists", 100)))))
        finally:
            await self._close(conn)

    async def upsert(self, *, collection, chunks, vectors):
        sql = self._sql()
        table = self._table(collection)
        stmt = sql.SQL(
            "INSERT INTO {t} (chunk_id, account_id, knowledge_base_id, source_id, title, page, heading, tags,"
            " text, embedding) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::vector)"
            " ON CONFLICT (chunk_id) DO UPDATE SET account_id = EXCLUDED.account_id,"
            " knowledge_base_id = EXCLUDED.knowledge_base_id, source_id = EXCLUDED.source_id,"
            " title = EXCLUDED.title, page = EXCLUDED.page, heading = EXCLUDED.heading, tags = EXCLUDED.tags,"
            " text = EXCLUDED.text, embedding = EXCLUDED.embedding").format(t=table)
        rows = [(c.chunk_id, c.metadata.get("accountId"), c.metadata.get("knowledgeBaseId"),
                 c.metadata.get("sourceId"), c.metadata.get("title"), c.metadata.get("page"),
                 c.metadata.get("heading"), list(c.metadata.get("tags") or []), c.text, self._vec(v))
                for c, v in zip(chunks, vectors)]
        conn = await self._connect()
        try:
            async with conn.transaction():
                async with conn.cursor() as cur:
                    await cur.executemany(stmt, rows)
        finally:
            await self._close(conn)
        return len(rows)

    async def _table_exists(self, conn, collection) -> bool:
        cur = await conn.execute("SELECT to_regclass(%s) IS NOT NULL",
                                 (f'"{check_name(self.conn("schema", "public"), "schema")}"."{check_name(collection)}"',))
        row = await cur.fetchone()
        return bool(row and row[0])

    async def delete_source(self, *, collection, account_id, source_id):
        sql = self._sql()
        conn = await self._connect()
        try:
            if not await self._table_exists(conn, collection):
                return 0
            async with conn.transaction():
                cur = await conn.execute(sql.SQL("DELETE FROM {t} WHERE account_id = %s AND source_id = %s").format(
                    t=self._table(collection)), (account_id, source_id))
                return int(cur.rowcount or 0)
        finally:
            await self._close(conn)

    def _where(self, tenant, flt):
        clauses = ["account_id = %s", "source_id = ANY(%s)"]
        args = [tenant.account_id, list(tenant.source_ids)]
        if flt.titles:
            clauses.append("title = ANY(%s)")
            args.append(list(flt.titles))
        if flt.tags:
            clauses.append("tags && %s::text[]")
            args.append(list(flt.tags))
        return " AND ".join(clauses), args

    async def _fetch(self, collection, query, args, settings):
        sql = self._sql()
        conn = await self._connect()
        try:
            if not await self._table_exists(conn, collection):
                return []
            async with conn.transaction():
                for name, value in settings:
                    await conn.execute(sql.SQL("SET LOCAL {} = {}").format(sql.SQL(name), sql.Literal(int(value))))
                cur = await conn.execute(query, args)
                return await cur.fetchall()
        finally:
            await self._close(conn)

    @staticmethod
    def _row_passage(row, score, vector=None):
        chunk_id, account_id, source_id, title, page, heading, tags, text = row[:8]
        meta = {"chunkId": chunk_id, "accountId": account_id, "sourceId": source_id, "title": title,
                "page": page, "heading": heading, "tags": list(tags or [])}
        if isinstance(vector, str):
            vector = [float(x) for x in vector.strip("[]").split(",") if x]
        elif vector is not None:
            vector = [float(x) for x in vector]
        return passage_from_meta(meta, text=text, score=score, chunk_id=chunk_id, vector=vector)

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors):
        sql = self._sql()
        metric = self.idx("metric", "cosine")
        op, _ = self.OPS[metric]
        where, args = self._where(tenant, flt)
        query = sql.SQL(
            "SELECT " + COLUMNS + ", embedding " + op + " %s::vector AS dist"
            + (", embedding::text" if with_vectors else "")
            + " FROM {t} WHERE " + where + " ORDER BY dist LIMIT %s").format(t=self._table(collection))
        settings = []
        index_type = self.idx("index_type", "hnsw")
        if index_type == "hnsw":
            settings.append(("hnsw.ef_search", self.param(params, "hnsw_ef")))
        elif index_type == "ivfflat":
            settings.append(("ivfflat.probes", self.param(params, "ivf_probes")))
        rows = await self._fetch(collection, query, [self._vec(vector), *args, int(n)], settings)
        out = []
        for row in rows:
            dist = float(row[8])
            if metric == "dot":
                score = -dist  # <#> is the negative inner product
            else:
                score = distance_to_score(dist, metric)
            out.append(self._row_passage(row, score, row[9] if with_vectors else None))
        return out

    async def _keyword(self, collection, text, n, tenant, params, flt, with_vectors):
        sql = self._sql()
        cfg = self.idx("text_search_config", "english")
        if not TS_CONFIG_RE.match(cfg):
            raise ValueError("Invalid text_search_config.")
        where, args = self._where(tenant, flt)
        query = sql.SQL(
            "SELECT " + COLUMNS + ", ts_rank_cd(tsv, q) AS rank" + (", embedding::text" if with_vectors else "")
            + " FROM {t}, websearch_to_tsquery({cfg}::regconfig, %s) q WHERE tsv @@ q AND " + where
            + " ORDER BY rank DESC LIMIT %s").format(t=self._table(collection), cfg=sql.Literal(cfg))
        # Any query word may match (OR), like BM25 in the other stores; websearch syntax ANDs by default.
        terms = sparse.tokens(text)
        if not terms:
            return []
        rows = await self._fetch(collection, query, [" or ".join(terms), *args, int(n)], [])
        return [self._row_passage(row, float(row[8]), row[9] if with_vectors else None) for row in rows]
