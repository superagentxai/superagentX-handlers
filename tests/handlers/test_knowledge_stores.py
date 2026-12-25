import logging
from types import SimpleNamespace

from superagentx_handlers.knowledge import build_store

logger = logging.getLogger(__name__)

'''
  Run Pytest (no network; every store client is faked). One test per adapter: the tenant filter
  (accountId AND sourceId in allowed) is sent inside the store query, and a row of another account
  that the store returns anyway is dropped. Chroma is covered in test_knowledge_handler.py.

    pytest -p no:warnings tests/handlers/test_knowledge_stores.py
'''

ACC, OTHER = "acc1", "acc2"
SRC = "src1"
COLLECTION = "kb_acc1_kb1"
VECTOR = [0.1, 0.2, 0.3]


def row(account, chunk):
    return {"accountId": account, "sourceId": SRC, "chunkId": chunk, "text": f"text {chunk}", "title": "T",
            "page": 2, "heading": "H", "tags": ["policy"]}


def ids(found):
    return [p.chunk_id for p in found]


async def query(store, mode="vector", **extra):
    return await store.query(collection=COLLECTION, vector=VECTOR, text="refund window", account_id=ACC,
                             source_ids=[SRC], limit=4, search={"search_mode": mode}, **extra)


class TestKnowledgeStores:

    async def test_opensearch(self):
        calls = []

        class Client:
            async def search(self, index, body):
                calls.append(body)
                return {"hits": {"hits": [{"_id": c, "_score": 1.0, "_source": row(a, c)}
                                          for a, c in ((ACC, "ok"), (OTHER, "foreign"))]}}

        store = build_store("opensearch", {"host": "h"}, client=Client())
        assert ids(await query(store, "keyword")) == ["ok"]
        assert calls[0]["query"]["bool"]["filter"][:2] == [{"term": {"accountId": ACC}}, {"terms": {"sourceId": [SRC]}}]

    async def test_qdrant(self):
        calls = []

        class Client:
            async def collection_exists(self, collection_name):
                return True

            async def query_points(self, **kwargs):
                calls.append(kwargs)
                return SimpleNamespace(points=[SimpleNamespace(id=c, score=0.9, payload=row(a, c), vector=None)
                                               for a, c in ((ACC, "ok"), (OTHER, "foreign"))])

        store = build_store("qdrant", {"url": "http://q"}, client=Client())
        assert ids(await query(store, params={"hnsw_ef": 64})) == ["ok"]
        must = calls[0]["query_filter"].must
        assert (must[0].key, must[0].match.value) == ("accountId", ACC)
        assert (must[1].key, must[1].match.any) == ("sourceId", [SRC])
        assert calls[0]["search_params"].hnsw_ef == 64

    async def test_pgvector(self):
        executed = []

        class Cursor:
            def __init__(self, query):
                self.query = query

            async def fetchone(self):
                return (True,)

            async def fetchall(self):
                return [(c, a, SRC, "T", 1, None, ["policy"], "text", 0.2) for a, c in ((ACC, "ok"), (OTHER, "foreign"))]

        class Tx:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        class Conn:
            def transaction(self):
                return Tx()

            async def execute(self, query, args=None):
                executed.append((query.as_string(None) if hasattr(query, "as_string") else query, args))
                return Cursor(query)

        store = build_store("pgvector", {"host": "h"}, client=Conn())
        assert ids(await query(store)) == ["ok"]
        sql_text, args = executed[-1]
        assert "account_id = %s AND source_id = ANY(%s)" in sql_text and args[1:3] == [ACC, [SRC]]
        assert any("hnsw.ef_search" in q for q, _ in executed)

    async def test_elasticsearch(self):
        calls = []

        class Client:
            async def search(self, **kwargs):
                calls.append(kwargs)
                return {"hits": {"hits": [{"_id": c, "_score": 0.9, "_source": row(a, c)}
                                          for a, c in ((ACC, "ok"), (OTHER, "foreign"))]}}

        store = build_store("elasticsearch", {"url": "http://e"}, client=Client())
        assert ids(await query(store)) == ["ok"]
        knn = calls[0]["knn"]
        assert knn["filter"]["bool"]["filter"][:2] == [{"term": {"accountId": ACC}}, {"terms": {"sourceId": [SRC]}}]
        assert knn["num_candidates"] == 100

    async def test_weaviate(self):
        calls = []

        class Query:
            async def near_vector(self, **kwargs):
                calls.append(kwargs)
                return SimpleNamespace(objects=[
                    SimpleNamespace(properties=row(a, c), uuid=c, vector=None,
                                    metadata=SimpleNamespace(distance=0.1, score=None))
                    for a, c in ((ACC, "ok"), (OTHER, "foreign"))])

        class Collections:
            async def exists(self, name):
                return True

            def get(self, name):
                calls.append(name)
                return SimpleNamespace(query=Query())

        store = build_store("weaviate", {"url": "http://w"}, client=SimpleNamespace(collections=Collections()))
        assert ids(await query(store)) == ["ok"]
        assert calls[0] == "Kb_acc1_kb1"
        account, sources = calls[1]["filters"].filters
        assert (account.target, account.value) == ("accountId", ACC)
        assert (sources.target, sources.value) == ("sourceId", [SRC])

    async def test_milvus(self):
        calls = []

        class Client:
            def has_collection(self, collection_name):
                return True

            def search(self, **kwargs):
                calls.append(kwargs)
                return [[{"id": c, "distance": 0.9, "entity": row(a, c)} for a, c in ((ACC, "ok"), (OTHER, "foreign"))]]

        store = build_store("milvus", {"uri": "http://m"}, client=Client())
        assert ids(await query(store)) == ["ok"]
        assert calls[0]["filter"] == "accountId == {account} and sourceId in {sources}"
        assert calls[0]["filter_params"] == {"account": ACC, "sources": [SRC]}
        assert calls[0]["search_params"]["params"] == {"ef": 64}

    async def test_redis(self):
        calls = []

        def doc(account, chunk):
            return SimpleNamespace(id=f"{COLLECTION}:{chunk}".encode(), dist=b"0.1",
                                   **{k: (",".join(v) if isinstance(v, list) else str(v)).encode()
                                      for k, v in row(account, chunk).items()})

        class FT:
            async def info(self):
                return {}

            async def search(self, q, query_params=None):
                calls.append((q.query_string(), query_params))
                return SimpleNamespace(docs=[doc(ACC, "ok"), doc(OTHER, "foreign")])

        store = build_store("redis", {"url": "redis://r"}, client=SimpleNamespace(ft=lambda name: FT()))
        assert ids(await query(store)) == ["ok"]
        qs, params = calls[0]
        assert qs.startswith(f"(@accountId:{{{ACC}}} @sourceId:{{{SRC}}})=>[KNN 4 @embedding $vec EF_RUNTIME $ef")
        assert params["ef"] == 10

    async def test_pinecone(self):
        calls = []

        class Index:
            def query(self, **kwargs):
                calls.append(kwargs)
                return {"matches": [{"id": c, "score": 0.9, "metadata": row(a, c)}
                                    for a, c in ((ACC, "ok"), (OTHER, "foreign"))]}

        class Client:
            def has_index(self, name):
                return True

            def Index(self, name="", host=""):
                return Index()

        store = build_store("pinecone", {"api_key": "test"}, client=Client())
        assert ids(await query(store)) == ["ok"]
        clauses = calls[0]["filter"]["$and"]
        assert {"accountId": {"$eq": ACC}} in clauses and {"sourceId": {"$in": [SRC]}} in clauses
        assert calls[0]["namespace"] == ACC

    async def test_lancedb(self):
        calls = []

        class Q:
            def __getattr__(self, name):
                def step(*args, **kwargs):
                    calls.append((name, args))
                    return self
                return step

            async def to_list(self):
                return [{**row(a, c), "_distance": 0.1} for a, c in ((ACC, "ok"), (OTHER, "foreign"))]

        class Table:
            def query(self):
                return Q()

        class DB:
            async def table_names(self):
                return [COLLECTION]

            async def open_table(self, name):
                return Table()

        store = build_store("lancedb", {"uri": "db://x"}, client=DB())
        assert ids(await query(store)) == ["ok"]
        where = dict(calls)["where"][0]
        assert where == f"accountId = '{ACC}' AND sourceId IN ('{SRC}')"
        assert ("nprobes", (20,)) in calls
