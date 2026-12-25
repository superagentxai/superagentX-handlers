import hashlib
import math
import os
import re
import uuid

import pytest

from superagentx_handlers.knowledge import build_store, ingest_document

'''
  Integration test against real stores (skipped unless KB_INTEGRATION=1). Local test servers:

    Chroma    localhost:8000                  (KB_CHROMA_PORT)
    Qdrant    docker kb-qdrant   localhost:6333
    PgVector  docker kb-pgvector localhost:5432, password from KB_PG_PASSWORD (local container only)
    Weaviate  docker kb-weaviate localhost:8081 (KB_WEAVIATE_URL), gRPC 50051
    Redis     docker kb-redis    localhost:6379
    LanceDB   local folder KB_LANCEDB_DIR (local folders need KNOWLEDGE_STORE_ALLOW_LOCAL=1, contract 9.3)

    The servers are on localhost, which the default host policy refuses (contract 9.7 N2), so the
    run also needs KNOWLEDGE_STORE_HOST_POLICY=any. Both variables are read once at import.

    KB_INTEGRATION=1 KNOWLEDGE_STORE_ALLOW_LOCAL=1 KNOWLEDGE_STORE_HOST_POLICY=any KB_PG_PASSWORD=... \
        pytest -p no:warnings tests/handlers/test_knowledge_integration.py

  For every store: ingest two accounts' documents, then check that search finds the right chunk,
  hybrid works where supported, delete_source removes chunks, and account B never sees account A.
'''

pytestmark = pytest.mark.skipif(os.getenv("KB_INTEGRATION") != "1", reason="set KB_INTEGRATION=1 to run")

DIM = 16
ACC_A, ACC_B = "a" * 24, "b" * 24
SRC_A, SRC_B = "1" * 24, "2" * 24
DOC_A = ["# Refunds\n\nRefunds are accepted within 30 days of purchase with the original receipt.\n\n"
         "# Shipping\n\nOrders ship from the Berlin warehouse within two business days."]
DOC_B = ["# Secrets\n\nAccount B keeps its refund policy private: refunds within 90 days."]
CHUNKING = {"strategy": "markdown", "chunk_size": 64, "chunk_overlap": 0, "min_chunk_size": 1}
EMBEDDING = {"embed_type": "openai", "embed_model": "fake-hash", "dimensions": DIM, "batch_size": 8}


def embed_text(text: str) -> list[float]:
    """Deterministic bag-of-words hash embedding: texts sharing words get close vectors."""
    vec = [0.0] * DIM
    for word in re.findall(r"\w+", text.lower()):
        vec[int(hashlib.md5(word.encode()).hexdigest(), 16) % DIM] += 1.0
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


async def embedder(texts):
    return [embed_text(t) for t in texts]


def stores():
    run = uuid.uuid4().hex[:8]
    lance_dir = os.getenv("KB_LANCEDB_DIR", "/private/tmp/claude-501/s/421392573572/scratchpad/lancedb")
    return [
        ("chroma", {"host": "localhost", "port": int(os.getenv("KB_CHROMA_PORT", "8000")), "use_ssl": False},
         {"metric": "cosine"}, False),
        ("qdrant", {"url": "http://localhost:6333"}, {"metric": "cosine", "sparse_bm25": True}, True),
        ("pgvector", {"host": "localhost", "port": 5432, "database": "postgres", "user": "postgres",
                      "password": os.getenv("KB_PG_PASSWORD"), "sslmode": "disable"},
         {"metric": "cosine", "index_type": "hnsw"}, True),
        ("weaviate", {"url": os.getenv("KB_WEAVIATE_URL", "http://localhost:8081"), "grpc_port": 50051},
         {"metric": "cosine"}, True),
        ("redis", {"url": "redis://localhost:6379"}, {"metric": "COSINE", "index_type": "HNSW"}, True),
        ("lancedb", {"uri": lance_dir}, {"metric": "cosine", "index_type": "flat"}, True),
    ], run


async def _drop(store_type, store, collection):
    """Remove the test collection so nothing is left behind (Chroma's server is shared)."""
    try:
        if store_type == "chroma":
            store._get_client().delete_collection(collection)
        elif store_type == "qdrant":
            await store._get_client().delete_collection(collection_name=collection)
        elif store_type == "pgvector":
            conn = await store._connect()
            await conn.execute(f'DROP TABLE IF EXISTS public."{collection}"')
            await conn.commit()
            await conn.close()
        elif store_type == "weaviate":
            client = await store._get_client()
            from superagentx_handlers.knowledge.adapters.weaviate import class_name
            await client.collections.delete(class_name(collection))
            await store.close()
        elif store_type == "redis":
            client = store._get_client()
            await client.ft(collection).dropindex(delete_documents=True)
            await client.aclose()
        elif store_type == "lancedb":
            db = await store._db()
            await db.drop_table(collection)
    except Exception as ex:  # cleanup must not hide the real failure
        print(f"cleanup {store_type}: {ex}")


async def test_ingest_search_delete_isolation():
    configs, run = stores()
    failures = []
    for store_type, connection, index, has_hybrid in configs:
        store = build_store(store_type, connection, index=index)
        # Both accounts share one collection here on purpose, to prove the account filter.
        collection = f"kbtest_{run}_{store_type}"
        try:
            await store.ping()
            for account, source, pages in ((ACC_A, SRC_A, DOC_A), (ACC_B, SRC_B, DOC_B)):
                res = await ingest_document(store=store, embedder=embedder, collection=collection,
                                            account_id=account, knowledge_base_id="c" * 24, source_id=source,
                                            title=f"Policy {account[0]}", pages=pages, chunking=CHUNKING,
                                            embedding=EMBEDDING, index=index, tags=["policy"])
                assert res.chunks >= 1 and res.tokens > 0

            question = "How many days for refunds with the receipt?"
            vector = embed_text(question)
            base = dict(collection=collection, vector=vector, text=question, limit=3, params={})

            hits = await store.query(account_id=ACC_A, source_ids=[SRC_A, SRC_B], search={"search_mode": "vector"},
                                     **base)
            assert hits and hits[0].heading == "Refunds" and "30 days" in hits[0].text, hits
            assert all(h.account_id == ACC_A for h in hits)

            # Account B asks for A's source too: it must never see A's chunks.
            b_hits = await store.query(account_id=ACC_B, source_ids=[SRC_A, SRC_B],
                                       search={"search_mode": "vector"}, **base)
            assert b_hits and all(h.account_id == ACC_B and h.source_id == SRC_B for h in b_hits), b_hits

            if has_hybrid:
                for search in ({"search_mode": "keyword"},
                               {"search_mode": "hybrid", "fusion": "rrf", "rrf_k": 60},
                               {"search_mode": "hybrid", "fusion": "weighted", "hybrid_alpha": 0.3}):
                    found = await store.query(account_id=ACC_A, source_ids=[SRC_A], search=search, **base)
                    assert found and "30 days" in found[0].text, (search, found)
                    assert all(h.account_id == ACC_A for h in found)
                mmr = await store.query(account_id=ACC_A, source_ids=[SRC_A],
                                        search={"search_mode": "vector", "mmr": True, "fetch_k": 5}, **base)
                assert mmr and all(h.account_id == ACC_A for h in mmr)

            deleted = await store.delete_source(collection=collection, account_id=ACC_A, source_id=SRC_A)
            assert deleted >= 1
            gone = await store.query(account_id=ACC_A, source_ids=[SRC_A], search={"search_mode": "vector"}, **base)
            assert gone == [], gone
            still_b = await store.query(account_id=ACC_B, source_ids=[SRC_B], search={"search_mode": "vector"},
                                        **base)
            assert still_b, "deleting A's source must not touch B"
            print(f"{store_type}: ok")
        except Exception as ex:
            failures.append(f"{store_type}: {type(ex).__name__}: {ex}")
        finally:
            await _drop(store_type, store, collection)
    assert not failures, "\n".join(failures)
