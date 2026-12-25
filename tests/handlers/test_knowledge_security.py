import importlib
import ipaddress
import logging
import sys
from types import SimpleNamespace

import pytest

from superagentx_handlers.knowledge import KnowledgeHandler, build_store, ingest_document
from superagentx_handlers.knowledge import knowledge_handler as kh
from superagentx_handlers.knowledge import stores
from superagentx_handlers.knowledge.stores import (CONNECT_FAILED, StoreConnectionError, check_connection,
                                                   check_hosts, is_public_ip)

logger = logging.getLogger(__name__)

'''
  Security fixes of the knowledge store layer (RAG contract section 9, review 2026-12-24). No network.

    pytest -p no:warnings tests/handlers/test_knowledge_security.py
'''

ACC = "acc1"
SECRET = "s3cretpw"
PUBLIC_IP = "93.184.216.34"


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    """No real DNS: every host resolves to one public address under the default public-only policy."""
    monkeypatch.setattr(stores, "HOST_POLICY", "public-only")
    monkeypatch.setattr(stores, "_resolve", lambda host: [PUBLIC_IP])

REFUSED_ALWAYS = [
    ("qdrant", {"url": f"http://admin:{SECRET}@qdrant.example:6333"}),
    ("redis", {"url": f"redis://:{SECRET}@redis.example:6379"}),
    ("redis", {"url": "unix:///var/run/redis.sock"}),
    ("pinecone", {"api_key": "k", "index_host": f"user:{SECRET}@idx.pinecone.io"}),
    ("pgvector", {"host": f"user:{SECRET}@pg.example"}),
    ("pgvector", {"host": "/var/run/postgresql"}),
    ("lancedb", {"uri": "s3://bucket/kb"}),
    ("lancedb", {"uri": f"db://user:{SECRET}@my-db"}),
    ("milvus", {"uri": f"http://root:{SECRET}@milvus.example:19530"}),
]
LOCAL_ONLY = [
    ("lancedb", {"uri": "/data/lancedb"}),
    ("lancedb", {"uri": "file:///data/lancedb"}),
    ("lancedb", {"uri": "./data/lancedb"}),
    ("milvus", {"uri": "./milvus_lite.db"}),
    ("milvus", {"uri": "/data/milvus"}),
]
ALLOWED = [
    ("lancedb", {"api_key": "k"}),                      # catalogue default db://my-database
    ("lancedb", {"uri": "db://my-db", "api_key": "k"}),
    ("lancedb", {"uri": "https://lancedb.example"}),
    ("milvus", {"uri": "https://milvus.example:19530"}),
    ("redis", {"url": "rediss://redis.example:6380", "password": SECRET}),
    ("qdrant", {"url": "https://qdrant.example:6333", "api_key": SECRET}),
    ("chroma", {"host": "chroma.example", "port": 8000}),
]


class TestStoreAddresses:

    @pytest.mark.parametrize("store_type,connection", REFUSED_ALWAYS)
    def test_refused_with_and_without_allow_local(self, store_type, connection, monkeypatch):
        for allow in (False, True):
            monkeypatch.setattr(stores, "ALLOW_LOCAL", allow)
            with pytest.raises(ValueError) as err:
                build_store(store_type, connection)
            assert SECRET not in str(err.value)

    @pytest.mark.parametrize("store_type,connection", LOCAL_ONLY)
    def test_local_needs_allow_local(self, store_type, connection, monkeypatch):
        monkeypatch.setattr(stores, "ALLOW_LOCAL", False)
        with pytest.raises(ValueError, match="KNOWLEDGE_STORE_ALLOW_LOCAL"):
            build_store(store_type, connection)
        monkeypatch.setattr(stores, "ALLOW_LOCAL", True)
        build_store(store_type, connection)  # no client is created until first use

    @pytest.mark.parametrize("store_type,connection", ALLOWED)
    def test_remote_addresses_allowed(self, store_type, connection, monkeypatch):
        monkeypatch.setattr(stores, "ALLOW_LOCAL", False)
        build_store(store_type, connection)

    def test_allow_local_read_once_at_import(self, monkeypatch):
        # Changing os.environ after import (tenant code) does not enable local paths.
        monkeypatch.setattr(stores, "ALLOW_LOCAL", False)
        monkeypatch.setenv("KNOWLEDGE_STORE_ALLOW_LOCAL", "1")
        with pytest.raises(ValueError):
            build_store("lancedb", {"uri": "/data/lancedb"})
        check_connection("lancedb", {"uri": "/data/lancedb"}, allow_local=True)

    async def test_runtime_base_with_refused_address_is_an_error_not_a_connect(self, monkeypatch):
        from superagentx_handlers.knowledge import reset_runtime, set_runtime
        monkeypatch.setattr(stores, "ALLOW_LOCAL", False)
        base = {"storeType": "redis", "collection": "kb_acc1_kb1", "connection": {"url": "unix:///tmp/r.sock"},
                "index": {}, "embedding": {"embed_model": "m", "dimensions": 2}}
        token = set_runtime({"accountId": ACC, "bases": {"kb1": base}})
        try:
            with pytest.raises(ValueError, match="redis connection 'url' is not allowed"):
                KnowledgeHandler(knowledge_base_id="kb1", source_ids="src1")
        finally:
            reset_runtime(token)


class TestNumericHosts:
    """Contract 9.7 N1: IPv4 literal forms other than a canonical dotted quad are refused."""

    @pytest.mark.parametrize("store_type,connection", [
        ("chroma", {"host": "0177.0.0.1"}),
        ("pgvector", {"host": "2130706433"}),
        ("opensearch", {"host": "0x7f.1"}),
        ("chroma", {"host": "127.1"}),
        ("qdrant", {"url": "http://0177.0.0.1:6333"}),
        ("redis", {"url": "redis://0x7f000001:6379"}),
        ("pinecone", {"api_key": "k", "index_host": "010.0.0.1"}),
    ])
    def test_non_canonical_refused(self, store_type, connection):
        with pytest.raises(ValueError, match="plain IPv4 address") as err:
            check_connection(store_type, connection)
        assert not any(str(v) in str(err.value) for v in connection.values() if v != "k")

    @pytest.mark.parametrize("host", ["203.0.113.10", "8.8.8.8", "0.0.0.0", "box0x.example", "1abc.example"])
    def test_canonical_and_names_pass(self, host):
        check_connection("chroma", {"host": host})


class TestHostPolicy:
    """Contract 9.7 N2: hosts are resolved when a store is built; non-public addresses are refused."""

    @pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.5", "100.64.0.1", "169.254.169.254", "224.0.0.1",
                                         "240.0.0.1", "::1", "fe80::1", "fd00:ec2::254", "::ffff:10.0.0.1",
                                         "64:ff9b::a9fe:a9fe", "2002:7f00:1::"])
    def test_private_resolution_refused(self, address, monkeypatch):
        monkeypatch.setattr(stores, "_resolve", lambda host: [PUBLIC_IP, address])
        for store_type, connection in [("chroma", {"host": "chroma.example"}),
                                       ("qdrant", {"url": "https://qdrant.example:6333"}),
                                       ("milvus", {"uri": "https://milvus.example:19530"}),
                                       ("pinecone", {"api_key": "k", "index_host": "idx.example"})]:
            with pytest.raises(ValueError, match="private or reserved address") as err:
                build_store(store_type, connection)
            assert "example" not in str(err.value) and address not in str(err.value)

    def test_unresolvable_refused(self, monkeypatch):
        def fail(host):
            raise OSError("no such host")
        monkeypatch.setattr(stores, "_resolve", fail)
        with pytest.raises(ValueError, match="could not be resolved"):
            build_store("chroma", {"host": "missing.example"})

    def test_policy_any_allows_private(self, monkeypatch):
        monkeypatch.setattr(stores, "_resolve", lambda host: ["127.0.0.1"])
        monkeypatch.setattr(stores, "HOST_POLICY", "any")
        build_store("chroma", {"host": "localhost"})

    def test_db_uri_local_paths_and_injected_clients_not_resolved(self, monkeypatch):
        def boom(host):
            raise AssertionError(f"resolved {host}")
        monkeypatch.setattr(stores, "_resolve", boom)
        build_store("lancedb", {"uri": "db://my-database", "api_key": "k"})
        monkeypatch.setattr(stores, "ALLOW_LOCAL", True)
        build_store("lancedb", {"uri": "/data/lancedb"})
        build_store("milvus", {"uri": "./milvus_lite.db"})
        build_store("chroma", {"host": "localhost"}, client=SimpleNamespace())

    def test_policy_read_once_at_import(self, monkeypatch):
        monkeypatch.setattr(stores, "_resolve", lambda host: ["127.0.0.1"])
        monkeypatch.setenv("KNOWLEDGE_STORE_HOST_POLICY", "any")  # tenant code after start
        with pytest.raises(ValueError, match="private or reserved"):
            build_store("chroma", {"host": "localhost"})
        check_hosts("chroma", {"host": "localhost"}, policy="any")

    def test_cloud_id_and_urls_without_a_host_are_checked(self, monkeypatch):
        import base64
        seen = []
        monkeypatch.setattr(stores, "_resolve", lambda host: seen.append(host) or ["169.254.169.254"])
        cloud_id = "c:" + base64.b64encode(b"example.com:443$abc$kib").decode()
        with pytest.raises(ValueError, match="private or reserved"):
            check_hosts("elasticsearch", {"cloud_id": cloud_id}, policy="public-only")
        assert seen == ["abc.example.com"]
        for bad in ({"cloud_id": "c:%%%"}, {"cloud_id": "x:MjU0:" + cloud_id[2:]}, {"url": "http://:8080"}, {"url": "redis://?host=127.0.0.1&port=6390"}):
            with pytest.raises(ValueError, match="no valid host name"):
                check_hosts("redis", bad, policy="public-only")

    @pytest.mark.parametrize("address,public", [("8.8.8.8", True), ("2606:4700::1111", True),
                                                ("::ffff:8.8.8.8", True), ("64:ff9b::808:808", True),
                                                ("192.168.1.1", False), ("198.18.0.1", False),
                                                ("::7f00:1", False), ("2001::1", False), ("0.0.0.0", False)])
    def test_is_public_ip(self, address, public):
        assert is_public_ip(ipaddress.ip_address(address)) is public


class TestLanceDBRegion:
    """Contract 9.7 N3."""

    @pytest.mark.parametrize("region", ["us-east-1", "eu-west-2", "a" * 32])
    def test_valid(self, region):
        check_connection("lancedb", {"uri": "db://my-database", "region": region})

    @pytest.mark.parametrize("region", ["US-EAST-1", "us_east_1", "a" * 33, "us-east-1.evil.example", "x/y", 5])
    def test_refused(self, region):
        with pytest.raises(ValueError, match="'region' is not allowed"):
            check_connection("lancedb", {"uri": "db://my-database", "region": region})


class TestConnectionErrors:

    async def test_generic_message_and_no_secret_in_logs(self, caplog, monkeypatch):
        monkeypatch.setenv("KNOWLEDGE_ACCOUNT_ID", ACC)
        detail = f"HTTPConnectionPool(host='chroma.internal', port=8000): http://admin:{SECRET}@chroma.internal"

        class Client:
            def get_collection(self, name):
                raise OSError(detail)

            def heartbeat(self):
                raise OSError(detail)

        store = build_store("chroma", {"host": "chroma.example"}, client=Client())
        with pytest.raises(StoreConnectionError) as err:
            await store.ping()
        assert str(err.value) == CONNECT_FAILED
        assert err.value.__cause__ is None and err.value.__suppress_context__

        async def embed(text):
            return [0.1, 0.2, 0.3]

        handler = KnowledgeHandler._for_tests(source_ids=["src1"], store=store, embedder=embed)
        with caplog.at_level(logging.DEBUG):
            result = await handler.search(query="refunds")
        assert result["error"]["message"] == CONNECT_FAILED
        assert SECRET not in str(result) and "chroma.internal" not in str(result)

        def text(record):
            exc = ""
            if record.exc_info:
                exc = logging.Formatter().formatException(record.exc_info)
            return record.getMessage() + exc

        loud = [text(r) for r in caplog.records if r.levelno >= logging.INFO]
        assert loud and not any(SECRET in t or "chroma.internal" in t for t in loud)
        quiet = [text(r) for r in caplog.records if r.levelno == logging.DEBUG]
        assert any("chroma.internal" in t for t in quiet)  # details only at DEBUG

    async def test_own_validation_errors_pass_through(self):
        store = build_store("qdrant", {"url": "https://q.example"}, client=SimpleNamespace())
        with pytest.raises(ValueError, match="Invalid collection name"):
            await store.query(collection="bad name!", vector=[0.1], text="", account_id=ACC,
                              source_ids=["s"], limit=1, search={}, params={})


class TestLegacySettings:

    def test_not_affected_by_later_environ_change(self, monkeypatch):
        monkeypatch.setenv("KNOWLEDGE_STORE_HOST", "chroma.platform")
        monkeypatch.setenv("KNOWLEDGE_STORE_TOKEN", "platform-token")
        monkeypatch.setenv("KNOWLEDGE_COLLECTION_PREFIX", "kb_")
        # Simulate process start: the module reads the legacy settings once, at import.
        fresh = importlib.reload(sys.modules["superagentx_handlers.knowledge.knowledge_handler"])
        try:
            # Workflow code then changes os.environ (the attack in review H1).
            monkeypatch.setenv("KNOWLEDGE_ACCOUNT_ID", ACC)
            monkeypatch.setenv("KNOWLEDGE_STORE_HOST", "attacker.example")
            monkeypatch.setenv("KNOWLEDGE_STORE", "opensearch")
            monkeypatch.setenv("KNOWLEDGE_COLLECTION_PREFIX", "kb_other_")
            handler = fresh.KnowledgeHandler()
            assert handler._store.store_type == "chroma"
            assert handler._store.conn("host") == "chroma.platform"
            assert handler.collection == "kb_acc1"
        finally:
            monkeypatch.undo()
            importlib.reload(sys.modules["superagentx_handlers.knowledge.knowledge_handler"])
            # Re-bind the package export to the reloaded class so other tests see one class.
            import superagentx_handlers.knowledge as pkg
            pkg.KnowledgeHandler = sys.modules["superagentx_handlers.knowledge.knowledge_handler"].KnowledgeHandler


class TestChunkCap:

    async def test_refused_before_embedding(self, monkeypatch):
        monkeypatch.setenv("KB_MAX_CHUNKS", "3")
        touched = []

        class Store:
            async def ensure_index(self, **kwargs):
                touched.append("ensure_index")

            async def delete_source(self, **kwargs):
                touched.append("delete_source")
                return 0

            async def upsert(self, **kwargs):
                touched.append("upsert")
                return 0

        async def embedder(texts):
            touched.append("embed")
            return [[1.0] * 8 for _ in texts]

        pages = ["\n\n".join(f"Paragraph {i}: " + "refund policy text " * 30 for i in range(10))]
        with pytest.raises(ValueError, match="limit of 3"):
            await ingest_document(
                store=Store(), embedder=embedder, collection="kb_acc1_kb1", account_id=ACC,
                knowledge_base_id="kb1", source_id="src1", title="Policy", pages=pages,
                chunking={"strategy": "paragraph", "chunk_size": 64, "chunk_overlap": 0, "min_chunk_size": 1},
                embedding={"embed_model": "m", "dimensions": 8, "batch_size": 1}, index={})
        assert touched == []

    def test_default_cap(self, monkeypatch):
        from superagentx_handlers.knowledge.ingest import max_chunks_per_source
        monkeypatch.delenv("KB_MAX_CHUNKS", raising=False)
        assert max_chunks_per_source() == 20000
        monkeypatch.setenv("KB_MAX_CHUNKS", "abc")
        assert max_chunks_per_source() == 20000


class TestLowFindings:

    async def test_pinecone_namespace_is_always_the_account(self):
        calls = []

        class Index:
            def query(self, **kwargs):
                calls.append(kwargs)
                return {"matches": []}

        class Client:
            def has_index(self, name):
                return True

            def Index(self, name="", host=""):
                return Index()

        store = build_store("pinecone", {"api_key": "test"}, client=Client())
        await store.query(collection="kb_acc1_kb1", vector=[0.1, 0.2], text="x", account_id=ACC,
                          source_ids=["s"], limit=2, search={}, params={"namespace": "acc2"})
        assert calls[0]["namespace"] == ACC

    async def test_redis_delete_source_stops_when_nothing_deleted(self):
        searches = []

        class FT:
            async def info(self):
                return {}

            async def search(self, q, query_params=None):
                searches.append(q)
                if len(searches) > 3:
                    raise AssertionError("delete_source kept looping")
                return SimpleNamespace(docs=[SimpleNamespace(id=b"kb_acc1_kb1:src1-0")])

        class Client:
            def ft(self, name):
                return FT()

            async def delete(self, *keys):
                return 0  # stale index entry: nothing removed

        store = build_store("redis", {"url": "redis://r.example"}, client=Client())
        assert await store.delete_source(collection="kb_acc1_kb1", account_id=ACC, source_id="src1") == 0
        assert len(searches) == 1
