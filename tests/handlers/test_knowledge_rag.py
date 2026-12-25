import logging
from pathlib import Path

import pytest

from superagentx_handlers.knowledge import (KnowledgeHandler, Passage, chunk_document, ingest_document,
                                            reset_runtime, set_runtime, validate_settings)

logger = logging.getLogger(__name__)

'''
  Run Pytest (no network):

    pytest -p no:warnings tests/handlers/test_knowledge_rag.py

  The catalogue test compares the packaged copy with the contract file when the workspace is next to
  this repo (KB_CONTRACT_CATALOG overrides the path).
'''

PACKAGE_CATALOG = Path(__file__).resolve().parents[2] / "superagentx_handlers" / "knowledge" / "vector_store_catalog.json"
CONTRACT_CATALOG = Path(__file__).resolve().parents[3] / "xray-workspace" / "plans" / "contracts" / "vector_store_catalog.json"
ACC = "acc1"


class TestKnowledgeRag:

    def test_catalogue(self):
        import os
        contract = Path(os.getenv("KB_CONTRACT_CATALOG", CONTRACT_CATALOG))
        if contract.exists():
            assert PACKAGE_CATALOG.read_bytes() == contract.read_bytes()
        assert validate_settings("search", {}, "qdrant")["top_k"] == 4
        for kind, values, store in (("connection", {"url": "http://q", "colour": "red"}, "qdrant"),
                                    ("index", {"hnsw_m": 1000}, "qdrant"),
                                    ("search", {"search_mode": "keyword"}, "chroma")):
            with pytest.raises(ValueError):
                validate_settings(kind, values, store)

    def test_chunking(self):
        page1 = ("# Refunds\n\n" + "Refunds are accepted within 30 days. " * 30 +
                 "\n\n| plan | days |\n| basic | 30 |\n| gold | 90 |\n\n# Shipping\n\nOrders ship in two days.")
        drafts = chunk_document(pages=[page1, "Second page text."], title="Policy",
                                settings={"strategy": "markdown", "chunk_size": 64, "chunk_overlap": 8,
                                          "min_chunk_size": 4})
        assert len(drafts) > 3
        assert drafts[0].page == 1 and drafts[0].heading == "Refunds"
        assert any("| basic | 30 |\n| gold | 90 |" in d.text for d in drafts)  # table kept whole
        assert any(d.heading == "Shipping" and "two days" in d.text for d in drafts)
        assert drafts[-1].page == 2
        with pytest.raises(ValueError):
            chunk_document(pages=["x"], title="t", settings={"chunk_size": 64, "chunk_overlap": 64})

    async def test_ingest(self):
        calls = []

        class FakeStore:
            async def ensure_index(self, **kwargs):
                calls.append(("ensure_index", kwargs))

            async def delete_source(self, **kwargs):
                calls.append(("delete_source", kwargs))
                return 3

            async def upsert(self, **kwargs):
                calls.append(("upsert", kwargs))
                return len(kwargs["chunks"])

        async def embedder(texts):
            return [[float(len(t))] + [1.0] * 7 for t in texts]

        res = await ingest_document(
            store=FakeStore(), embedder=embedder, collection="kb_acc1_kb1", account_id=ACC,
            knowledge_base_id="kb1", source_id="src1", title="Policy", pages=["Refunds within 30 days.\n\nMore."],
            chunking={"strategy": "paragraph", "chunk_size": 64, "chunk_overlap": 0, "min_chunk_size": 1},
            embedding={"embed_model": "m", "dimensions": 8, "batch_size": 1}, index={"metric": "cosine"},
            tags=["policy"])
        assert [c[0] for c in calls] == ["ensure_index", "delete_source", "upsert"]  # old chunks deleted first
        assert calls[0][1]["dimension"] == 8
        chunk = calls[2][1]["chunks"][0]
        assert chunk.chunk_id == "src1-0"
        assert chunk.metadata == {"accountId": ACC, "knowledgeBaseId": "kb1", "sourceId": "src1",
                                  "chunkId": "src1-0", "title": "Policy", "page": 1, "heading": None,
                                  "tags": ["policy"]}
        assert res.chunks == len(calls[2][1]["vectors"]) and res.tokens > 0

    async def test_runtime_handler(self, monkeypatch):
        monkeypatch.delenv("KNOWLEDGE_ACCOUNT_ID", raising=False)
        calls = []

        class FakeStore:
            async def query(self, **kwargs):
                calls.append(kwargs)
                return [Passage(source_id="src1", chunk_id="c1", text="ok", score=0.9, account_id=ACC, page=3),
                        Passage(source_id="src1", chunk_id="c2", text="foreign", score=0.99, account_id="acc2")]

        async def embed(text):
            return [0.1, 0.2]

        attrs = dict(knowledge_base_id="kb1", source_ids="src1", search_mode="hybrid", fusion="rrf",
                     hybrid_alpha=0.7,  # applies to weighted fusion only: ignored, not refused
                     search_params="hnsw_ef=128;exact=true")
        # No runtime yet: the handler is created, and a search says why it cannot run.
        handler = KnowledgeHandler._for_tests(store=FakeStore(), embedder=embed, **attrs)
        assert (await handler.search(query="refunds"))["error"]["message"] == "The knowledge base is not configured for this run."
        every = KnowledgeHandler._for_tests(store=FakeStore(), embedder=embed, **dict(attrs, source_ids=""))
        stale = KnowledgeHandler._for_tests(store=FakeStore(), embedder=embed, **dict(attrs, source_ids="src1,gone"))

        base = {"storeType": "qdrant", "collection": "kb_acc1_kb1", "connection": {"url": "http://q"},
                "index": {}, "embedding": {"embed_model": "m", "dimensions": 2},
                "sourceIds": ["src1", "src2"]}  # the base's READY sources
        token = set_runtime({"accountId": ACC, "bases": {"kb1": base}})
        try:
            result = await handler.search(query="refunds")
            assert [p["chunkId"] for p in result["passages"]] == ["c1"] and result["passages"][0]["page"] == 3
            call = calls[0]
            assert (call["collection"], call["account_id"], call["source_ids"]) == ("kb_acc1_kb1", ACC, ["src1"])
            assert call["params"] == {"hnsw_ef": 128, "exact": True}
            assert call["search"]["search_mode"] == "hybrid" and call["text"] == "refunds"

            # No sources picked on the step = every READY source of the base; a picked id outside it is dropped.
            await every.search(query="refunds")
            assert calls[-1]["source_ids"] == ["src1", "src2"]
            await stale.search(query="refunds")
            assert calls[-1]["source_ids"] == ["src1"]

            for bad in (dict(attrs, knowledge_base_id="kb-other"),            # not this account's base
                        dict(attrs, search_params="hnsw_ef=1=2"),             # '=' inside a value
                        dict(attrs, search_params="nprobe=4"),                # not a Qdrant search parameter
                        dict(attrs, account_id="acc2")):                      # agent cannot pick the account
                with pytest.raises(ValueError):
                    KnowledgeHandler(**bad)
        finally:
            reset_runtime(token)
