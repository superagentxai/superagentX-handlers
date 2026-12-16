"""KnowledgeHandler: search the tenant's knowledge base (plan section 9.19.2).

Used as an ordinary Task step in the Workflow IDE: the step's output (passages and citations)
is given to the next AI step, which answers from it.

Tenant isolation: the account and the store connection come from the platform through
environment variables set on the runtime, never from the model or the agent definition:

    KNOWLEDGE_ACCOUNT_ID         required; the tenant (account) this run belongs to
    KNOWLEDGE_STORE              chroma (default) | opensearch
    KNOWLEDGE_STORE_HOST, KNOWLEDGE_STORE_PORT, KNOWLEDGE_STORE_TOKEN, KNOWLEDGE_STORE_SSL
    KNOWLEDGE_COLLECTION_PREFIX  default "kb_"; the collection is <prefix><accountId>
    KNOWLEDGE_EMBED_MODEL, KNOWLEDGE_EMBED_TYPE   must match the model used at ingest

The only arguments the model can pass are the question, how many passages and a minimum score.
"""
import logging
import os
import re
from typing import Any, Awaitable, Callable

from superagentx.handler.base import BaseHandler
from superagentx.handler.decorators import tool

from .stores import KnowledgeStore, Passage, StoreConfig, build_store

logger = logging.getLogger(__name__)

ACCOUNT_ID_RE = re.compile(r"^[A-Za-z0-9]{1,64}$")
MAX_TOP_K = 20
DEFAULT_TOP_K = 4
MAX_QUERY_CHARS = 2000
MAX_PASSAGE_CHARS = 2000
MAX_SNIPPET_CHARS = 300

Embedder = Callable[[str], Awaitable[list[float]]]


def _env(name: str, default: str | None = None) -> str | None:
    value = os.getenv(name)
    return value if value not in (None, "") else default


def _as_list(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return [str(v).strip() for v in value if str(v).strip()]


def _error(message: str) -> dict:
    return {"error": {"code": "invalid_request", "message": message}, "passages": [], "citations": [], "kbMiss": True}


class KnowledgeHandler(BaseHandler):

    def __init__(
            self,
            source_ids: list[str] | str | None = None,
            top_k: int = DEFAULT_TOP_K,
            min_score: float | None = None,
            account_id: str | None = None,
            store: KnowledgeStore | None = None,
            embedder: Embedder | None = None
    ):
        super().__init__()
        platform_account = _env("KNOWLEDGE_ACCOUNT_ID")
        if not platform_account or not ACCOUNT_ID_RE.match(platform_account):
            raise ValueError("KNOWLEDGE_ACCOUNT_ID is not set by the platform; knowledge search is unavailable.")
        if account_id and account_id != platform_account:
            raise ValueError("account_id does not match the account of this run.")
        self._account_id = platform_account
        self._collection = f"{_env('KNOWLEDGE_COLLECTION_PREFIX', 'kb_')}{platform_account}"
        self._source_ids = _as_list(source_ids)
        self._top_k = top_k
        self._min_score = min_score
        self._store = store or build_store(StoreConfig(
            store_type=_env("KNOWLEDGE_STORE", "chroma"),
            host=_env("KNOWLEDGE_STORE_HOST"),
            port=int(_env("KNOWLEDGE_STORE_PORT")) if _env("KNOWLEDGE_STORE_PORT") else None,
            token=_env("KNOWLEDGE_STORE_TOKEN"),
            use_ssl=(_env("KNOWLEDGE_STORE_SSL", "false").lower() == "true"),
        ))
        self._embedder = embedder

    @property
    def collection(self) -> str:
        return self._collection

    async def _embed(self, text: str) -> list[float]:
        if self._embedder is None:
            from superagentx.llm import LLMClient
            from superagentx.vector_stores.constants import DEFAULT_EMBED_MODEL, DEFAULT_EMBED_TYPE
            client = LLMClient(llm_config={
                "model": _env("KNOWLEDGE_EMBED_MODEL", DEFAULT_EMBED_MODEL),
                "llm_type": _env("KNOWLEDGE_EMBED_TYPE", DEFAULT_EMBED_TYPE),
            })
            self._embedder = lambda t: client.aembed(text=t)
        vector = await self._embedder(text)
        # Some clients return [[...]] for a single text.
        if vector and isinstance(vector[0], list):
            vector = vector[0]
        return vector

    @tool
    async def search(
            self,
            query: str,
            top_k: int | None = None,
            min_score: float | None = None
    ) -> dict:
        """
        Search the organisation's knowledge base for passages that answer the question.

        Args:
            query (str): The question or text to look up.
            top_k (int, optional): How many passages to return (1 to 20). Defaults to 4.
            min_score (float, optional): Drop passages scoring below this (0 to 1 for Chroma).

        Returns:
            dict: {"passages": [{sourceId, chunkId, title, text, score}],
                   "citations": [{sourceId, chunkId, snippet}],
                   "kbMiss": bool}
        """
        if not isinstance(query, str) or not query.strip():
            return _error("query is required")
        query = query.strip()[:MAX_QUERY_CHARS]
        try:
            limit = int(top_k if top_k is not None else self._top_k)
        except (TypeError, ValueError):
            return _error("top_k must be a number")
        limit = max(1, min(MAX_TOP_K, limit))
        threshold = min_score if min_score is not None else self._min_score

        if not self._source_ids:
            logger.info("No knowledge sources selected for this install; nothing to search")
            return {"passages": [], "citations": [], "kbMiss": True}

        vector = await self._embed(query)
        found: list[Passage] = await self._store.query(
            collection=self._collection,
            vector=vector,
            account_id=self._account_id,
            source_ids=self._source_ids,
            limit=limit,
        )

        allowed = set(self._source_ids)
        kept = []
        dropped = 0
        for p in found:
            # Defence in depth: never return a passage of another account or another source,
            # even if the store's filter was misconfigured.
            if p.account_id != self._account_id or p.source_id not in allowed:
                dropped += 1
                continue
            if threshold is not None and p.score < float(threshold):
                continue
            kept.append(p)
        if dropped:
            logger.warning("Dropped %d passage(s) outside this account's selected sources", dropped)

        kept.sort(key=lambda p: p.score, reverse=True)
        kept = kept[:limit]
        passages = [{
            "sourceId": p.source_id,
            "chunkId": p.chunk_id,
            "title": p.title,
            "text": (p.text or "")[:MAX_PASSAGE_CHARS],
            "score": p.score,
        } for p in kept]
        citations = [{
            "sourceId": p.source_id,
            "chunkId": p.chunk_id,
            "snippet": (p.text or "")[:MAX_SNIPPET_CHARS],
        } for p in kept]
        return {"passages": passages, "citations": citations, "kbMiss": not passages}
