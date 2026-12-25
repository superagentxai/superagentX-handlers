"""Per-run knowledge configuration (RAG contract sections 3 and 7).

The runtime (sagentx-cli-worker) fetches the account's knowledge bases from the API's internal endpoint
and calls `set_runtime` around a run; `KnowledgeHandler(knowledge_base_id=...)` reads it with
`current_runtime()` when it searches. Never set from the model or the workflow definition.

    config = {"accountId": str,
              "bases": {kbId: {"storeType", "collection", "connection", "index", "embedding"}}}

The value is held in a contextvar, so concurrent runs (asyncio tasks) never see each other's config.
"""
import contextvars

_RUNTIME: contextvars.ContextVar[dict | None] = contextvars.ContextVar("knowledge_runtime", default=None)


def set_runtime(config: dict) -> contextvars.Token:
    if not isinstance(config, dict) or not config.get("accountId") or not isinstance(config.get("bases") or {}, dict):
        raise ValueError("Knowledge runtime config needs 'accountId' and a 'bases' map.")
    return _RUNTIME.set(config)


def reset_runtime(token: contextvars.Token) -> None:
    _RUNTIME.reset(token)


def current_runtime() -> dict | None:
    return _RUNTIME.get()
