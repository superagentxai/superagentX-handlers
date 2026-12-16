"""Vector store adapters for the knowledge lookup (plan section 9.19.2).

One small interface, `KnowledgeStore.query`, with one adapter per supported database.
Chroma is the default; OpenSearch is the second supported store. A new database is one
more adapter class registered in `STORE_TYPES`.

Adapters never choose the collection or the filter themselves: the handler passes the
tenant collection and the account/source filter, which come from the platform, not the model.
Client libraries are imported lazily so the package imports without them installed.
"""
import logging
from dataclasses import dataclass, field
from typing import Any, Protocol

logger = logging.getLogger(__name__)


@dataclass
class Passage:
    source_id: str | None
    chunk_id: str | None
    text: str
    score: float
    account_id: str | None = None
    title: str | None = None


@dataclass
class StoreConfig:
    store_type: str = "chroma"
    host: str | None = None
    port: int | None = None
    token: str | None = field(default=None, repr=False)
    use_ssl: bool = True


class KnowledgeStore(Protocol):
    async def query(
            self,
            *,
            collection: str,
            vector: list[float],
            account_id: str,
            source_ids: list[str],
            limit: int
    ) -> list[Passage]:
        ...


def _meta(meta: dict | None, *keys: str) -> Any:
    meta = meta or {}
    for key in keys:
        if meta.get(key) is not None:
            return meta[key]
    return None


class ChromaKnowledgeStore:
    """Chroma server (HTTP mode). Collections must use cosine distance; score = 1 - distance."""

    def __init__(self, config: StoreConfig, client: Any = None):
        self._config = config
        self._client = client

    def _get_client(self):
        if self._client is None:
            import chromadb  # lazy: only needed when Chroma is the configured store
            headers = {"Authorization": f"Bearer {self._config.token}"} if self._config.token else None
            self._client = chromadb.HttpClient(
                host=self._config.host or "localhost",
                port=int(self._config.port or 8000),
                ssl=self._config.use_ssl,
                headers=headers,
            )
        return self._client

    async def query(self, *, collection, vector, account_id, source_ids, limit):
        from superagentx.utils.helper import sync_to_async
        client = self._get_client()
        try:
            col = await sync_to_async(client.get_collection, name=collection)
        except Exception as ex:
            # Only a missing collection (nothing ingested yet) means "no results"; anything else
            # (auth, network) is a real failure and is raised to the handler.
            if "does not exist" in str(ex).lower() or type(ex).__name__ in ("NotFoundError", "InvalidCollectionException"):
                logger.info("Knowledge collection not found; treating as no results")
                return []
            raise
        where = {"$and": [{"accountId": account_id}, {"sourceId": {"$in": list(source_ids)}}]}
        res = await sync_to_async(
            col.query,
            query_embeddings=[vector],
            n_results=limit,
            where=where,
            include=["documents", "metadatas", "distances"],
        )
        ids = (res.get("ids") or [[]])[0]
        docs = (res.get("documents") or [[]])[0]
        metas = (res.get("metadatas") or [[]])[0]
        dists = (res.get("distances") or [[]])[0]
        out = []
        for i, chunk_id in enumerate(ids):
            meta = metas[i] if i < len(metas) else {}
            dist = dists[i] if i < len(dists) else None
            out.append(Passage(
                source_id=_meta(meta, "sourceId"),
                chunk_id=_meta(meta, "chunkId") or chunk_id,
                text=docs[i] if i < len(docs) and docs[i] else "",
                score=round(1.0 - float(dist), 4) if dist is not None else 0.0,
                account_id=_meta(meta, "accountId"),
                title=_meta(meta, "title"),
            ))
        return out


class OpenSearchKnowledgeStore:
    """OpenSearch k-NN index per tenant (index name = collection). Uses the engine's own score."""

    def __init__(self, config: StoreConfig, client: Any = None):
        self._config = config
        self._client = client

    def _get_client(self):
        if self._client is None:
            from opensearchpy import AsyncOpenSearch  # lazy
            headers = {"Authorization": f"Bearer {self._config.token}"} if self._config.token else None
            self._client = AsyncOpenSearch(
                hosts=[{"host": self._config.host or "localhost", "port": int(self._config.port or 9200)}],
                use_ssl=self._config.use_ssl,
                headers=headers,
            )
        return self._client

    async def query(self, *, collection, vector, account_id, source_ids, limit):
        client = self._get_client()
        body = {
            "size": limit,
            "_source": ["text", "sourceId", "chunkId", "accountId", "title"],
            "query": {
                "knn": {
                    "embedding": {
                        "vector": vector,
                        "k": limit,
                        "filter": {"bool": {"filter": [
                            {"term": {"accountId": account_id}},
                            {"terms": {"sourceId": list(source_ids)}},
                        ]}},
                    }
                }
            },
        }
        try:
            res = await client.search(index=collection, body=body)
        except Exception as ex:
            if type(ex).__name__ == "NotFoundError" or "index_not_found" in str(ex):
                logger.info("Knowledge index not found; treating as no results")
                return []
            raise
        out = []
        for hit in (res.get("hits") or {}).get("hits") or []:
            src = hit.get("_source") or {}
            out.append(Passage(
                source_id=src.get("sourceId"),
                chunk_id=src.get("chunkId") or hit.get("_id"),
                text=src.get("text") or "",
                score=round(float(hit.get("_score") or 0.0), 4),
                account_id=src.get("accountId"),
                title=src.get("title"),
            ))
        return out


STORE_TYPES = {
    "chroma": ChromaKnowledgeStore,
    "opensearch": OpenSearchKnowledgeStore,
}


def build_store(config: StoreConfig) -> KnowledgeStore:
    store_cls = STORE_TYPES.get((config.store_type or "").lower())
    if store_cls is None:
        raise ValueError(f"Unsupported knowledge store '{config.store_type}'. Supported: {sorted(STORE_TYPES)}")
    return store_cls(config)
