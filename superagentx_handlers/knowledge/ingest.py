"""Ingest one document into a knowledge base (RAG contract section 3).

chunk -> embed (in `batch_size` batches) -> ensure the index -> delete the source's old chunks ->
upsert. Chunking and embedding finish before anything is deleted, so a failed embed leaves the
previous version of the source searchable; re-ingesting a source replaces its chunks.

`embedder` is an async callable: `await embedder(list_of_texts) -> list[vector]` (contract 8.4).

Chunk cap (contract 9.5 M5): a source that produces more than `max_chunks_per_source` chunks is
refused with ValueError before anything is embedded or deleted. The cap is read here, from the
ingesting process's environment `KB_MAX_CHUNKS` (default 20000), each time `ingest_document` runs,
so the contract signature stays unchanged and the worker needs no code to apply it.
"""
import asyncio
import logging
import os
from dataclasses import dataclass

from .catalog import validate_settings
from .chunking import chunk_document, count_tokens
from .stores import Chunk, check_name

logger = logging.getLogger(__name__)

DEFAULT_MAX_CHUNKS = 20000


def max_chunks_per_source() -> int:
    """`KB_MAX_CHUNKS` if it is a positive whole number, else 20000."""
    raw = (os.environ.get("KB_MAX_CHUNKS") or "").strip()
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_CHUNKS
    return value if value > 0 else DEFAULT_MAX_CHUNKS


@dataclass
class IngestResult:
    chunks: int
    tokens: int


async def _embed_batch(embedder, texts: list[str]) -> list[list[float]]:
    vectors = await embedder(texts)
    if len(texts) == 1 and vectors and not isinstance(vectors[0], (list, tuple)):
        vectors = [vectors]  # a single text may come back as one vector
    vectors = [list(v) for v in vectors]
    if len(vectors) != len(texts):
        raise ValueError(f"The embedder returned {len(vectors)} vectors for {len(texts)} texts.")
    return vectors


async def ingest_document(*, store, embedder, collection: str, account_id: str, knowledge_base_id: str | None,
                          source_id: str, title: str, pages: list[str], chunking: dict, embedding: dict,
                          index: dict, tags: list[str] | None = None) -> IngestResult:
    check_name(collection)
    if not account_id or not source_id:
        raise ValueError("account_id and source_id are required.")
    embedding = validate_settings("embedding", embedding)
    # Off the event loop: a large document takes seconds, and the queue connection must stay alive.
    drafts = await asyncio.to_thread(chunk_document, pages=pages, title=title, settings=chunking)
    limit = max_chunks_per_source()
    if len(drafts) > limit:
        raise ValueError(f"The source produces {len(drafts)} chunks, more than the limit of {limit} per source; "
                         "split the document or use larger chunks.")
    chunks = [Chunk(
        chunk_id=f"{source_id}-{n}",
        text=d.text,
        metadata={"accountId": account_id, "knowledgeBaseId": knowledge_base_id, "sourceId": source_id,
                  "chunkId": f"{source_id}-{n}", "title": title, "page": d.page, "heading": d.heading,
                  "tags": list(tags or [])},
    ) for n, d in enumerate(drafts)]

    vectors: list[list[float]] = []
    batch = int(embedding["batch_size"])
    for start in range(0, len(chunks), batch):
        vectors.extend(await _embed_batch(embedder, [c.text for c in chunks[start:start + batch]]))
    dimension = int(embedding["dimensions"])
    if any(len(v) != dimension for v in vectors):
        raise ValueError(f"The embedding model returned vectors that are not {dimension}-dimensional; "
                         "check the knowledge base's 'dimensions'.")

    await store.ensure_index(collection=collection, dimension=dimension, index=index or {})
    deleted = await store.delete_source(collection=collection, account_id=account_id, source_id=source_id)
    written = await store.upsert(collection=collection, chunks=chunks, vectors=vectors) if chunks else 0
    tokens = await asyncio.to_thread(lambda: sum(count_tokens(c.text) for c in chunks))
    logger.info("Ingested source: %d chunk(s), %d token(s), %d old chunk(s) replaced", written, tokens, deleted)
    return IngestResult(chunks=written, tokens=tokens)
