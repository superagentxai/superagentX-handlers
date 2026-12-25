"""One module per tier-1 vector store (besides Chroma and OpenSearch, which live in `stores.py`).

Each module imports its client library lazily, so importing this package needs none of them.
"""
