"""Client-side sparse (BM25-style) vectors for stores whose keyword search takes sparse vectors
(Qdrant, Pinecone).

Terms are lowercase word tokens hashed to a stable 31-bit index (crc32). Document weights use
the BM25 term-frequency part, tf * (k1 + 1) / (tf + k1 * (1 - b + b * len / AVG_LEN)), with a fixed
average length because the corpus is not known at write time. IDF is added by the store where it
can do so (Qdrant's `Modifier.IDF`); Pinecone has no server-side IDF, so its keyword ranking is
term-frequency only. Query vectors weigh each distinct term 1.
"""
import re
import zlib
from collections import Counter

K1 = 1.2
B = 0.75
AVG_LEN = 256
TOKEN_RE = re.compile(r"[\w]+", re.UNICODE)
STOPWORDS = frozenset(
    "a an and are as at be but by for if in into is it no not of on or such that the their then there "
    "these they this to was will with".split()
)


def tokens(text: str) -> list[str]:
    return [t for t in TOKEN_RE.findall((text or "").lower()) if t not in STOPWORDS]


def term_index(term: str) -> int:
    return zlib.crc32(term.encode("utf-8")) & 0x7FFFFFFF


def _merge(weights: dict[str, float]) -> tuple[list[int], list[float]]:
    by_index: dict[int, float] = {}
    for term, weight in weights.items():
        i = term_index(term)
        by_index[i] = by_index.get(i, 0.0) + weight
    indices = sorted(by_index)
    return indices, [round(by_index[i], 6) for i in indices]


def document_vector(text: str) -> tuple[list[int], list[float]]:
    toks = tokens(text)
    if not toks:
        return [], []
    length = len(toks)
    norm = K1 * (1 - B + B * length / AVG_LEN)
    return _merge({t: tf * (K1 + 1) / (tf + norm) for t, tf in Counter(toks).items()})


def query_vector(text: str) -> tuple[list[int], list[float]]:
    return _merge({t: 1.0 for t in set(tokens(text))})
