"""Vector store adapters for the knowledge base (plan section 9.19.2, RAG contract sections 2-3).

One interface, `KnowledgeStore`, with one adapter per supported database: ping, ensure_index,
upsert, delete_source and query (vector, keyword or hybrid search, MMR, title/tag filters).
Chroma and OpenSearch live here; the other tier-1 stores live in `adapters/`, one module each,
and are registered in `STORE_TYPES`.

Tenant rule: adapters never choose the collection or the tenant filter themselves. The caller
passes the tenant collection, the account and the allowed sources, which come from the platform,
never from the model. Every adapter sends `accountId == account AND sourceId in sources` inside
the store query, and `BaseKnowledgeStore.query` re-checks every returned row afterwards.

Search modes: a store with native keyword search implements `_keyword`; hybrid search fuses the
vector and keyword lists in Python (reciprocal-rank fusion with `rrf_k`, or weighted with
`hybrid_alpha` on min-max normalised scores) unless the adapter overrides `_hybrid` with the
store's own fusion. MMR is applied in Python on `fetch_k` candidates returned with their vectors.

Client libraries are imported lazily so the package imports without them installed.

Store addresses (contract 9.3), checked when an adapter is built, before anything connects:
userinfo (`user:pw@`) in any host/url/uri/index_host is refused; LanceDB `uri` must be `db://` or
`http(s)://`; Milvus `uri` may not be a file path or end in `.db`; Redis `unix://` is refused.
LanceDB local folders and Milvus Lite are allowed only when the process environment set
`KNOWLEDGE_STORE_ALLOW_LOCAL=1` at start (read once at import; tenants cannot set `KNOWLEDGE_*`).
A host made only of numeric/hex labels must be a canonical dotted quad (`0177.0.0.1`, `2130706433`
and `0x7f.1` are refused: resolvers read them as 127.0.0.1). LanceDB `region` must match
`^[a-z0-9-]{1,32}$` (contract 9.7, N1 and N3).

Host policy (contract 9.7, N2): when an adapter is built from connection settings (not from an
injected client or the legacy environment `StoreConfig`), every host in host/url/uri/index_host is
resolved and refused if any address is private, loopback, link-local, CGNAT, multicast, reserved or
metadata (IPv4-mapped, IPv4-compatible, NAT64 and 6to4 addresses are unwrapped first), unless the
process environment set `KNOWLEDGE_STORE_HOST_POLICY=any` at start (default `public-only`; read once
at import). `db://` and allowed local paths are not resolved. The store client resolves the name
again when it connects, so production also needs an egress network policy.

Connection failures: any error from a store client (network, auth, server) leaves an adapter as
`StoreConnectionError("Could not connect to the vector store.")`; the original error, which may
contain a URL or credential, is logged at DEBUG only and is not chained.
"""
import functools
import importlib
import base64
import ipaddress
import logging
import math
import os
import re
import socket
import sys
from urllib.parse import urlsplit
from dataclasses import dataclass, field
from typing import Any, Protocol

from .catalog import store_spec, unsupported_reason

logger = logging.getLogger(__name__)

SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_\-]{1,128}$")
METADATA_KEYS = ("accountId", "knowledgeBaseId", "sourceId", "chunkId", "title", "page", "heading", "tags")
SEARCH_DEFAULTS = {
    "search_mode": "vector", "fusion": "rrf", "hybrid_alpha": 0.5, "rrf_k": 60,
    "mmr": False, "mmr_lambda": 0.5, "fetch_k": 20,
}


@dataclass
class Chunk:
    chunk_id: str  # "<sourceId>-<n>"
    text: str
    metadata: dict  # METADATA_KEYS


@dataclass
class Passage:
    source_id: str | None
    chunk_id: str | None
    text: str
    score: float
    account_id: str | None = None
    title: str | None = None
    page: int | None = None
    heading: str | None = None
    # Internal: used for the tag re-check and MMR; never returned to the model.
    tags: list[str] | None = field(default=None, repr=False, compare=False)
    vector: list[float] | None = field(default=None, repr=False, compare=False)


@dataclass
class StoreConfig:
    """Legacy environment configuration (KNOWLEDGE_STORE_* variables)."""
    store_type: str = "chroma"
    host: str | None = None
    port: int | None = None
    token: str | None = field(default=None, repr=False)
    use_ssl: bool = True

    def as_connection(self) -> dict:
        return {"host": self.host, "port": self.port, "token": self.token, "use_ssl": self.use_ssl}


class KnowledgeStore(Protocol):
    async def ping(self) -> None:
        ...

    async def ensure_index(self, *, collection: str, dimension: int, index: dict) -> None:
        ...

    async def upsert(self, *, collection: str, chunks: list[Chunk], vectors: list[list[float]]) -> int:
        ...

    async def delete_source(self, *, collection: str, account_id: str, source_id: str) -> int:
        ...

    async def query(
            self,
            *,
            collection: str,
            vector: list[float] | None,
            text: str,
            account_id: str,
            source_ids: list[str],
            limit: int,
            search: dict,
            params: dict,
            filters: dict | None = None
    ) -> list[Passage]:
        ...


@dataclass
class Tenant:
    account_id: str
    source_ids: list[str]


@dataclass
class Filters:
    titles: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    def __bool__(self):
        return bool(self.titles or self.tags)


CONNECT_FAILED = "Could not connect to the vector store."
ADDRESS_KEYS = ("host", "url", "uri", "index_host")
# Read once at process start; later changes to os.environ (tenant code) do not change it.
ALLOW_LOCAL = os.environ.get("KNOWLEDGE_STORE_ALLOW_LOCAL") == "1"
# Contract 9.7 N2: "any" lets stores resolve to private addresses (local development); anything else
# means "public-only". Read once at process start, like ALLOW_LOCAL.
HOST_POLICY = "any" if os.environ.get("KNOWLEDGE_STORE_HOST_POLICY", "").strip().lower() == "any" else "public-only"
LANCEDB_REGION_RE = re.compile(r"^[a-z0-9-]{1,32}$")
# Contract 9.7 N1 (same patterns as the API): every label numeric or hex is an IPv4 literal form.
NUMERIC_HOST_RE = re.compile(r"^(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]*))*$")
DOTTED_QUAD_RE = re.compile(r"^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_TEREDO = ipaddress.ip_network("2001::/32")


class StoreConnectionError(ConnectionError):
    """The store could not be reached or refused the request. The message is always CONNECT_FAILED."""

    def __init__(self, message: str = CONNECT_FAILED):
        super().__init__(message)


# ---------------------------------------------------------------- store addresses (contract 9.3)

def _refuse(store_type: str, key: str, why: str):
    # The value itself is never put in the message: it may hold a credential.
    raise ValueError(f"The {store_type} connection '{key}' is not allowed: {why}.")


def _scheme(value: str) -> str:
    parts = urlsplit(value)
    # "C:\\x" or "c:/x" parses as scheme "c"; treat one-letter schemes as Windows paths.
    return parts.scheme.lower() if len(parts.scheme) > 1 else ""


def _hostname(store_type: str, key: str, value: str) -> str | None:
    """The host name in one address value, or None when the value has no host (db://, a local path)."""
    value = value.strip()
    if "://" in value:
        scheme = _scheme(value)
        if scheme in ("db", "file", ""):
            return None
        try:
            return urlsplit(value).hostname or None
        except ValueError:
            return None
    if key == "uri":
        return None  # a scheme-less uri is a local path (LanceDB folder, Milvus Lite file)
    if value.startswith("[") and "]" in value:
        return value[1:value.index("]")]
    if value.count(":") == 1:
        value = value.split(":", 1)[0]  # host:port
    return value or None


def _cloud_id_host(value: str) -> str | None:
    """The cluster host inside an Elastic Cloud id (`name:base64(host$es_uuid$kibana_uuid)`), None when invalid."""
    if value.count(":") > 1:
        return None  # the client reads such an id differently, so the checked host would not be the used one
    try:
        parts = base64.b64decode(value.strip().rpartition(":")[2], validate=True).decode("ascii").split("$")
    except ValueError:
        return None
    domain = parts[0].split(":", 1)[0]
    cluster = parts[1].split(":", 1)[0] if len(parts) > 1 else ""
    host = f"{cluster}.{domain}" if cluster else domain
    return host if re.fullmatch(r"[A-Za-z0-9._-]+", host) and _numeric_host_ok(host) else None


def _numeric_host_ok(host: str) -> bool:
    """False for IPv4 literal forms other than a canonical dotted quad (contract 9.7, N1)."""
    h = host.lower()
    if h.endswith("."):
        h = h[:-1]
    return not NUMERIC_HOST_RE.match(h) or bool(DOTTED_QUAD_RE.match(h))


def is_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for global unicast addresses; embedded IPv4 (mapped, compatible, NAT64, 6to4) is unwrapped."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return is_public_ip(addr.ipv4_mapped)
        if addr in _NAT64:
            return is_public_ip(ipaddress.IPv4Address(addr.packed[12:]))
        if addr.sixtofour is not None:
            return is_public_ip(addr.sixtofour)
        if addr.packed[:12] == bytes(12) and int(addr) > 1:  # IPv4-compatible ::a.b.c.d
            return is_public_ip(ipaddress.IPv4Address(addr.packed[12:]))
        if addr in _NAT64_LOCAL or addr in _TEREDO or (addr.packed[0] & 0xE0) != 0x20:
            return False  # only global unicast 2000::/3
    elif addr in _CGNAT:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
                or addr.is_reserved or addr.is_unspecified) and addr.is_global


def _resolve(host: str) -> list[str]:
    """All addresses `host` resolves to (patched in tests)."""
    return [info[4][0] for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)]


def check_hosts(store_type: str, connection: dict, policy: str | None = None) -> None:
    """Resolve every store host and refuse non-public addresses unless the policy is "any" (contract 9.7, N2)."""
    policy = HOST_POLICY if policy is None else policy
    if policy == "any":
        return
    store_type = (store_type or "").lower()
    for key in (*ADDRESS_KEYS, "cloud_id"):
        value = connection.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        host = _cloud_id_host(value) if key == "cloud_id" else _hostname(store_type, key, value)
        if not host:
            # A network URL without a host makes the client use its default, usually localhost.
            if key == "cloud_id" or ("://" in value and _scheme(value.strip()) not in ("db", "file", "")):
                _refuse(store_type, key, "it has no valid host name")
            continue
        try:
            found = _resolve(host)
        except (OSError, UnicodeError, ValueError):
            found = []
        if not found:
            _refuse(store_type, key, "the host could not be resolved")
        for address in found:
            try:
                ip = ipaddress.ip_address(str(address).split("%", 1)[0])
            except ValueError:
                _refuse(store_type, key, "the host could not be resolved")
            if not is_public_ip(ip):
                logger.warning("Refused a vector store address that resolves to a non-public address")
                _refuse(store_type, key, "it resolves to a private or reserved address "
                                         "(KNOWLEDGE_STORE_HOST_POLICY=any on the runtime allows it)")


def check_connection(store_type: str, connection: dict, allow_local: bool | None = None) -> None:
    """Refuse store addresses that would reach local files, sockets or carry credentials (contract 9.3)."""
    allow_local = ALLOW_LOCAL if allow_local is None else allow_local
    store_type = (store_type or "").lower()
    for key in ADDRESS_KEYS:
        value = connection.get(key)
        if value is None or value == "":
            continue
        if not isinstance(value, str):
            _refuse(store_type, key, "it must be text")
        value = value.strip()
        if any(c in value for c in "\r\n\t\x00"):
            _refuse(store_type, key, "it contains control characters")
        if "://" in value:
            try:
                netloc = urlsplit(value).netloc
            except ValueError:
                _refuse(store_type, key, "it is not a valid URL")
            if "@" in netloc:
                _refuse(store_type, key, "credentials in the URL; use the secret fields")
        elif key == "host" and ("@" in value or "/" in value):
            _refuse(store_type, key, "it must be a host name only")
        elif "@" in value and key != "uri":
            _refuse(store_type, key, "credentials in the address; use the secret fields")
        host = _hostname(store_type, key, value)
        if host and not _numeric_host_ok(host):
            _refuse(store_type, key, "use a host name or a plain IPv4 address such as 203.0.113.10")

    if store_type == "lancedb":
        uri = str(connection.get("uri") or "").strip()
        scheme = _scheme(uri)
        if scheme in ("db", "http", "https"):
            pass
        elif scheme in ("", "file") and allow_local:
            pass
        elif scheme in ("", "file"):
            _refuse(store_type, "uri", "local folders need KNOWLEDGE_STORE_ALLOW_LOCAL=1 on the runtime")
        else:
            _refuse(store_type, "uri", "use db:// (LanceDB Cloud) or http(s)://")
        region = connection.get("region")
        if region is not None and region != "" and (not isinstance(region, str) or not LANCEDB_REGION_RE.match(region)):
            _refuse(store_type, "region", "use lowercase letters, digits and hyphens, for example us-east-1")
    elif store_type == "milvus":
        uri = str(connection.get("uri") or "").strip()
        scheme = _scheme(uri)
        local = (scheme in ("", "file")) or urlsplit(uri).path.lower().endswith(".db") or uri.lower().endswith(".db")
        if local and not allow_local:
            _refuse(store_type, "uri", "Milvus Lite files need KNOWLEDGE_STORE_ALLOW_LOCAL=1 on the runtime")
        if not local and scheme not in ("http", "https", "tcp", "grpc", "grpcs"):
            _refuse(store_type, "uri", "use http(s)://")
    elif store_type == "redis":
        url = str(connection.get("url") or "").strip()
        if _scheme(url) not in ("redis", "rediss"):
            _refuse(store_type, "url", "use redis:// or rediss://")


def _raised_here(ex: BaseException) -> bool:
    """True when `ex` was raised by this package's own code (its messages carry no store details)."""
    tb = ex.__traceback__
    if tb is None:
        return False
    while tb.tb_next is not None:
        tb = tb.tb_next
    return str(tb.tb_frame.f_globals.get("__name__", "")).startswith(__package__ or "superagentx_handlers.knowledge")


def _safe_error(ex: Exception) -> Exception | None:
    """None if `ex` may reach the caller as it is; otherwise log it at DEBUG and return the generic error."""
    if isinstance(ex, StoreConnectionError):
        return None
    if isinstance(ex, (ValueError, ImportError, NotImplementedError, RuntimeError, TypeError, KeyError)) \
            and not isinstance(ex, OSError) and _raised_here(ex):
        return None
    logger.debug("Vector store call failed", exc_info=ex)
    return StoreConnectionError()


def _guard(fn):
    """Turn store client errors into StoreConnectionError (details at DEBUG only)."""
    @functools.wraps(fn)
    async def wrapper(*args, **kwargs):
        try:
            return await fn(*args, **kwargs)
        except Exception as ex:
            safe = _safe_error(ex)
            if safe is None:
                raise
            raise safe from None
    wrapper.__guarded__ = True
    return wrapper


GUARDED_METHODS = ("ping", "ensure_index", "upsert", "delete_source", "query")


# ---------------------------------------------------------------- helpers

def check_name(name: str, what: str = "collection") -> str:
    if not isinstance(name, str) or not SAFE_NAME_RE.match(name):
        raise ValueError(f"Invalid {what} name.")
    return name


def split_csv(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return [str(v).strip() for v in value if str(v).strip()]


def normalise_filters(filters: dict | Filters | None) -> Filters:
    if isinstance(filters, Filters):
        return filters
    filters = filters or {}
    return Filters(titles=split_csv(filters.get("titles")), tags=split_csv(filters.get("tags")))


def meta_value(meta: dict | None, *keys: str) -> Any:
    meta = meta or {}
    for key in keys:
        if meta.get(key) is not None:
            return meta[key]
    return None


def to_int(value: Any) -> int | None:
    try:
        return None if value is None or value == "" or int(value) < 0 else int(value)
    except (TypeError, ValueError):
        return None


def passage_from_meta(meta: dict, *, text: str, score: float, chunk_id: str | None = None,
                      vector: list[float] | None = None) -> Passage:
    return Passage(
        source_id=meta_value(meta, "sourceId"),
        chunk_id=meta_value(meta, "chunkId") or chunk_id,
        text=text or "",
        score=round(float(score), 4),
        account_id=meta_value(meta, "accountId"),
        title=meta_value(meta, "title") or None,
        page=to_int(meta_value(meta, "page")),
        heading=meta_value(meta, "heading") or None,
        # Tags come back as a list, or comma-joined from stores without list metadata.
        tags=split_csv(meta_value(meta, "tags")),
        vector=[float(x) for x in vector] if vector is not None else None,
    )


def distance_to_score(distance: float, metric: str) -> float:
    """Turn a store distance into a similarity, 0..1 for cosine (the catalogue's "vector scores are 0 to 1")."""
    metric = (metric or "cosine").lower()
    distance = float(distance)
    if metric in ("l2", "l2-squared", "euclidean", "l2_norm", "manhattan", "hamming"):
        return 1.0 / (1.0 + max(distance, 0.0))
    # cosine and inner product: stores report 1 - similarity as the distance
    return 1.0 - distance


def enforce_tenant(found: list[Passage], account_id: str, source_ids: list[str],
                   filters: Filters | None = None) -> list[Passage]:
    """Defence in depth: drop any row of another account or source, even if the store filter failed."""
    allowed = set(source_ids)
    filters = filters or Filters()
    titles, tags = set(filters.titles), set(filters.tags)
    kept, dropped = [], 0
    for p in found:
        if p.account_id != account_id or p.source_id not in allowed:
            dropped += 1
            continue
        if titles and p.title not in titles:
            continue
        if tags and not tags.intersection(p.tags or []):
            continue
        kept.append(p)
    if dropped:
        logger.warning("Dropped %d row(s) outside this account's selected sources", dropped)
    return kept


def _minmax(values: list[float]) -> list[float]:
    if not values:
        return []
    lo, hi = min(values), max(values)
    if hi - lo <= 1e-12:
        return [1.0 for _ in values]
    return [(v - lo) / (hi - lo) for v in values]


def fuse(vector_hits: list[Passage], keyword_hits: list[Passage], *, fusion: str = "rrf",
         rrf_k: int = 60, hybrid_alpha: float = 0.5) -> list[Passage]:
    """Hybrid fusion in Python.

    rrf:      score = sum 1 / (rrf_k + rank), divided by its maximum 2 / (rrf_k + 1) so a chunk ranked
              first in both lists scores 1.0 and `min_score` keeps its 0..1 meaning.
    weighted: score = alpha * vector + (1 - alpha) * keyword, each min-max normalised to 0..1.
    """
    by_id: dict[str, Passage] = {}
    scores: dict[str, float] = {}

    def key(p: Passage) -> str:
        return p.chunk_id or f"{p.source_id}:{p.text[:50]}"

    def keep(p: Passage):
        k = key(p)
        if k not in by_id or (by_id[k].vector is None and p.vector is not None):
            by_id[k] = p
        return k

    if fusion == "weighted":
        alpha = float(hybrid_alpha)
        for weight, hits in ((alpha, vector_hits), (1.0 - alpha, keyword_hits)):
            for p, norm in zip(hits, _minmax([h.score for h in hits])):
                k = keep(p)
                scores[k] = scores.get(k, 0.0) + weight * norm
    else:
        rrf_k = int(rrf_k)
        for hits in (vector_hits, keyword_hits):
            for rank, p in enumerate(hits, start=1):
                k = keep(p)
                scores[k] = scores.get(k, 0.0) + 1.0 / (rrf_k + rank)
        top = 2.0 / (rrf_k + 1)
        scores = {k: v / top for k, v in scores.items()}
    out = []
    for k, p in by_id.items():
        p.score = round(scores[k], 4)
        out.append(p)
    out.sort(key=lambda p: p.score, reverse=True)
    return out


def normalise_rrf(score: float, rrf_k: int, lists: int = 2) -> float:
    """Scale a store's own RRF score (sum of 1/(k+rank)) to 0..1, as `fuse` does."""
    return round(float(score) / (lists / (int(rrf_k) + 1)), 4)


def _cos(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def mmr_select(query: list[float], candidates: list[Passage], limit: int, lambda_: float) -> list[Passage]:
    """Maximal marginal relevance: lambda * sim(query, d) - (1 - lambda) * max sim(d, chosen).

    Candidates without a vector keep their store order after the MMR picks.
    """
    with_vec = [p for p in candidates if p.vector]
    without = [p for p in candidates if not p.vector]
    chosen: list[Passage] = []
    rel = {id(p): _cos(query, p.vector) for p in with_vec}
    pool = list(with_vec)
    while pool and len(chosen) < limit:
        best, best_score = None, -math.inf
        for p in pool:
            div = max((_cos(p.vector, c.vector) for c in chosen), default=0.0)
            score = lambda_ * rel[id(p)] - (1.0 - lambda_) * div
            if score > best_score:
                best, best_score = p, score
        chosen.append(best)
        pool.remove(best)
    return (chosen + without)[:limit]


def lazy_import(module: str, extra: str):
    try:
        return importlib.import_module(module)
    except ImportError as ex:
        raise ImportError(f"{module} is not installed; install superagentx-handlers[{extra}].") from ex


def field_defaults(store_type: str, kind: str) -> dict:
    try:
        fields = (store_spec(store_type).get(kind) or {}).get("fields") or []
    except ValueError:
        return {}
    return {f["key"]: f.get("default") for f in fields}


async def run_sync(fn, *args, **kwargs):
    from superagentx.utils.helper import sync_to_async
    return await sync_to_async(fn, *args, **kwargs)


# ---------------------------------------------------------------- base adapter

class BaseKnowledgeStore:
    """Shared query flow: tenant + filter checks, search mode dispatch, fusion and MMR."""

    store_type = ""
    extra = ""
    native_tag_filter = True  # False: tags are re-checked in Python only, so fetch more candidates

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        for name in GUARDED_METHODS:
            fn = cls.__dict__.get(name)
            if fn is not None and not getattr(fn, "__guarded__", False):
                setattr(cls, name, _guard(fn))

    def __init__(self, connection: dict | StoreConfig | None = None, client: Any = None, index: dict | None = None):
        legacy = isinstance(connection, StoreConfig)
        if legacy:
            connection = connection.as_connection()
        self._connection = {**field_defaults(self.store_type, "connection"),
                            **{k: v for k, v in (connection or {}).items() if v is not None}}
        # Refuse unsafe addresses before any client is created (contract 9.3, 9.7).
        check_connection(self.store_type, self._connection)
        # Resolve hosts only for settings that will be connected to: an injected client never uses
        # them, and the legacy StoreConfig is the operator's own environment, not tenant input.
        if client is None and not legacy:
            check_hosts(self.store_type, self._connection)
        self._index = {**field_defaults(self.store_type, "index"),
                       **{k: v for k, v in (index or {}).items() if v is not None}}
        self._client = client

    def conn(self, key: str, default: Any = None) -> Any:
        value = self._connection.get(key)
        return default if value is None or value == "" else value

    def idx(self, key: str, default: Any = None) -> Any:
        value = self._index.get(key)
        return default if value is None or value == "" else value

    def param(self, params: dict, key: str) -> Any:
        """A search parameter the caller set, else the catalogue default for this store."""
        if params.get(key) is not None:
            return params[key]
        return field_defaults(self.store_type, "searchParams").get(key)

    def _use_index(self, index: dict | None):
        if index:
            self._index = {**self._index, **{k: v for k, v in index.items() if v is not None}}

    async def query(
            self,
            *,
            collection: str,
            vector: list[float] | None = None,
            text: str = "",
            account_id: str,
            source_ids: list[str],
            limit: int,
            search: dict | None = None,
            params: dict | None = None,
            filters: dict | None = None
    ) -> list[Passage]:
        check_name(collection)
        source_ids = [s for s in (source_ids or []) if s]
        if not account_id or not source_ids:
            return []
        search = {**SEARCH_DEFAULTS, **{k: v for k, v in (search or {}).items() if v is not None}}
        mode = search["search_mode"]
        if mode not in ("vector", "keyword", "hybrid"):
            raise ValueError(f"Unknown search mode '{mode}'.")
        reason = unsupported_reason(self.store_type, "search_mode", mode)
        if reason:
            raise ValueError(reason)
        if mode in ("vector", "hybrid") and not vector:
            raise ValueError(f"{mode} search needs the query vector.")
        if mode in ("keyword", "hybrid") and not (text or "").strip():
            raise ValueError(f"{mode} search needs the query text.")
        flt = normalise_filters(filters)
        mmr = bool(search["mmr"]) and bool(vector)
        n = max(int(limit), int(search["fetch_k"])) if mmr else int(limit)
        if flt.tags and not self.native_tag_filter:
            n = min(n * 4, 200)
        tenant = Tenant(account_id, source_ids)
        params = dict(params or {})
        if mode == "vector":
            found = await self._vector(collection, vector, n, tenant, params, flt, mmr)
        elif mode == "keyword":
            found = await self._keyword(collection, text, n, tenant, params, flt, mmr)
        else:
            found = await self._hybrid(collection, vector, text, n, tenant, params, flt, search, mmr)
        found = enforce_tenant(found, account_id, source_ids, flt)
        if mmr:
            found = mmr_select(vector, found, int(limit), float(search["mmr_lambda"]))
        else:
            found.sort(key=lambda p: p.score, reverse=True)
        return found[:int(limit)]

    query = _guard(query)

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors) -> list[Passage]:
        raise NotImplementedError

    async def _keyword(self, collection, text, n, tenant, params, flt, with_vectors) -> list[Passage]:
        raise ValueError(f"{self.store_type} has no keyword search.")

    async def _hybrid(self, collection, vector, text, n, tenant, params, flt, search, with_vectors) -> list[Passage]:
        vec = await self._vector(collection, vector, n, tenant, params, flt, with_vectors)
        kw = await self._keyword(collection, text, n, tenant, params, flt, with_vectors)
        return fuse(vec, kw, fusion=search["fusion"], rrf_k=search["rrf_k"], hybrid_alpha=search["hybrid_alpha"])


# ---------------------------------------------------------------- Chroma

class ChromaKnowledgeStore(BaseKnowledgeStore):
    """Chroma server (HTTP mode), vector search only. Lists in metadata are stored comma-joined."""

    store_type = "chroma"
    extra = "chroma"
    native_tag_filter = False
    SPACES = {"cosine": "cosine", "dot": "ip", "l2": "l2"}

    def _get_client(self):
        if self._client is None:
            chromadb = lazy_import("chromadb", self.extra)
            token = self.conn("token")
            headers = {"Authorization": f"Bearer {token}"} if token else None
            self._client = chromadb.HttpClient(
                host=self.conn("host", "localhost"),
                port=int(self.conn("port", 8000)),
                ssl=bool(self.conn("use_ssl", True)),
                headers=headers,
                tenant=self.conn("tenant", "default_tenant"),
                database=self.conn("database", "default_database"),
            )
        return self._client

    async def _collection(self, name):
        try:
            return await run_sync(self._get_client().get_collection, name=name)
        except Exception as ex:
            # Only a missing collection (nothing ingested yet) means "no results"; anything else
            # (auth, network) is a real failure and is raised.
            if "does not exist" in str(ex).lower() or type(ex).__name__ in ("NotFoundError", "InvalidCollectionException"):
                logger.info("Knowledge collection not found; treating as no results")
                return None
            raise

    async def ping(self):
        await run_sync(self._get_client().heartbeat)

    async def ensure_index(self, *, collection, dimension, index):
        check_name(collection)
        self._use_index(index)
        metadata = {
            "hnsw:space": self.SPACES[self.idx("metric", "cosine")],
            "hnsw:M": int(self.idx("hnsw_m", 16)),
            "hnsw:construction_ef": int(self.idx("hnsw_ef_construction", 100)),
            "hnsw:search_ef": int(self.idx("hnsw_ef_search_default", 100)),
            "dimension": int(dimension),
        }
        await run_sync(self._get_client().get_or_create_collection, name=collection, metadata=metadata)

    @staticmethod
    def _flat_meta(chunk: Chunk) -> dict:
        meta = {}
        for key in METADATA_KEYS:
            value = chunk.metadata.get(key)
            if value is None or value == []:
                continue
            meta[key] = ",".join(value) if isinstance(value, (list, tuple)) else value
        meta["chunkId"] = chunk.chunk_id
        return meta

    async def upsert(self, *, collection, chunks, vectors):
        col = await run_sync(self._get_client().get_collection, name=check_name(collection))
        for start in range(0, len(chunks), 500):
            part = chunks[start:start + 500]
            await run_sync(
                col.upsert,
                ids=[c.chunk_id for c in part],
                embeddings=[list(v) for v in vectors[start:start + 500]],
                documents=[c.text for c in part],
                metadatas=[self._flat_meta(c) for c in part],
            )
        return len(chunks)

    async def delete_source(self, *, collection, account_id, source_id):
        col = await self._collection(check_name(collection))
        if col is None:
            return 0
        where = {"$and": [{"accountId": account_id}, {"sourceId": source_id}]}
        existing = await run_sync(col.get, where=where, include=[])
        ids = existing.get("ids") or []
        if ids:
            await run_sync(col.delete, ids=ids)
        return len(ids)

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors):
        col = await self._collection(collection)
        if col is None:
            return []
        clauses = [{"accountId": tenant.account_id}, {"sourceId": {"$in": list(tenant.source_ids)}}]
        if flt.titles:
            clauses.append({"title": {"$in": list(flt.titles)}})
        include = ["documents", "metadatas", "distances"] + (["embeddings"] if with_vectors else [])
        res = await run_sync(col.query, query_embeddings=[vector], n_results=n,
                             where={"$and": clauses}, include=include)
        meta = getattr(col, "metadata", None)
        space = (meta if isinstance(meta, dict) else {}).get("hnsw:space") or self.SPACES[self.idx("metric", "cosine")]
        ids = (res.get("ids") or [[]])[0]
        docs = (res.get("documents") or [[]])[0]
        metas = (res.get("metadatas") or [[]])[0]
        dists = (res.get("distances") or [[]])[0]
        embs = res.get("embeddings")
        embs = embs[0] if embs is not None and len(embs) else []
        out = []
        for i, chunk_id in enumerate(ids):
            dist = dists[i] if i < len(dists) else None
            out.append(passage_from_meta(
                (metas[i] if i < len(metas) else None) or {},
                text=docs[i] if i < len(docs) and docs[i] else "",
                score=distance_to_score(dist, space) if dist is not None else 0.0,
                chunk_id=chunk_id,
                vector=embs[i] if i < len(embs) and embs[i] is not None else None,
            ))
        return out


# ---------------------------------------------------------------- OpenSearch

class OpenSearchKnowledgeStore(BaseKnowledgeStore):
    """OpenSearch k-NN index per tenant collection; BM25 `match` for keyword search."""

    store_type = "opensearch"
    extra = "opensearch"
    SPACES = {"cosine": "cosinesimil", "dot": "innerproduct", "l2": "l2"}
    SOURCE = ["text", "sourceId", "chunkId", "accountId", "title", "page", "heading", "tags"]

    def _get_client(self):
        if self._client is None:
            opensearchpy = lazy_import("opensearchpy", self.extra)
            token = self.conn("token")
            headers = {"Authorization": f"Bearer {token}"} if token else None
            user, password = self.conn("username"), self.conn("password")
            self._client = opensearchpy.AsyncOpenSearch(
                hosts=[{"host": self.conn("host", "localhost"), "port": int(self.conn("port", 9200))}],
                use_ssl=bool(self.conn("use_ssl", True)),
                verify_certs=bool(self.conn("verify_certs", True)),
                http_auth=(user, password) if user else None,
                headers=headers,
            )
        return self._client

    async def ping(self):
        if not await self._get_client().ping():
            raise ConnectionError("OpenSearch did not answer the ping.")

    async def ensure_index(self, *, collection, dimension, index):
        check_name(collection)
        self._use_index(index)
        client = self._get_client()
        if await client.indices.exists(index=collection):
            return
        if self.idx("index_type", "hnsw") == "ivf":
            # Faiss IVF needs a model trained on sample vectors before the index can exist.
            raise ValueError("OpenSearch IVF needs a trained model, which the platform does not create; use HNSW.")
        method = {
            "name": "hnsw",
            "space_type": self.SPACES[self.idx("metric", "cosine")],
            "engine": self.idx("engine", "lucene"),
            "parameters": {"m": int(self.idx("hnsw_m", 16)),
                           "ef_construction": int(self.idx("hnsw_ef_construction", 128))},
        }
        body = {
            "settings": {"index": {
                "knn": True,
                "number_of_shards": int(self.idx("shards", 1)),
                "number_of_replicas": int(self.idx("replicas", 1)),
            }},
            "mappings": {"properties": {
                "embedding": {"type": "knn_vector", "dimension": int(dimension), "method": method},
                "text": {"type": "text"},
                "accountId": {"type": "keyword"}, "knowledgeBaseId": {"type": "keyword"},
                "sourceId": {"type": "keyword"}, "chunkId": {"type": "keyword"},
                "title": {"type": "keyword"}, "heading": {"type": "keyword"},
                "tags": {"type": "keyword"}, "page": {"type": "integer"},
            }},
        }
        await client.indices.create(index=collection, body=body)

    async def upsert(self, *, collection, chunks, vectors):
        check_name(collection)
        lines = []
        for chunk, vec in zip(chunks, vectors):
            lines.append({"index": {"_index": collection, "_id": chunk.chunk_id}})
            lines.append({**{k: chunk.metadata.get(k) for k in METADATA_KEYS}, "chunkId": chunk.chunk_id,
                          "text": chunk.text, "embedding": list(vec)})
        if lines:
            res = await self._get_client().bulk(body=lines, refresh=True)
            if res.get("errors"):
                raise RuntimeError("OpenSearch rejected some chunks.")
        return len(chunks)

    @staticmethod
    def _tenant_filter(tenant, flt) -> list[dict]:
        out = [{"term": {"accountId": tenant.account_id}}, {"terms": {"sourceId": list(tenant.source_ids)}}]
        if flt.titles:
            out.append({"terms": {"title": list(flt.titles)}})
        if flt.tags:
            out.append({"terms": {"tags": list(flt.tags)}})
        return out

    async def delete_source(self, *, collection, account_id, source_id):
        body = {"query": {"bool": {"filter": [{"term": {"accountId": account_id}}, {"term": {"sourceId": source_id}}]}}}
        try:
            res = await self._get_client().delete_by_query(index=check_name(collection), body=body, refresh=True)
        except Exception as ex:
            if type(ex).__name__ == "NotFoundError" or "index_not_found" in str(ex):
                return 0
            raise
        return int(res.get("deleted") or 0)

    async def _search(self, collection, body, with_vectors):
        try:
            res = await self._get_client().search(index=collection, body=body)
        except Exception as ex:
            if type(ex).__name__ == "NotFoundError" or "index_not_found" in str(ex):
                logger.info("Knowledge index not found; treating as no results")
                return []
            raise
        out = []
        for hit in (res.get("hits") or {}).get("hits") or []:
            src = hit.get("_source") or {}
            out.append(passage_from_meta(src, text=src.get("text") or "", score=hit.get("_score") or 0.0,
                                         chunk_id=hit.get("_id"),
                                         vector=src.get("embedding") if with_vectors else None))
        return out

    async def _vector(self, collection, vector, n, tenant, params, flt, with_vectors):
        knn = {"vector": vector, "k": n, "filter": {"bool": {"filter": self._tenant_filter(tenant, flt)}}}
        # Only parameters the step set are sent (method_parameters needs OpenSearch 2.16+).
        if params.get("hnsw_ef") is not None:
            knn["method_parameters"] = {"ef_search": int(params["hnsw_ef"])}
        elif params.get("ivf_nprobes") is not None:
            knn["method_parameters"] = {"nprobes": int(params["ivf_nprobes"])}
        body = {"size": n, "_source": self.SOURCE + (["embedding"] if with_vectors else []),
                "query": {"knn": {"embedding": knn}}}
        return await self._search(collection, body, with_vectors)

    async def _keyword(self, collection, text, n, tenant, params, flt, with_vectors):
        body = {"size": n, "_source": self.SOURCE + (["embedding"] if with_vectors else []),
                "query": {"bool": {"must": [{"match": {"text": text}}],
                                   "filter": self._tenant_filter(tenant, flt)}}}
        return await self._search(collection, body, with_vectors)


# ---------------------------------------------------------------- registry

STORE_TYPES = {
    "chroma": ChromaKnowledgeStore,
    "opensearch": OpenSearchKnowledgeStore,
    "qdrant": "superagentx_handlers.knowledge.adapters.qdrant:QdrantKnowledgeStore",
    "pgvector": "superagentx_handlers.knowledge.adapters.pgvector:PgVectorKnowledgeStore",
    "elasticsearch": "superagentx_handlers.knowledge.adapters.elasticsearch:ElasticsearchKnowledgeStore",
    "weaviate": "superagentx_handlers.knowledge.adapters.weaviate:WeaviateKnowledgeStore",
    "milvus": "superagentx_handlers.knowledge.adapters.milvus:MilvusKnowledgeStore",
    "redis": "superagentx_handlers.knowledge.adapters.redis:RedisKnowledgeStore",
    "pinecone": "superagentx_handlers.knowledge.adapters.pinecone:PineconeKnowledgeStore",
    "lancedb": "superagentx_handlers.knowledge.adapters.lancedb:LanceDBKnowledgeStore",
}


def store_class(store_type: str):
    entry = STORE_TYPES.get((store_type or "").lower())
    if entry is None:
        raise ValueError(f"Unsupported knowledge store '{store_type}'. Supported: {sorted(STORE_TYPES)}")
    if isinstance(entry, str):
        module, name = entry.split(":")
        entry = getattr(importlib.import_module(module), name)
    return entry


def build_store(store_type: str | StoreConfig, connection: dict | None = None, client: Any = None,
                index: dict | None = None) -> KnowledgeStore:
    """Build the adapter for `store_type` with its connection settings (catalogue `connection` keys).

    `index` (optional) is the store's index settings; queries need the metric, which some stores
    do not report. A `StoreConfig` (legacy environment configuration) is accepted on its own.
    """
    if isinstance(store_type, StoreConfig):
        return store_class(store_type.store_type)(store_type, client=client)
    return store_class(store_type)(connection or {}, client=client, index=index)
