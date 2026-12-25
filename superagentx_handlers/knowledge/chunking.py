"""Split a document's pages into chunks (RAG contract section 3, catalogue `chunking` fields).

Strategies:
    fixed       windows of about `chunk_size` tokens, cut at word boundaries
    recursive   split by `separators` in order until pieces fit, then pack pieces up to `chunk_size`
    sentence    pack whole sentences
    paragraph   pack whole paragraphs (blank-line separated)
    markdown    pack within each Markdown heading section; a chunk never spans two headings
    page        one chunk per page (no size limit)

Chunks never span two pages, so the recorded page is exact. Every strategy except `page` carries about `chunk_overlap` tokens of trailing text into the next chunk,
and splits a unit that alone exceeds `chunk_size` recursively. Chunks under `min_chunk_size` tokens are
merged into their neighbour. With `keep_tables`, a Markdown table (consecutive lines starting with
`|`) is never split, even when larger than `chunk_size`. `include_page` / `include_heading` record the
1-based page number and the Markdown heading in effect where the chunk starts.

Token counts: tiktoken's `cl100k_base` encoding when tiktoken is installed and its encoding file is
already available; otherwise an approximation of one token per 4 characters (rounded up), which is
close for English text with OpenAI-style tokenizers. `count_tokens` reports which is in use.
"""
import math
import re
from dataclasses import dataclass
from functools import lru_cache

from .catalog import validate_settings

HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(\S.*)$")
# Tokens are counted in slices: tiktoken's time grows with the square of the length of unbroken text.
COUNT_SLICE_CHARS = 2000
TABLE_LINE_RE = re.compile(r"^\s*\|")
DEFAULT_SEPARATORS = ["\n\n", "\n", ". ", " "]


@dataclass
class ChunkDraft:
    text: str
    page: int | None
    heading: str | None


@dataclass
class _Unit:
    text: str  # keeps its trailing separator, so units join with ""
    page: int
    heading: str | None
    atomic: bool = False
    section: int = 0


@lru_cache(maxsize=1)
def _encoding():
    try:
        import tiktoken
        return tiktoken.get_encoding("cl100k_base")
    except Exception:  # not installed, or the encoding file cannot be loaded (offline)
        return None


def tokenizer_name() -> str:
    return "tiktoken:cl100k_base" if _encoding() is not None else "approx:4-chars-per-token"


def count_tokens(text: str) -> int:
    if not text:
        return 0
    enc = _encoding()
    if enc is not None:
        return sum(len(enc.encode(text[i:i + COUNT_SLICE_CHARS], disallowed_special=()))
                   for i in range(0, len(text), COUNT_SLICE_CHARS))
    return math.ceil(len(text) / 4)


def _heading(line: str) -> str | None:
    """The text of a Markdown heading line, without closing #s; None for any other line."""
    m = HEADING_RE.match(line.rstrip())
    return (m.group(2).rstrip("#").rstrip() or m.group(2)) if m else None


def parse_separators(value: str | None) -> list[str]:
    """`\\n\\n,\\n,. , ` -> ["\\n\\n", "\\n", ". ", " "]: comma-separated, `\\n` is a line break."""
    if not value:
        return list(DEFAULT_SEPARATORS)
    out = [s.replace("\\n", "\n").replace("\\t", "\t") for s in value.split(",")]
    return [s for s in out if s] or list(DEFAULT_SEPARATORS)


def _split_keep(text: str, sep: str) -> list[str]:
    parts = text.split(sep)
    out = [p + sep for p in parts[:-1]] + [parts[-1]]
    return [p for p in out if p]


def _split_to_fit(text: str, size: int, separators: list[str]) -> list[str]:
    """Split text by the first separator that occurs, recursing until every piece fits `size` tokens."""
    if count_tokens(text) <= size:
        return [text]
    for i, sep in enumerate(separators):
        if sep in text:
            out = []
            for piece in _split_keep(text, sep):
                out.extend(_split_to_fit(piece, size, separators[i + 1:]))
            return out
    step = max(1, size * 4)  # no separator left: hard cut by characters
    return [text[i:i + step] for i in range(0, len(text), step)]


def _blocks(pages: list[str], keep_tables: bool):
    """Yield (text, page, heading, is_table, section) blocks: headings, tables and plain text runs."""
    heading, section = None, 0
    for page_no, page in enumerate(pages, start=1):
        lines = (page or "").splitlines(keepends=True)
        buf: list[str] = []
        table: list[str] = []

        def flush_text():
            if buf:
                yield "".join(buf), page_no, heading, False, section
                buf.clear()

        def flush_table():
            if table:
                yield "".join(table), page_no, heading, True, section
                table.clear()

        for line in lines:
            title = _heading(line)
            if keep_tables and TABLE_LINE_RE.match(line):
                yield from flush_text()
                table.append(line)
                continue
            yield from flush_table()
            if title:
                yield from flush_text()
                heading, section = title, section + 1
            buf.append(line)
        yield from flush_table()
        yield from flush_text()


def _units(pages, strategy, size, separators, keep_tables) -> list[_Unit]:
    units = []
    for text, page, heading, is_table, section in _blocks(pages, keep_tables):
        if not text.strip():
            continue
        if is_table:
            units.append(_Unit(text, page, heading, atomic=True, section=section))
            continue
        if strategy == "fixed":
            # Words grouped into ~64-character pieces (~16 tokens), so summed counts stay close to the
            # count of the joined text and windows still end at word boundaries.
            pieces = []
            for word in re.findall(r"\S+\s*", text):
                if pieces and len(pieces[-1]) + len(word) <= 64:
                    pieces[-1] += word
                else:
                    pieces.append(word)
        elif strategy == "sentence":
            pieces = [p for p in re.split(r"(?<=[.!?])(?=\s)", text) if p]
        elif strategy in ("paragraph", "markdown"):
            pieces = _split_keep(text, "\n\n")
        else:  # recursive
            pieces = [text]
        for piece in pieces:
            for part in _split_to_fit(piece, size, separators):
                units.append(_Unit(part, page, heading, section=section))
    return units


def _pack(units: list[_Unit], size: int, overlap: int, by_section: bool) -> list[ChunkDraft]:
    drafts: list[ChunkDraft] = []
    current: list[_Unit] = []
    tokens = 0

    def emit():
        text = "".join(u.text for u in current).strip()
        if text:
            first = next((u for u in current if u.text.strip()), current[0])
            drafts.append(ChunkDraft(text, first.page, first.heading))

    for unit in units:
        n = count_tokens(unit.text)
        # A chunk never spans two pages (so its page number is exact), nor two headings for markdown.
        boundary = bool(current) and (unit.page != current[-1].page
                                      or (by_section and unit.section != current[-1].section))
        if current and (boundary or tokens + n > size):
            emit()
            carry: list[_Unit] = []
            carried = 0
            if overlap and not boundary:
                for prev in reversed(current):
                    t = count_tokens(prev.text)
                    if prev.atomic or carried + t > overlap or carried + t + n > size:
                        break
                    carry.insert(0, prev)
                    carried += t
            current, tokens = carry, carried
        current.append(unit)
        tokens += n
    if current:
        emit()
    return drafts


def _merge_small(drafts: list[ChunkDraft], min_tokens: int) -> list[ChunkDraft]:
    groups: list[list[ChunkDraft]] = []  # joined once at the end: growing one string is quadratic
    for d in drafts:
        if groups and count_tokens(d.text) < min_tokens:
            groups[-1].append(d)
        else:
            groups.append([d])
    out = [ChunkDraft("\n".join(d.text for d in g), g[0].page, g[0].heading) for g in groups]
    if len(out) > 1 and count_tokens(out[0].text) < min_tokens:
        first = out.pop(0)
        out[0] = ChunkDraft(first.text + "\n" + out[0].text, first.page, first.heading)
    return out


def chunk_document(*, pages: list[str], title: str, settings: dict) -> list[ChunkDraft]:
    """Chunk `pages` (one string per page; a non-paged document is one page) with the catalogue settings."""
    s = validate_settings("chunking", settings)
    strategy = s["strategy"]
    if strategy == "page":
        drafts = []
        for page_no, page in enumerate(pages, start=1):
            if (page or "").strip():
                heading = next((h for h in map(_heading, page.splitlines()) if h), None)
                drafts.append(ChunkDraft(page.strip(), page_no, heading))
    else:
        size, overlap = int(s["chunk_size"]), int(s["chunk_overlap"])
        separators = parse_separators(s["separators"]) if strategy == "recursive" else list(DEFAULT_SEPARATORS)
        units = _units(pages, strategy, size, separators, bool(s["keep_tables"]))
        drafts = _pack(units, size, overlap, by_section=strategy == "markdown")
    drafts = _merge_small(drafts, int(s["min_chunk_size"]))
    return [ChunkDraft(d.text, d.page if s["include_page"] else None, d.heading if s["include_heading"] else None)
            for d in drafts]
