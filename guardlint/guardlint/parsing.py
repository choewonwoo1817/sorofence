"""Lightweight Rust source parsing for GuardLint.

GuardLint deliberately does not require a full Rust parser: it needs to run
anywhere (a judge's laptop, CI, the SoroFence console) with the standard
library only. The parser masks comments and string literals, then locates
functions, their bodies, and the `#[contractimpl]` regions that mark public
contract entry points.

When the optional ``tree-sitter`` + ``tree-sitter-rust`` packages are
installed, :mod:`guardlint.ast_backend` parses the real Rust grammar instead
and extracts the same functions, bodies, attributes and ``#[contractimpl]``
regions from syntax-tree nodes; the regex parser is the zero-dependency
fallback. ``ParsedFile.backend`` records which backend ran.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import ast_backend


@dataclass(frozen=True)
class RustFunction:
    """A function definition found in a Rust source file."""

    name: str
    is_pub: bool
    fn_line: int
    body_start_line: int
    body_end_line: int
    body: str  # masked body (comments and string contents blanked out)
    in_contractimpl: bool
    body_offset: int = 0  # character offset of the body inside ParsedFile.masked
    attrs: tuple[str, ...] = ()
    params: tuple[str, ...] = ()
    source_body: str = ""  # original body for literal-aware checks; comments are tokenized away


@dataclass
class ParsedFile:
    """A parsed Rust file: original source, masked source and functions."""

    path: str
    source: str
    masked: str
    lines: list[str] = field(default_factory=list)
    functions: list[RustFunction] = field(default_factory=list)
    line_offsets: list[int] = field(default_factory=list)

    # File-level facts used by rules.
    has_contract_attr: bool = False
    has_contractimpl: bool = False
    has_contractmeta: bool = False
    has_extend_ttl: bool = False

    # Optional cross-file call graph. None means single-file analysis.
    crate_index: object | None = field(default=None, repr=False, compare=False)

    # "tree-sitter" when the optional AST backend parsed the file, "regex" for
    # the zero-dependency fallback. compare=False keeps both backends' results
    # comparable in parity tests.
    backend: str = field(default="regex", compare=False)

    def line_of(self, index: int) -> int:
        """1-indexed line number of a character offset in the masked source."""
        lo, hi = 0, len(self.line_offsets) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.line_offsets[mid] <= index:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def column_of(self, index: int) -> int:
        line = self.line_of(index)
        return index - self.line_offsets[line - 1] + 1

    def snippet(self, line: int, limit: int = 160) -> str:
        if 1 <= line <= len(self.lines):
            text = self.lines[line - 1].strip()
            return text if len(text) <= limit else text[: limit - 1] + "…"
        return ""


def mask_rust(source: str) -> str:
    """Return a same-length copy of `source` with comments and string contents blanked.

    Newlines are preserved so offsets and line numbers stay valid. Code matching
    (require_auth, .set(, arithmetic, ...) runs on the masked text, so a
    commented-out `require_auth()` or a key hidden in a string literal can never
    satisfy a rule.
    """
    out = list(source)
    n = len(source)
    i = 0

    def blank(start: int, end: int) -> None:
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        ch = source[i]
        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i)
            if j == -1:
                j = n
            blank(i, j)
            i = j
            continue
        # Block comment (Rust block comments nest)
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if source.startswith("/*", j):
                    depth += 1
                    j += 2
                elif source.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
            continue
        # Raw string: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw = _match_raw_string(source, i)
        if raw is not None:
            quote_start, close_quote, end = raw
            blank(quote_start + 1, close_quote)
            i = end
            continue
        # Normal, byte, or C string: "..." / b"..." / c"..."
        if ch == '"' or (
            ch in ("b", "c")
            and i + 1 < n
            and source[i + 1] == '"'
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            start = i + (1 if ch in ("b", "c") else 0)
            j = start + 1
            while j < n:
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == '"':
                    j += 1
                    break
                j += 1
            blank(start + 1, j - 1)
            i = j
            continue
        # Char literal: 'x', '\n', '\u{1F600}', b'x'. Lifetimes ('a) are left alone.
        char_match = _CHAR_RE.match(source, i)
        if char_match is not None:
            blank(i + 1, char_match.end() - 1)
            i = char_match.end()
            continue
        i += 1

    return "".join(out)


_CHAR_RE = re.compile(
    r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^'\\\n])'"
)
_RAW_START_RE = re.compile(r"[bc]?r(?P<hashes>\#*)\"")
# Match `fn name` anywhere a Rust item can start (line start, after `{`, after
# `;`, after an inline `mod x { ... }`), not only at the beginning of a line.
# A look-behind on a non-identifier character prevents matches inside identifiers.
_FN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<pub>pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?(?:extern\s+\"[^\"]*\"\s+)?"
    r"fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
)
_CONTRACTIMPL_RE = re.compile(r"#\[\s*contractimpl\b[^\]]*\]")
_CFG_TEST_RE = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")
_INNER_CFG_TEST_RE = re.compile(r"#!\[\s*cfg\s*\(\s*test\s*\)\s*\]")
_CONTRACT_ATTR_RE = re.compile(r"#\[\s*contract\s*\]")
_CONTRACTMETA_RE = re.compile(r"contractmeta!\s*\(")


def _match_raw_string(source: str, i: int) -> tuple[int, int, int] | None:
    """If a raw string starts at i, return (opening quote, closing quote, end offset)."""
    m = _RAW_START_RE.match(source, i)
    if m is None:
        return None
    if i > 0 and (source[i - 1].isalnum() or source[i - 1] == "_"):
        return None
    quote_pos = m.end() - 1
    closing = '"' + m.group("hashes")
    end = source.find(closing, quote_pos + 1)
    if end == -1:
        return quote_pos, len(source), len(source)
    return quote_pos, end, end + len(closing)


def _match_brace(masked: str, open_index: int) -> int:
    """Return the index of the `}` matching the `{` at open_index (or len)."""
    depth = 0
    for j in range(open_index, len(masked)):
        c = masked[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j
    return len(masked)


def _regex_param_names(masked: str, fn_end: int) -> tuple[str, ...]:
    """Extract normalised parameter names from a regex-parsed function signature."""
    cursor = fn_end
    n = len(masked)
    while cursor < n and masked[cursor].isspace():
        cursor += 1
    if cursor < n and masked[cursor] == "<":
        gdepth = 0
        while cursor < n:
            ch = masked[cursor]
            if ch == "<":
                gdepth += 1
            elif ch == ">" and not (cursor > 0 and masked[cursor - 1] == "-"):
                gdepth -= 1
                if gdepth == 0:
                    cursor += 1
                    break
            cursor += 1
    open_idx = masked.find("(", cursor)
    if open_idx == -1:
        return ()
    depth = 0
    close_idx = len(masked)
    for j in range(open_idx, len(masked)):
        if masked[j] == "(":
            depth += 1
        elif masked[j] == ")":
            depth -= 1
            if depth == 0:
                close_idx = j
                break
    inner = masked[open_idx + 1 : close_idx]
    segments: list[str] = []
    current: list[str] = []
    depth = 0
    for i, ch in enumerate(inner):
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>" and not (ch == ">" and i > 0 and inner[i - 1] == "-"):
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            segments.append("".join(current))
            current = []
            continue
        current.append(ch)
    if current:
        segments.append("".join(current))
    params: list[str] = []
    for segment in segments:
        if not segment.strip():
            continue
        # Pattern is the part before the first top-level `:` of the parameter.
        cut = len(segment)
        depth = 0
        for i, ch in enumerate(segment):
            if ch in "([{<":
                depth += 1
            elif ch in ")]}>" and not (ch == ">" and i > 0 and segment[i - 1] == "-"):
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                cut = i
                break
        params.append(ast_backend.normalize_param_pattern(segment[:cut]))
    return tuple(params)


def _line_offsets(source: str) -> list[int]:
    offsets = [0]
    for idx, ch in enumerate(source):
        if ch == "\n":
            offsets.append(idx + 1)
    return offsets


def _collect_regions(masked: str, pattern: re.Pattern[str]) -> list[tuple[int, int]]:
    """Find blocks following each attribute match (from the attribute to its closing brace)."""
    regions: list[tuple[int, int]] = []
    for m in pattern.finditer(masked):
        # Ignore separators in array lengths, signatures and generic field types.
        depth = 0
        for pos in range(m.end(), len(masked)):
            ch = masked[pos]
            if ch in "([<":
                depth += 1
            elif ch in ")]>" and not (ch == ">" and masked[pos - 1] == "-"):
                depth = max(0, depth - 1)
            elif depth == 0 and ch in "{;,}":
                break
        else:
            regions.append((m.start(), m.end()))
            continue
        if ch != "{":
            regions.append((m.start(), pos + 1))
            continue
        open_idx = pos
        close_idx = _match_brace(masked, open_idx)
        regions.append((m.start(), close_idx))
    return regions


def _apply_ast_extraction(parsed: ParsedFile, extraction: ast_backend.AstExtraction) -> ParsedFile:
    """Fill ``parsed`` from tree-sitter syntax-tree facts (same shape as the regex path)."""
    parsed.backend = "tree-sitter"
    if extraction.file_is_test_only:
        return parsed
    parsed.has_contract_attr = extraction.has_contract_attr
    parsed.has_contractimpl = extraction.has_contractimpl
    parsed.has_contractmeta = extraction.has_contractmeta
    parsed.has_extend_ttl = extraction.has_extend_ttl
    masked = parsed.masked
    for fn in extraction.functions:
        if fn.body_close <= fn.body_open:
            continue
        open_line = parsed.line_of(fn.body_open)
        close_line = parsed.line_of(fn.body_close)
        parsed.functions.append(
            RustFunction(
                name=fn.name,
                is_pub=fn.is_pub,
                fn_line=fn.fn_line,
                body_start_line=open_line,
                body_end_line=close_line,
                body=masked[fn.body_open + 1 : fn.body_close],
                in_contractimpl=fn.in_contractimpl,
                body_offset=fn.body_open + 1,
                attrs=fn.attrs,
                params=fn.params,
                source_body=parsed.source[fn.body_open + 1 : fn.body_close],
            )
        )
    return parsed


def parse_rust(path: str, source: str, *, backend: str = "auto") -> ParsedFile:
    """Parse a Rust source file into functions and file-level facts.

    ``backend`` is ``"auto"`` (tree-sitter when installed, regex otherwise),
    ``"tree-sitter"``, or ``"regex"`` (forces the fallback; used by parity tests).
    """
    masked = mask_rust(source)
    parsed = ParsedFile(
        path=path,
        source=source,
        masked=masked,
        lines=source.splitlines(),
        line_offsets=_line_offsets(source),
    )
    if backend != "regex" and ast_backend.available():
        extraction = ast_backend.extract(source, masked)
        return _apply_ast_extraction(parsed, extraction)
    if backend == "tree-sitter" and not ast_backend.available():
        raise RuntimeError(f"tree-sitter backend requested but unavailable: {ast_backend.unavailable_reason()}")
    parsed.backend = "regex"
    # Only treat `#![cfg(test)]` at top-level brace depth 0 as marking the whole file test-only.
    inner_test_regions: list[tuple[int, int]] = []
    for im in _INNER_CFG_TEST_RE.finditer(masked):
        open_stack: list[int] = []
        for idx in range(im.start()):
            c = masked[idx]
            if c == "{":
                open_stack.append(idx)
            elif c == "}" and open_stack:
                open_stack.pop()
        if not open_stack:
            return parsed
        enclosing_open = open_stack[-1]
        inner_test_regions.append((enclosing_open, _match_brace(masked, enclosing_open)))
    parsed.has_contract_attr = _CONTRACT_ATTR_RE.search(masked) is not None
    parsed.has_contractmeta = _CONTRACTMETA_RE.search(masked) is not None

    contractimpl_regions = _collect_regions(masked, _CONTRACTIMPL_RE)
    parsed.has_contractimpl = bool(contractimpl_regions)
    test_regions = _collect_regions(masked, _CFG_TEST_RE) + inner_test_regions

    def inside(pos: int, regions: list[tuple[int, int]]) -> bool:
        return any(start <= pos <= end for start, end in regions)

    for m in _FN_RE.finditer(masked):
        name = m.group("name")
        sig_depth = 0
        open_idx = -1
        is_decl = False
        for pos in range(m.end(), len(masked)):
            c = masked[pos]
            if c in "([<":
                sig_depth += 1
            elif c in ")]>" and not (c == ">" and pos > 0 and masked[pos - 1] == "-"):
                sig_depth = max(0, sig_depth - 1)
            elif sig_depth == 0:
                if c == "{":
                    open_idx = pos
                    break
                if c == ";":
                    is_decl = True
                    break
        if open_idx == -1 or is_decl:
            continue  # trait method declaration without a body
        close_idx = _match_brace(masked, open_idx)
        fn_pos = m.start("name")
        if inside(fn_pos, test_regions):
            continue  # test code is not contract code
        attrs: list[str] = []
        line_no = parsed.line_of(fn_pos)
        cursor = line_no - 2  # 0-indexed line above the fn
        while cursor >= 0:
            text = parsed.lines[cursor].strip()
            if text.startswith("#[") or text.startswith("///") or text.startswith("//!"):
                attrs.append(text)
                cursor -= 1
                continue
            break
        parsed.functions.append(
            RustFunction(
                name=name,
                is_pub=m.group("pub") is not None,
                fn_line=line_no,
                body_start_line=parsed.line_of(open_idx),
                body_end_line=parsed.line_of(close_idx),
                body=masked[open_idx + 1 : close_idx],
                in_contractimpl=inside(fn_pos, contractimpl_regions),
                body_offset=open_idx + 1,
                attrs=tuple(reversed(attrs)),
                params=_regex_param_names(masked, m.end()),
                source_body=source[open_idx + 1 : close_idx],
            )
        )

    parsed.has_extend_ttl = any("extend_ttl" in fn.body for fn in parsed.functions)
    return parsed
