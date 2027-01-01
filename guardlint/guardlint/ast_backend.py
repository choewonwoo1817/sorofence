"""Optional tree-sitter AST backend for GuardLint.

GuardLint must run anywhere with only the Python standard library, so its
baseline parser (``parsing.parse_rust``) masks comments/strings and locates
functions and ``#[contractimpl]`` regions with regular expressions. That
heuristic is good enough for well-formed Soroban code, but it has known
structural edge cases: functions inside inline ``mod`` blocks, multi-line
signatures, attributes separated by blank lines, and nested braces in
non-block contexts.

When the optional ``tree-sitter`` and ``tree-sitter-rust`` packages are
installed (``pip install tree-sitter tree-sitter-rust``, or the ``ast`` extra
in the root ``pyproject.toml``), GuardLint parses the real Rust grammar and
extracts the same facts from the syntax tree:

* every ``function_item`` (name, visibility, line, body span, enclosing
  ``#[contractimpl]`` impl block, contiguous preceding attributes/comments);
* test-only regions (``#[cfg(test)]`` items and ``#![cfg(test)]`` modules);
* the file-level ``#[contract]`` / ``contractmeta!`` / ``extend_ttl`` facts.

The regex parser stays as the zero-dependency fallback. ``ParsedFile.backend``
records which one produced a result, and the test suite checks that both
backends agree on the repository fixtures and the vault contract.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_AST_IMPORT_ERROR: str | None = None
_LANGUAGE = None
_PARSER_CLASS = None
try:  # pragma: no cover - exercised by the installed/absent environment
    import tree_sitter_rust
    from tree_sitter import Language, Parser

    _LANGUAGE = Language(tree_sitter_rust.language())
    _PARSER_CLASS = Parser
except Exception as exc:  # noqa: BLE001 - report the reason instead of hiding it
    _AST_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"

# Outer `#[cfg(test)]` on an item and inner `#![cfg(test)]` inside a file/module.
_CFG_TEST_RE = re.compile(r"#!?\[\s*cfg\s*\(\s*test\s*\)\s*\]")
_CONTRACTIMPL_ATTR_RE = re.compile(r"#\[\s*contractimpl\b")
_CONTRACT_ATTR_RE = re.compile(r"#\[\s*contract\s*\]")
_CONTRACTMETA_RE = re.compile(r"contractmeta!\s*\(")

_ATTR_OR_COMMENT = ("attribute_item", "line_comment", "block_comment")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SIMPLE_PATTERN_RE = re.compile(r"(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)")


def normalize_param_pattern(text: str) -> str:
    """Reduce a parameter pattern (`mut agent`, `(a, b)`, `_`) to an identifier-ish name."""
    stripped = text.strip()
    match = _SIMPLE_PATTERN_RE.fullmatch(stripped)
    if match is not None:
        return match.group(1)
    names = _IDENT_RE.findall(stripped)
    return "_".join(names) if names else stripped


def available() -> bool:
    """True when the optional tree-sitter Rust grammar is importable."""
    return _LANGUAGE is not None and _PARSER_CLASS is not None


def unavailable_reason() -> str | None:
    """Import error text when the backend is unavailable, else None."""
    if available():
        return None
    return _AST_IMPORT_ERROR or "tree-sitter is not installed"


@dataclass(frozen=True)
class AstFunction:
    """One ``function_item`` extracted from the syntax tree."""

    name: str
    is_pub: bool
    fn_line: int
    body_start_line: int
    body_end_line: int
    body_open: int  # character offset of the opening `{`
    body_close: int  # character offset of the matching `}`
    in_contractimpl: bool
    attrs: tuple[str, ...]
    params: tuple[str, ...] = ()


@dataclass(frozen=True)
class AstExtraction:
    functions: tuple[AstFunction, ...]
    file_is_test_only: bool
    has_contract_attr: bool
    has_contractimpl: bool
    has_contractmeta: bool
    has_extend_ttl: bool
    had_error: bool  # tree-sitter recovered from a syntax error in the file


def _byte_to_char_map(source: str, data: bytes) -> list[int] | None:
    """Map UTF-8 byte offsets to character offsets (None when the text is ASCII)."""
    if len(data) == len(source):
        return None
    mapping = [0] * (len(data) + 1)
    byte_index = 0
    for char_index, char in enumerate(source):
        width = len(char.encode("utf-8"))
        for offset in range(width):
            mapping[byte_index + offset] = char_index
        byte_index += width
    mapping[len(data)] = len(source)
    return mapping


def extract(source: str, masked: str) -> AstExtraction:
    """Parse ``source`` with tree-sitter-rust and return the structural facts.

    ``masked`` is the same-length comment/string-masked copy used by the rule
    detectors; it is only used for file-level substring facts that must stay
    identical between the two backends. Raises RuntimeError when the backend
    is unavailable (callers should check :func:`available` first).
    """
    if not available():
        raise RuntimeError("tree-sitter backend is not available")
    assert _PARSER_CLASS is not None and _LANGUAGE is not None
    data = source.encode("utf-8")
    tree = _PARSER_CLASS(_LANGUAGE).parse(data)
    root = tree.root_node
    mapping = _byte_to_char_map(source, data)

    def char_offset(byte_offset: int) -> int:
        return byte_offset if mapping is None else mapping[byte_offset]

    def text_of(node) -> str:
        return data[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def preceding_attrs(node) -> list[str]:
        """Contiguous attribute/comment siblings directly above ``node``."""
        attrs: list[str] = []
        current = node.prev_sibling
        while current is not None and current.type in _ATTR_OR_COMMENT:
            attrs.append(text_of(current))
            current = current.prev_sibling
        attrs.reverse()
        return attrs

    def preceding_attribute_items(node) -> list[str]:
        """Outer attribute items (`#[...]`) attached to ``node`` (ignores comments and blank lines)."""
        attrs: list[str] = []
        current = node.prev_sibling
        while current is not None and current.type in _ATTR_OR_COMMENT:
            if current.type == "attribute_item":
                attrs.append(text_of(current))
            current = current.prev_sibling
        attrs.reverse()
        return attrs

    def has_inner_cfg_test(node) -> bool:
        if node.type != "declaration_list" or not node.children:
            return False
        return any(
            child.type == "inner_attribute_item" and _CFG_TEST_RE.search(text_of(child)) is not None
            for child in node.children
        )

    def is_test_item(node) -> bool:
        if any(_CFG_TEST_RE.search(attr) for attr in preceding_attribute_items(node)):
            return True
        parent = node.parent
        return parent is not None and has_inner_cfg_test(parent)

    def is_test_region(node) -> bool:
        current = node
        while current is not None:
            if current.type in ("function_item", "mod_item", "impl_item") and is_test_item(current):
                return True
            current = current.parent
        return False

    def enclosing_contractimpl(node) -> bool:
        current = node.parent
        while current is not None:
            if current.type == "impl_item" and any(
                _CONTRACTIMPL_ATTR_RE.search(attr) for attr in preceding_attribute_items(current)
            ):
                return True
            current = current.parent
        return False

    file_is_test_only = any(
        child.type == "inner_attribute_item" and _CFG_TEST_RE.search(text_of(child)) is not None
        for child in root.children
    )
    if file_is_test_only:
        return AstExtraction(
            functions=(),
            file_is_test_only=True,
            has_contract_attr=False,
            has_contractimpl=False,
            has_contractmeta=False,
            has_extend_ttl=False,
            had_error=bool(root.has_error),
        )

    functions: list[AstFunction] = []
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "function_item":
            body = node.child_by_field_name("body")
            name_node = node.child_by_field_name("name")
            if body is not None and name_node is not None and body.type == "block" and not is_test_region(node):
                attrs = tuple(preceding_attrs(node))
                params: list[str] = []
                parameters_node = node.child_by_field_name("parameters")
                if parameters_node is not None:
                    for child in parameters_node.children:
                        if child.type == "parameter":
                            pattern = child.child_by_field_name("pattern")
                            if pattern is not None:
                                params.append(normalize_param_pattern(text_of(pattern)))
                        elif child.type == "self_parameter":
                            params.append("self")
                functions.append(
                    AstFunction(
                        name=text_of(name_node),
                        is_pub=any(child.type == "visibility_modifier" for child in node.children),
                        fn_line=name_node.start_point.row + 1,
                        body_start_line=body.start_point.row + 1,
                        body_end_line=body.end_point.row + 1,
                        body_open=char_offset(body.start_byte),
                        body_close=char_offset(body.end_byte) - 1,
                        in_contractimpl=enclosing_contractimpl(node),
                        attrs=attrs,
                        params=tuple(params),
                    )
                )
        # Push children in reverse so the DFS visits source order first.
        for child in reversed(node.children):
            stack.append(child)

    functions.sort(key=lambda fn: fn.body_open)
    non_test_has_extend_ttl = any(
        "extend_ttl" in masked[fn.body_open : fn.body_close + 1] for fn in functions
    )
    return AstExtraction(
        functions=tuple(functions),
        file_is_test_only=False,
        has_contract_attr=_CONTRACT_ATTR_RE.search(masked) is not None,
        has_contractimpl=_CONTRACTIMPL_ATTR_RE.search(masked) is not None,
        has_contractmeta=_CONTRACTMETA_RE.search(masked) is not None,
        has_extend_ttl=non_test_has_extend_ttl,
        had_error=bool(root.has_error),
    )
