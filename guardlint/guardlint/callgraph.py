"""Cross-file call graph for GuardLint.

GuardLint's rules run per file, but Soroban contracts are routinely split across
modules (``src/lib.rs`` + ``src/guard.rs`` / ``src/guard/mod.rs``). An entrypoint
in ``lib.rs`` may call ``crate::guard::require_owner(&env)`` or import it with
``use crate::guard::require_owner;``; the storage write may happen in another
module. Without cross-file resolution OG001/OG013 produce both false positives
(a helper in another file that *does* call ``require_auth`` is invisible) and
false negatives (a write helper in another file that never calls ``require_auth``
is invisible).

This module builds a lightweight per-crate index from the files a ``scan_paths``
call discovered:

* each file gets a Rust module path derived from its location under ``src/``
  (``src/lib.rs`` / ``src/main.rs`` -> ``crate``; ``src/guard.rs`` -> ``crate::guard``;
  ``src/guard/mod.rs`` -> ``crate::guard``; ``src/foo/bar.rs`` -> ``crate::foo::bar``)
* ``use`` declarations are parsed into an import table (``use crate::guard::x;``,
  ``use crate::guard::{x, y as z};``, glob ``use crate::guard::*;``)
* given a function, :meth:`CrateIndex.resolve_callees` returns the functions in
  other files that its body calls either by qualified path
  (``guard::x(..)``, ``crate::guard::x(..)``, ``self::x``, ``super::x``) or by an
  imported local name.

It is intentionally conservative: unqualified calls are only resolved through an
explicit import or glob import, never by guessing a unique name elsewhere in the
crate.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from .parsing import ParsedFile, RustFunction

_USE_RE = re.compile(r"(?<![A-Za-z0-9_])use\s+([^;]+);")
_QUALIFIED_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)"
    r"\s*(?:::\s*<[^>{};()]*>)?\s*\("
)
_MOD_DECL_RE = re.compile(r"(?<![A-Za-z0-9_])mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")


@dataclass(frozen=True)
class ImportEntry:
    """One imported name (or glob) bound in a file."""

    local: str  # local name, or "*" for a glob import
    path: tuple[str, ...]  # absolute module path starting with "crate"
    alias: str | None = None


@dataclass
class _FileInfo:
    parsed: ParsedFile
    module_path: tuple[str, ...]
    crate: str = ""
    imports: list[ImportEntry] = field(default_factory=list)
    mod_decls: set[str] = field(default_factory=set)


def _crate_src_dir(file: ParsedFile) -> str:
    """Return the crate ``src`` directory a file belongs to (grouping key)."""
    path = file.path.replace("\\", "/")
    parts = path.split("/")
    for idx in range(len(parts) - 2, -1, -1):
        if parts[idx] == "src":
            return "/".join(parts[: idx + 1])
    return path.rsplit("/", 1)[0] if "/" in path else "."


def _split_top_level(text: str, separator: str = ",") -> list[str]:
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in text:
        if ch in "{(":
            depth += 1
        elif ch in "})":
            depth -= 1
        elif ch == separator and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(ch)
    parts.append("".join(current))
    return [part.strip() for part in parts if part.strip()]


def _expand_use_tree(tree: str) -> list[str]:
    """Expand ``a::b::{c, d::e as f}`` into full ``a::b::c`` style paths."""
    tree = tree.strip()
    if not tree:
        return []
    open_idx = tree.find("{")
    if open_idx != -1:
        head = tree[:open_idx].rstrip(":").strip()
        depth = 0
        close_idx = -1
        for idx in range(open_idx, len(tree)):
            if tree[idx] == "{":
                depth += 1
            elif tree[idx] == "}":
                depth -= 1
                if depth == 0:
                    close_idx = idx
                    break
        body = tree[open_idx + 1 : close_idx] if close_idx != -1 else tree[open_idx + 1 :]
        out: list[str] = []
        for item in _split_top_level(body):
            for sub in _expand_use_tree(item):
                if sub == "self":
                    if head:
                        out.append(head)
                else:
                    out.append(f"{head}::{sub}" if head else sub)
        return out
    return [tree]


def _normalize_path_parts(raw: str, module_path: tuple[str, ...]) -> tuple[str, ...] | None:
    text = raw.strip()
    if not text:
        return None
    while text.startswith("::"):
        text = text[2:]
    parts = [p.strip() for p in text.split("::") if p.strip()]
    if not parts:
        return None
    head = parts[0]
    if head == "crate":
        return ("crate", *parts[1:])
    if head == "self":
        return (*module_path, *parts[1:])
    if head == "super":
        base = list(module_path)
        rest = parts
        while rest and rest[0] == "super":
            if len(base) > 1:
                base.pop()
            rest = rest[1:]
        return (*base, *rest)
    # Relative path: resolved against the current module first by callers.
    return (head, *parts[1:])


def _parse_imports(parsed: ParsedFile, module_path: tuple[str, ...]) -> list[ImportEntry]:
    entries: list[ImportEntry] = []
    for match in _USE_RE.finditer(parsed.masked):
        raw_tree = match.group(1)
        # Masking blanks string contents but keeps identifiers; drop leading "pub use"? already matched after use.
        for expanded in _expand_use_tree(raw_tree):
            text = expanded.strip()
            alias: str | None = None
            as_match = re.search(r"\s+as\s+([A-Za-z_][A-Za-z0-9_]*)$", text)
            if as_match:
                alias = as_match.group(1)
                text = text[: as_match.start()].strip()
            if text.endswith("::*"):
                path_text = text[:-3]
                path = _normalize_path_parts(path_text, module_path)
                if path:
                    entries.append(ImportEntry(local="*", path=path))
                continue
            path = _normalize_path_parts(text, module_path)
            if not path:
                continue
            local = alias or path[-1]
            entries.append(ImportEntry(local=local, path=path, alias=alias))
    return entries


class CrateIndex:
    """Module/import table for all parsed files that belong to the same crate."""

    def __init__(self, files: list[ParsedFile]):
        self.files = files
        self._infos: dict[int, _FileInfo] = {}
        self._modules: dict[tuple[str, tuple[str, ...]], list[_FileInfo]] = defaultdict(list)
        for parsed in files:
            src_dir = _crate_src_dir(parsed)
            # Normalize the file path relative to the crate src directory for module paths.
            path = parsed.path.replace("\\", "/")
            if src_dir not in (".", "") and path.startswith(src_dir + "/"):
                rel = path[len(src_dir) + 1 :]
            else:
                rel = path.rsplit("/", 1)[-1]
            module_path = _module_path_from_rel(rel)
            info = _FileInfo(
                parsed=parsed,
                module_path=module_path,
                crate=src_dir,
                imports=_parse_imports(parsed, module_path),
                mod_decls=set(_MOD_DECL_RE.findall(parsed.masked)),
            )
            self._infos[id(parsed)] = info
            self._modules[(src_dir, module_path)].append(info)

    def module_path(self, parsed: ParsedFile) -> tuple[str, ...]:
        info = self._infos.get(id(parsed))
        return info.module_path if info is not None else ("crate",)

    def display_name(self, parsed: ParsedFile, fn: RustFunction) -> str:
        module = self.module_path(parsed)
        if len(module) <= 1:
            return fn.name
        return "::".join((*module[1:], fn.name))

    def _functions_in(
        self, source: _FileInfo, module: tuple[str, ...], name: str
    ) -> list[tuple[ParsedFile, RustFunction]]:
        out: list[tuple[ParsedFile, RustFunction]] = []
        for info in self._modules.get((source.crate, module), []):
            for candidate in info.parsed.functions:
                if candidate.name == name:
                    out.append((info.parsed, candidate))
        return out

    def _resolve_module_path(self, info: _FileInfo, parts: list[str]) -> tuple[tuple[str, ...] | None, str]:
        """Resolve a qualified call path into (module path, function name)."""
        if not parts:
            return None, ""
        function_name = parts[-1]
        module_parts = parts[:-1]
        if not module_parts:
            return None, function_name
        head = module_parts[0]
        rest = module_parts[1:]
        if head == "crate":
            return ("crate", *rest), function_name
        if head == "self":
            return (*info.module_path, *rest), function_name
        if head == "super":
            base = list(info.module_path)
            remaining = list(module_parts)
            while remaining and remaining[0] == "super":
                if len(base) > 1:
                    base.pop()
                remaining = remaining[1:]
            return (*base, *remaining), function_name
        # An imported module name or alias (e.g. `use crate::guard;` or `use crate::guard as g;`).
        for entry in info.imports:
            if entry.local == head and entry.local != "*":
                return (*entry.path, *rest), function_name
        # `mod guard;` in this file (or crate root): crate-root relative module.
        if len(info.module_path) <= 1:
            return ("crate", *module_parts), function_name
        return (head, *rest), function_name

    def resolve_callees(self, parsed: ParsedFile, fn: RustFunction) -> list[tuple[ParsedFile, RustFunction, str]]:
        """Functions in other files of the same crate that ``fn`` calls."""
        info = self._infos.get(id(parsed))
        if info is None or fn.body.strip() == "":
            return []
        body = fn.body
        results: list[tuple[ParsedFile, RustFunction, str]] = []
        seen: set[tuple[int, int]] = set()

        def add(target_parsed: ParsedFile, target_fn: RustFunction) -> None:
            if target_parsed is parsed:
                return  # same-file calls are handled by the existing per-file graph
            key = (id(target_parsed), id(target_fn))
            if key in seen:
                return
            seen.add(key)
            results.append((target_parsed, target_fn, self.display_name(target_parsed, target_fn)))

        # 1. Qualified calls: `guard::authorize(..)`, `crate::guard::authorize(..)`.
        for match in _QUALIFIED_CALL_RE.finditer(body):
            parts = match.group(1).split("::")
            module, function_name = self._resolve_module_path(info, parts)
            if module is None:
                continue
            for target_parsed, target_fn in self._functions_in(info, module, function_name):
                add(target_parsed, target_fn)
            # Fallback for `guard::authorize` written from a non-root module without
            # `crate::`: try the crate-root relative module too.
            if len(info.module_path) > 1 and parts[0] not in ("crate", "self", "super"):
                for target_parsed, target_fn in self._functions_in(info, ("crate", *parts[:-1]), parts[-1]):
                    add(target_parsed, target_fn)

        # 2. Bare calls resolved through explicit `use` imports.
        for entry in info.imports:
            if entry.local == "*" or len(entry.path) < 2:
                continue
            function_name = entry.path[-1]
            module = entry.path[:-1]
            pattern = re.compile(
                rf"(?<![A-Za-z0-9_:.]){re.escape(entry.local)}\s*(?:::\s*<[^>{{}};()]*>)?\s*\("
            )
            if pattern.search(body) is None:
                continue
            for target_parsed, target_fn in self._functions_in(info, module, function_name):
                add(target_parsed, target_fn)
            if module and module[0] != "crate":
                for candidate_mod in (("crate", *module), (*info.module_path, *module)):
                    for target_parsed, target_fn in self._functions_in(info, candidate_mod, function_name):
                        add(target_parsed, target_fn)

        # 3. Bare calls resolved through a glob import `use crate::guard::*;`.
        for entry in info.imports:
            if entry.local != "*":
                continue
            candidate_mods = [entry.path]
            if entry.path and entry.path[0] != "crate":
                candidate_mods.extend([("crate", *entry.path), (*info.module_path, *entry.path)])
            for mod_key in candidate_mods:
                for target_info in self._modules.get((info.crate, mod_key), []):
                    for target_fn in target_info.parsed.functions:
                        pattern = re.compile(
                            rf"(?<![A-Za-z0-9_:.]){re.escape(target_fn.name)}\s*(?:::\s*<[^>{{}};()]*>)?\s*\("
                        )
                        if pattern.search(body) is not None:
                            add(target_info.parsed, target_fn)

        return results


def _module_path_from_rel(rel: str) -> tuple[str, ...]:
    parts = [p for p in rel.replace("\\", "/").split("/") if p and p != "."]
    if not parts:
        return ("crate",)
    filename = parts[-1]
    stem = filename[:-3] if filename.endswith(".rs") else filename
    parents = parts[:-1]
    if stem in ("lib", "main", "mod"):
        return ("crate", *parents)
    return ("crate", *parents, stem)
