"""GuardLint detection rules for Stellar Soroban (Rust) contracts.

Each rule is a pure function from a ParsedFile to a list of Findings. The rule
set follows the vulnerability classes in Stellar's official smart-contract
security guidance (missing authorization, arbitrary contract calls,
reinitialization, integer overflow, storage/TTL failures, malformed input,
unbounded resource use, hardcoded secrets) plus Soroban-specific hygiene.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass

from .models import Finding, Rule, Severity
from .parsing import _CHAR_RE, ParsedFile, RustFunction, _match_brace, _match_raw_string

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_MUTATION_RE = re.compile(
    r"\.\s*(?:set|remove|update|try_update)(?:\s*::\s*<[^>{};()]*>)?\s*\(|"
    r"\.\s*(?:transfer|transfer_from|mint|burn|burn_from|approve|clawback)\s*\(|"
    r"update_current_contract"
)
_TTL_CHECKS = [
    (
        re.compile(rf"{kind}\s*\(\s*\)\s*\.\s*(?:set|update|try_update)(?:\s*::\s*<[^>{{}};()]*>)?\s*\("),
        re.compile(rf"{kind}\s*\(\s*\)\s*\.\s*extend_ttl\s*\("),
    )
    for kind in ("persistent", "instance")
]
_UNWRAP_RE = re.compile(r"\.(?:unwrap|expect)\s*\(")
_DYNAMIC_CALL_RE = re.compile(r"\b(?:try_)?invoke_contract\b")
_UNTYPED_KEY_RE = re.compile(
    r"\.(?:get|set|has|remove|update|try_update)(?:\s*::\s*<[^>{};()]*>)?\s*\(\s*&?\s*(?:symbol_short!|Symbol::new\b|String::from_str\b|\")"
)
_BARE_PANIC_RE = re.compile(r"(?<![A-Za-z0-9_.])(?:panic|assert|assert_eq|assert_ne)!\s*\(")
_PANIC_OK_RE = re.compile(r"panic_with_error!")
_DEPRECATED_EVENTS_RE = re.compile(r"\.events\s*\(\s*\)\s*\.\s*publish\s*\(")
_BYTE_SLICE_RE = re.compile(r"\.slice\s*\(|copy_into_slice\s*\(|from_xdr\s*\(")
_LEN_CHECK_RE = re.compile(r"\.len\s*\(\s*\)")
_SECRET_SEED_RE = re.compile(r"(?<![A-Za-z0-9])S[A-Z2-7]{55}(?![A-Za-z0-9])")
_PEM_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

_AMOUNT_WORD = (
    r"(?:amount|limit|balance|spent|total|supply|price|shares|assets|deposit|"
    r"withdraw|fee|quota|budget|allowance|credit|debt|collateral|reserve|payout)"
)
# `something_with_amount + other` / `total_balance -= x` / `fee *= 2`
_ARITH_RE = re.compile(
    rf"\b[A-Za-z0-9_]*{_AMOUNT_WORD}[A-Za-z0-9_]*\s*(?:\+=|-=|\*=|/=|[+\-*])\s*[A-Za-z0-9_(]"
)
_SAFE_ARITH_RE = re.compile(r"(?:checked|saturating|wrapping|overflowing)_|overflow_checks|//|/\*")

_VIEW_PREFIXES = ("get_", "is_", "has_", "preview_", "evaluate_", "simulate_", "view_")
_INIT_NAMES = {"initialize", "init", "setup"}
_PRIVILEGED_NAMES = {"upgrade", "set_admin", "transfer_ownership", "set_owner", "change_owner"}

REFS = {
    "auth": "https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization",
    "security": "https://skills.stellar.org/skills/stellar-smart-contracts/security.md",
    "events": "https://developers.stellar.org/docs/build/guides/events/publish",
    "storage": "https://developers.stellar.org/docs/learn/fundamentals/contract-development/storage/state-archival",
    "errors": "https://developers.stellar.org/docs/learn/fundamentals/contract-development/errors-and-debugging/errors",
    "auth_framework": "https://github.com/stellar/stellar-protocol/blob/2f46a44460e3b5bf8cad2c71ac74b1b220e24834/core/cap-0046-11.md",
}


def _find_line(fn: RustFunction, parsed: ParsedFile, pattern: re.Pattern[str]) -> int | None:
    """First source line inside `fn`'s body where `pattern` matches (masked body)."""
    m = pattern.search(fn.body)
    if m is None:
        return None
    return parsed.line_of(fn.body_offset + m.start())


def _loc(parsed: ParsedFile, fn: RustFunction | None, line: int) -> dict:
    """Common location fields for a finding."""
    loc = {
        "file": parsed.path,
        "line": line,
        "snippet": parsed.snippet(line),
    }
    if fn is not None:
        loc["function"] = fn.name
    return loc


def _is_entrypoint(fn: RustFunction) -> bool:
    return fn.in_contractimpl and fn.is_pub and fn.name != "__constructor"


def _local_callees(fn: RustFunction, parsed: ParsedFile) -> list[tuple[ParsedFile, RustFunction, str]]:
    """Module-level functions in the same file called from ``fn``'s body."""
    found: list[tuple[ParsedFile, RustFunction, str]] = []
    seen: set[int] = set()
    for name in sorted({candidate.name for candidate in parsed.functions}):
        if name == fn.name:
            continue
        pattern = rf"(?<![A-Za-z0-9_.]){re.escape(name)}\s*(?:::\s*<[^>]*>)?\s*\("
        if re.search(pattern, fn.body) is None:
            continue
        for candidate in parsed.functions:
            if candidate.name == name and id(candidate) not in seen:
                seen.add(id(candidate))
                found.append((parsed, candidate, name))
    return found


def _callees(fn: RustFunction, parsed: ParsedFile) -> list[tuple[ParsedFile, RustFunction, str]]:
    """Helpers called from ``fn``, same file first, then other files of the same crate."""
    found = _local_callees(fn, parsed)
    index = getattr(parsed, "crate_index", None)
    if index is not None:
        found.extend(index.resolve_callees(parsed, fn))  # type: ignore[union-attr]
    if "false" in fn.body:
        live = _live_body(fn.body)
        if live != fn.body:
            return [item for item in found if re.search(r"\b" + re.escape(item[1].name) + r"\b", live)]
    return found


def _find_call_path(fn: RustFunction, parsed: ParsedFile, predicate) -> list[str] | None:
    """Shortest helper call chain from ``fn`` to a function matching ``predicate``.

    Follows module-level helper calls breadth-first and stops at cycles. The call
    graph covers the whole crate: same-file helpers, ``use crate::module::name``
    imports, glob imports and qualified ``module::name(..)`` / ``crate::module::name(..)``
    calls into sibling files. Returns the chain of display names
    (including ``fn.name``) or ``None`` when no reachable function matches.
    """
    if predicate(fn):
        return [fn.name]
    seen: set[tuple[int, int]] = {(id(parsed), id(fn))}
    frontier: deque[tuple[ParsedFile, RustFunction, list[str]]] = deque(
        (callee_parsed, callee_fn, [fn.name, label]) for callee_parsed, callee_fn, label in _callees(fn, parsed)
    )
    while frontier:
        callee_parsed, callee_fn, path = frontier.popleft()
        key = (id(callee_parsed), id(callee_fn))
        if key in seen:
            continue
        seen.add(key)
        if predicate(callee_fn):
            return path
        for next_parsed, next_fn, label in _callees(callee_fn, callee_parsed):
            if (id(next_parsed), id(next_fn)) not in seen:
                frontier.append((next_parsed, next_fn, path + [label]))
    return None


def _directly_mutates(fn: RustFunction) -> bool:
    return _MUTATION_RE.search(fn.body) is not None


def _directly_authorizes(fn: RustFunction) -> bool:
    return re.search(r"\.\s*require_auth(?:_for_args)?\s*\(", fn.body) is not None


def _mutation_path(fn: RustFunction, parsed: ParsedFile) -> list[str] | None:
    return _find_call_path(fn, parsed, _directly_mutates)


def _runtime_function_ids(parsed: ParsedFile) -> set[int]:
    """Include reachable private helpers, including sibling modules, without test code."""
    index = parsed.crate_index
    files = index.files if index is not None else [parsed]
    queue = deque((file, fn) for file in files for fn in file.functions if fn.in_contractimpl)
    seen: set[int] = set()
    while queue:
        file, fn = queue.popleft()
        if id(fn) in seen:
            continue
        seen.add(id(fn))
        queue.extend((file, callee) for file, callee, _ in _callees(fn, file))
    return seen


def _authorization_path(fn: RustFunction, parsed: ParsedFile) -> list[str] | None:
    return _find_call_path(fn, parsed, _directly_authorizes)


# ---------------------------------------------------------------------------
# Rule detectors
# ---------------------------------------------------------------------------


def detect_missing_auth(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for fn in parsed.functions:
        if not _is_entrypoint(fn):
            continue
        mutation_path = _mutation_path(fn, parsed)
        if mutation_path is None:
            continue
        if _authorization_path(fn, parsed) is not None:
            continue
        if len(mutation_path) > 1:
            where = " -> ".join(f"`{name}`" for name in mutation_path)
            message = (
                f"`{fn.name}` reaches a storage write or token transfer through helpers ({where}) "
                "but never calls require_auth() on that path or through any reachable auth helper, "
                "so anyone can invoke it."
            )
            line = fn.fn_line
        else:
            message = (
                f"`{fn.name}` writes storage or moves tokens but never calls "
                "require_auth() (directly or through a helper call chain), so anyone can invoke it."
            )
            line = fn.fn_line
        findings.append(
            Finding(
                rule_id="OG001",
                severity=Severity.HIGH,
                title="State-mutating entrypoint missing authorization",
                message=message,
                remediation=(
                    "Load the authority from storage (never a caller-supplied address) and call "
                    "`authority.require_auth()` before any state change or token transfer."
                ),
                reference=REFS["auth"],
                function=fn.name,
                file=parsed.path,
                line=line,
                snippet=parsed.snippet(line),
            )
        )
    return findings


def detect_unwrap(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for fn in parsed.functions:
        for m in _UNWRAP_RE.finditer(fn.body):
            # Report the exact source line of each match.
            line = parsed.line_of(fn.body_offset + m.start())
            method = "unwrap" if "unwrap" in m.group(0) else "expect"
            findings.append(
                Finding(
                    rule_id="OG002",
                    severity=Severity.MEDIUM,
                    title="Panicking unwrap/expect in contract code",
                    message=(
                        f"`{fn.name}` calls .{method}() — missing storage or a bad value aborts the "
                        "whole transaction with an opaque host error instead of a typed Error."
                    ),
                    remediation=(
                        "Return a #[contracterror] variant via ok_or(...) / ok_or_else(...) or use "
                        "unwrap_or(default) / unwrap_or_else(|| panic_with_error!(...))."
                    ),
                    reference=REFS["errors"],
                    **_loc(parsed, fn, line),
                )
            )
    return findings


def detect_dynamic_call(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for fn in parsed.functions:
        if _DYNAMIC_CALL_RE.search(fn.body):
            line = _find_line(fn, parsed, _DYNAMIC_CALL_RE) or fn.fn_line
            findings.append(
                Finding(
                    rule_id="OG003",
                    severity=Severity.HIGH,
                    title="Arbitrary dynamic contract call",
                    message=(
                        f"`{fn.name}` uses env.invoke_contract with a callee/interface chosen at "
                        "runtime; a caller-supplied contract can trap, burn budget or emit misleading events."
                    ),
                    remediation=(
                        "Allowlist contract addresses in storage (or constructor state) before calling, "
                        "or use a typed client such as TokenClient for standard interfaces."
                    ),
                    reference=REFS["security"],
                    **_loc(parsed, fn, line),
                )
            )
    return findings


def detect_reinitialization(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for fn in parsed.functions:
        if not (fn.in_contractimpl and fn.is_pub):
            continue
        if fn.name.split("_", 1)[0] not in _INIT_NAMES:
            continue
        reads = set()
        guarded = False
        written = False
        for action, key in _ordered_storage(fn, parsed):
            if action == "read":
                reads.add(key)
            elif action in ("write", "clear"):
                written = True
                guarded = key in reads
                break
        if not written or _mutation_path(fn, parsed) is None:
            continue
        if guarded and _find_call_path(fn, parsed, lambda f: any(_decision_guards(f.body))):
            continue
        findings.append(
            Finding(
                rule_id="OG004",
                severity=Severity.HIGH,
                title="Reinitialization risk: public initializer without existence guard",
                message=(
                    f"`{fn.name}` writes initialization state but never checks whether the contract "
                    "was already initialized; anyone can call it first (or again) and take ownership."
                ),
                remediation=(
                    "Prefer a `__constructor` (runs once at deploy time). If initialize must exist, "
                    "reject with panic_with_error! when the state key already exists."
                ),
                reference=REFS["security"],
                **_loc(parsed, fn, fn.fn_line),
            )
        )
    return findings


def detect_missing_ttl(parsed: ParsedFile) -> list[Finding]:
    if not parsed.has_contractimpl:
        return []
    for fn in parsed.functions:
        if not fn.in_contractimpl:
            continue
        for write, extend in _TTL_CHECKS:
            if not _find_call_path(fn, parsed, lambda helper, pattern=write: pattern.search(helper.body)):
                continue
            if _find_call_path(fn, parsed, lambda helper, pattern=extend: pattern.search(helper.body)):
                continue
            return [
                Finding(
                    rule_id="OG005",
                    severity=Severity.MEDIUM,
                    title="Storage written without TTL extension",
                    message=(
                        "Storage is written without a reachable extend_ttl for that storage class. Entries "
                        "archive after their TTL and transactions must pay to restore them (or lose them)."
                    ),
                    remediation=(
                        "Call extend_ttl on instance storage in hot entry points and on each "
                        "persistent key after writing it, with threshold/extend-to constants."
                    ),
                    reference=REFS["storage"],
                    **_loc(parsed, fn, fn.fn_line),
                )
            ]
    return []


def detect_untyped_storage_keys(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    runtime = _runtime_function_ids(parsed)
    for fn in parsed.functions:
        if id(fn) not in runtime:
            continue
        m = _UNTYPED_KEY_RE.search(fn.body)
        if m is None:
            continue
        line = _find_line(fn, parsed, _UNTYPED_KEY_RE) or fn.fn_line
        findings.append(
            Finding(
                rule_id="OG006",
                severity=Severity.MEDIUM,
                title="Untyped storage key (string or symbol literal)",
                message=(
                    f"`{fn.name}` addresses storage with an inline string/symbol literal; a typo or a "
                    "second key enum reusing the same name silently reads or overwrites another entry."
                ),
                remediation=(
                    "Define one #[contracttype] DataKey enum for the contract and pass its variants "
                    "(e.g. &DataKey::Owner) to storage calls."
                ),
                reference=REFS["storage"],
                **_loc(parsed, fn, line),
            )
        )
    return findings


def detect_unchecked_arithmetic(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    runtime = _runtime_function_ids(parsed)
    for fn in parsed.functions:
        if id(fn) not in runtime:
            continue
        body_lines = fn.body.splitlines()
        for idx, text in enumerate(body_lines):
            if not any(_ARITH_RE.search(part) and not _SAFE_ARITH_RE.search(part) for part in text.split(";")):
                continue
            line = fn.body_start_line + idx
            findings.append(
                Finding(
                    rule_id="OG007",
                    severity=Severity.MEDIUM,
                    title="Unchecked arithmetic on an amount-like value",
                    message=(
                        f"`{fn.name}` uses a bare arithmetic operator on a value that looks like an "
                        "amount/limit/balance; treat overflow explicitly so behaviour is identical even "
                        "if overflow-checks is ever disabled."
                    ),
                    remediation=(
                        "Use checked_add / checked_sub / checked_mul (and map None to an Error), or "
                        "saturating_* where that is the intended semantics."
                    ),
                    reference=REFS["security"],
                    **_loc(parsed, fn, line),
                )
            )
    return findings


def detect_bare_panic(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    runtime = _runtime_function_ids(parsed)
    for fn in parsed.functions:
        if id(fn) not in runtime:
            continue
        for idx, text in enumerate(fn.body.splitlines()):
            if _PANIC_OK_RE.search(text):
                continue
            if _BARE_PANIC_RE.search(text) is None:
                continue
            line = fn.body_start_line + idx
            findings.append(
                Finding(
                    rule_id="OG008",
                    severity=Severity.LOW,
                    title="Bare panic!/assert! instead of panic_with_error!",
                    message=(
                        f"`{fn.name}` panics with a generic message; callers matching on a typed "
                        "#[contracterror] cannot identify the failure."
                    ),
                    remediation="Use panic_with_error!(&env, Error::Variant) with a stable error enum.",
                    reference=REFS["errors"],
                    **_loc(parsed, fn, line),
                )
            )
    return findings


def detect_deprecated_events(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    runtime = _runtime_function_ids(parsed)
    for fn in parsed.functions:
        if id(fn) not in runtime:
            continue
        if _DEPRECATED_EVENTS_RE.search(fn.body):
            line = _find_line(fn, parsed, _DEPRECATED_EVENTS_RE) or fn.fn_line
            findings.append(
                Finding(
                    rule_id="OG009",
                    severity=Severity.LOW,
                    title="Deprecated env.events().publish API",
                    message=(
                        f"`{fn.name}` publishes an event with the legacy API, which bypasses the "
                        "typed #[contractevent] schema that indexers rely on."
                    ),
                    remediation="Define a #[contractevent] struct and call Event { .. }.publish(&env).",
                    reference=REFS["events"],
                    **_loc(parsed, fn, line),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# String-literal folding for OG010 (split / concatenated secrets)
# ---------------------------------------------------------------------------

_OPEN_TO_CLOSE = {"(": ")", "[": "]", "{": "}"}
_CLOSE_TO_OPEN = {v: k for k, v in _OPEN_TO_CLOSE.items()}
_MAX_FOLD_CHARS = 8192


@dataclass(frozen=True)
class _Tok:
    kind: str  # "str" | "ident" | "punct"
    value: str
    pos: int


def _decode_string_body(body: str) -> str:
    """Decode Rust escape sequences in a normal (non-raw) string literal."""
    out: list[str] = []
    i = 0
    n = len(body)
    simple = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", '"': '"', "'": "'"}
    while i < n:
        ch = body[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            break
        esc = body[i]
        if esc == "\n":
            i += 1
            while i < n and body[i] in " \t\r\n":
                i += 1
            continue
        if esc in " \t\r":
            # line continuation with trailing whitespace before the newline
            j = i + 1
            while j < n and body[j] in " \t\r":
                j += 1
            if j < n and body[j] == "\n":
                i = j + 1
                while i < n and body[i] in " \t\r\n":
                    i += 1
                continue
            out.append(esc)
            i += 1
            continue
        if esc in simple:
            out.append(simple[esc])
            i += 1
            continue
        if esc == "x" and i + 2 < n:
            try:
                out.append(chr(int(body[i + 1 : i + 3], 16)))
                i += 3
                continue
            except ValueError:
                pass
        if esc == "u" and i + 1 < n and body[i + 1] == "{":
            end = body.find("}", i + 2)
            if end != -1:
                try:
                    out.append(chr(int(body[i + 2 : end], 16)))
                    i = end + 1
                    continue
                except ValueError:
                    pass
        out.append(esc)
        i += 1
    return "".join(out)


def _tokenize_rust_strings(source: str) -> list[_Tok]:
    """Tokenise identifiers, punctuation and string literals (comments skipped)."""
    tokens: list[_Tok] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i)
            i = n if j == -1 else j
            continue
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
            i = j
            continue
        raw = _match_raw_string(source, i)
        if raw is not None:
            quote_pos, close_quote, end = raw
            inner = source[quote_pos + 1 : close_quote]
            tokens.append(_Tok("str", inner, i))
            i = end
            continue
        char_match = _CHAR_RE.match(source, i)
        if char_match is not None:
            i = char_match.end()
            continue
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
            inner = source[start + 1 : j - 1]
            tokens.append(_Tok("str", _decode_string_body(inner), i))
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(_Tok("ident", source[i:j], i))
            i = j
            continue
        if ch.isspace():
            i += 1
            continue
        tokens.append(_Tok("punct", ch, i))
        i += 1
    return tokens


def _matching_close(tokens: list[_Tok], open_index: int) -> int | None:
    opener = tokens[open_index].value
    closer = _OPEN_TO_CLOSE.get(opener)
    if closer is None:
        return None
    depth = 0
    for idx in range(open_index, len(tokens)):
        tok = tokens[idx]
        if tok.kind != "punct":
            continue
        if tok.value == opener:
            depth += 1
        elif tok.value == closer:
            depth -= 1
            if depth == 0:
                return idx
    return None


def _split_top_level(tokens: list[_Tok], separator: str) -> list[list[_Tok]]:
    parts: list[list[_Tok]] = []
    current: list[_Tok] = []
    depth = 0
    for tok in tokens:
        if tok.kind == "punct":
            if tok.value in _OPEN_TO_CLOSE:
                depth += 1
            elif tok.value in _CLOSE_TO_OPEN:
                depth -= 1
            elif depth == 0 and tok.value == separator:
                parts.append(current)
                current = []
                continue
        current.append(tok)
    parts.append(current)
    return parts


def _strip_wrapping_parens(tokens: list[_Tok]) -> list[_Tok]:
    while len(tokens) >= 2 and tokens[0].kind == "punct" and tokens[0].value == "(":
        close = _matching_close(tokens, 0)
        if close != len(tokens) - 1:
            break
        tokens = tokens[1:-1]
    return tokens


def _format_substitute(fmt: str, args: list[str]) -> str | None:
    out: list[str] = []
    next_arg = 0
    i = 0
    while i < len(fmt):
        ch = fmt[i]
        if ch == "{":
            if i + 1 < len(fmt) and fmt[i + 1] == "{":
                out.append("{")
                i += 2
                continue
            end = fmt.find("}", i + 1)
            if end == -1:
                return None
            spec = fmt[i + 1 : end].split(":", 1)[0].strip()
            if spec == "":
                index = next_arg
                next_arg += 1
            elif spec.isdigit():
                index = int(spec)
            else:
                return None
            if index >= len(args):
                return None
            out.append(args[index])
            i = end + 1
            continue
        if ch == "}" and i + 1 < len(fmt) and fmt[i + 1] == "}":
            out.append("}")
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


class _FoldLimit(ValueError):
    pass


def _eval_string_expr(tokens: list[_Tok], env: dict[str, str], stack: frozenset[str], depth: int = 0) -> str | None:
    """Fold a constant string expression: literals, concat!, format!, +, push_str, .concat()."""
    if depth > 64:
        raise _FoldLimit("Constant expression exceeds supported nesting")
    toks = _strip_wrapping_parens(tokens)
    while toks and toks[0].kind == "punct" and toks[0].value == "&":
        toks = _strip_wrapping_parens(toks[1:])
    if not toks:
        return None
    # Top-level `+` concatenation.
    plus_parts = _split_top_level(toks, "+")
    if len(plus_parts) > 1:
        values: list[str] = []
        for part in plus_parts:
            value = _eval_string_expr(part, env, stack, depth + 1)
            if value is None:
                return None
            values.append(value)
        joined = "".join(values)
        return joined if len(joined) <= _MAX_FOLD_CHARS else None
    # [a, b].concat()
    if toks[0].kind == "punct" and toks[0].value == "[":
        close = _matching_close(toks, 0)
        if close is not None:
            tail = toks[close + 1 :]
            if (
                len(tail) == 4
                and tail[0].value == "."
                and tail[1].kind == "ident"
                and tail[1].value == "concat"
                and tail[2].value == "("
                and tail[3].value == ")"
            ):
                elements = _split_top_level(toks[1:close], ",")
                values = []
                for element in elements:
                    if not element:
                        continue
                    value = _eval_string_expr(element, env, stack, depth + 1)
                    if value is None:
                        return None
                    values.append(value)
                joined = "".join(values)
                return joined if len(joined) <= _MAX_FOLD_CHARS else None
    # Trailing method calls that only re-type a string.
    if len(toks) >= 4 and toks[-1].value == ")" and toks[-2].value == "(":
        method = toks[-3].value if toks[-3].kind == "ident" else ""
        if method in ("to_string", "to_owned", "as_str", "trim") and toks[-4].value == ".":
            return _eval_string_expr(toks[:-4], env, stack, depth + 1)
    # Macro calls: concat!(...), format!(...)
    if (
        len(toks) >= 4
        and toks[0].kind == "ident"
        and toks[1].kind == "punct"
        and toks[1].value == "!"
        and toks[2].kind == "punct"
        and toks[2].value == "("
    ):
        close = _matching_close(toks, 2)
        if close == len(toks) - 1:
            name = toks[0].value
            args = _split_top_level(toks[3:close], ",")
            if name == "concat":
                values = []
                for arg in args:
                    if not arg:
                        continue
                    value = _eval_string_expr(arg, env, stack, depth + 1)
                    if value is None:
                        return None
                    values.append(value)
                joined = "".join(values)
                return joined if len(joined) <= _MAX_FOLD_CHARS else None
            if name == "format" and args:
                fmt = _eval_string_expr(args[0], env, stack, depth + 1)
                if fmt is None:
                    return None
                rendered: list[str] = []
                for arg in args[1:]:
                    if not arg:
                        continue
                    value = _eval_string_expr(arg, env, stack, depth + 1)
                    if value is None:
                        return None
                    rendered.append(value)
                return _format_substitute(fmt, rendered)
            return None
    # String::from(...) / String::new()
    if (
        len(toks) >= 5
        and toks[0].kind == "ident"
        and toks[0].value == "String"
        and toks[1].value == ":"
        and toks[2].value == ":"
        and toks[3].kind == "ident"
    ):
        if toks[3].value == "from" and toks[4].value == "(":
            close = _matching_close(toks, 4)
            if close == len(toks) - 1:
                return _eval_string_expr(toks[5:close], env, stack, depth + 1)
        if toks[3].value == "new" and len(toks) == 6 and toks[4].value == "(" and toks[5].value == ")":
            return ""
    # Adjacent string literal tokens (no operator between them).
    if all(tok.kind == "str" for tok in toks):
        joined = "".join(tok.value for tok in toks)
        return joined if len(joined) <= _MAX_FOLD_CHARS else None
    # Single identifier bound to a constant string.
    if len(toks) == 1 and toks[0].kind == "ident":
        name = toks[0].value
        if name in env and name not in stack:
            return env[name]
        return None
    return None


def _secret_candidates(parsed: ParsedFile) -> list[tuple[str, int]]:
    """Return folded string values and the source line each starts on."""
    tokens = _tokenize_rust_strings(parsed.source)
    candidates: list[tuple[str, int]] = []
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.kind == "str":
            # Adjacent string literals (`"part1" "part2"`) fold into one value.
            joined = tok.value
            line = parsed.line_of(tok.pos)
            end = idx + 1
            while end < len(tokens) and tokens[end].kind == "str":
                joined += tokens[end].value
                end += 1
            if joined:
                candidates.append((joined, line))
            idx = end
            continue
        idx += 1

    bindings: list[tuple[str, list[_Tok], int]] = []
    push_ops: list[tuple[str, list[_Tok], int]] = []
    macro_calls: list[tuple[list[_Tok], int]] = []

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.kind == "ident" and tok.value in ("const", "static", "let"):
            # Skip `'static` lifetime, `*const T` raw pointer, and `const fn`.
            if tok.value == "static" and i > 0 and tokens[i - 1].value == "'":
                i += 1
                continue
            if tok.value == "const" and i > 0 and tokens[i - 1].value == "*":
                i += 1
                continue
            if tok.value == "const" and i + 1 < len(tokens) and tokens[i + 1].value == "fn":
                i += 1
                continue
            j = i + 1
            if tok.value in ("let", "static") and j < len(tokens) and tokens[j].value == "mut":
                j += 1
            if j >= len(tokens) or tokens[j].kind != "ident":
                i += 1
                continue
            name = tokens[j].value
            name_line = parsed.line_of(tokens[j].pos)
            k = j + 1
            depth = 0
            eq: int | None = None
            while k < len(tokens):
                t = tokens[k]
                if t.kind == "punct":
                    if t.value in _OPEN_TO_CLOSE:
                        if depth == 0 and t.value == "{":
                            break
                        depth += 1
                    elif t.value in _CLOSE_TO_OPEN:
                        depth -= 1
                        if depth < 0:
                            break
                    elif depth == 0 and t.value == "=":
                        eq = k
                        break
                    elif depth == 0 and t.value == ";":
                        break
                k += 1
            if eq is None:
                i += 1
                continue
            m = eq + 1
            depth = 0
            while m < len(tokens):
                t = tokens[m]
                if t.kind == "punct":
                    if t.value in _OPEN_TO_CLOSE:
                        depth += 1
                    elif t.value in _CLOSE_TO_OPEN:
                        depth -= 1
                    elif depth == 0 and t.value == ";":
                        break
                m += 1
            bindings.append((name, tokens[eq + 1 : m], name_line))
            i = m + 1
            continue
        if (
            tok.kind == "ident"
            and i + 3 < len(tokens)
            and tokens[i + 1].value == "."
            and tokens[i + 2].value == "push_str"
            and tokens[i + 3].value == "("
        ):
            close = _matching_close(tokens, i + 3)
            if close is not None:
                push_ops.append((tok.value, tokens[i + 4 : close], parsed.line_of(tok.pos)))
                i = close + 1
                continue
        if (
            tok.kind == "ident"
            and tok.value in ("concat", "format")
            and i + 2 < len(tokens)
            and tokens[i + 1].value == "!"
            and tokens[i + 2].value == "("
        ):
            close = _matching_close(tokens, i + 2)
            if close is not None:
                macro_calls.append((tokens[i : close + 1], parsed.line_of(tok.pos)))
        i += 1

    env: dict[str, str] = {}
    pending = list(bindings)
    for _round in range(len(bindings) + 1):
        unresolved: list[tuple[str, list[_Tok], int]] = []
        progressed = False
        for name, expr, line in pending:
            value = _eval_string_expr(expr, env, frozenset({name}))
            if value is None:
                unresolved.append((name, expr, line))
            else:
                env[name] = value
                candidates.append((value, line))
                progressed = True
        pending = unresolved
        if not pending or not progressed:
            break

    for name, expr, line in push_ops:
        if name not in env:
            continue
        value = _eval_string_expr(expr, env, frozenset())
        if value is None:
            continue
        combined = env[name] + value
        if len(combined) > _MAX_FOLD_CHARS:
            continue
        env[name] = combined
        candidates.append((combined, line))

    for call, line in macro_calls:
        value = _eval_string_expr(call, env, frozenset())
        if value is not None:
            candidates.append((value, line))

    # Consecutive constant string bindings combine (e.g. PART_A + PART_B defined next to each other).
    resolved_bindings = [(name, env[name], line) for name, _, line in bindings if name in env]
    for start in range(len(resolved_bindings)):
        joined = ""
        for offset in range(4):
            idx = start + offset
            if idx >= len(resolved_bindings):
                break
            joined += resolved_bindings[idx][1]
            if offset >= 1:
                candidates.append((joined, resolved_bindings[start][2]))

    # Identifiers bound to string constants that appear together in one expression
    # (for example returning `(PART_A, PART_B)` from a tuple).
    separators = set("()[]{},;.&+")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.kind == "ident" and tok.value in env:
            chain = [env[tok.value]]
            start_line = parsed.line_of(tok.pos)
            j = i + 1
            last = i
            while j < len(tokens):
                nxt = tokens[j]
                if nxt.kind == "ident" and nxt.value in env:
                    chain.append(env[nxt.value])
                    last = j
                    j += 1
                    continue
                if nxt.kind == "punct" and nxt.value in separators:
                    j += 1
                    continue
                break
            if len(chain) > 1:
                joined = "".join(chain)
                if len(joined) <= _MAX_FOLD_CHARS:
                    candidates.append((joined, start_line))
            i = last + 1
            continue
        i += 1
    return candidates


def detect_hardcoded_secrets(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    reported_secrets: set[str] = set()
    patterns = ((_SECRET_SEED_RE, "Stellar secret seed (S...)"), (_PEM_KEY_RE, "PEM private key"))

    def add_finding(line: int, label: str, matched: str) -> None:
        if matched in reported_secrets:
            return
        reported_secrets.add(matched)
        import hashlib

        secret_tag = hashlib.sha256(matched.encode("utf-8")).hexdigest()[:16]
        findings.append(
            Finding(
                rule_id="OG010",
                severity=Severity.CRITICAL,
                title="Hardcoded secret or private key",
                message=f"Line {line} contains a {label} inside source code.",
                remediation=(
                    "Remove the secret from the repository, rotate the key, and load secrets "
                    "from the environment or a signer at run time."
                ),
                reference="https://rules.dorahacks.io/",
                file=parsed.path,
                line=line,
                snippet="<redacted: secret-like value>",
                fingerprint_key=secret_tag,
            )
        )

    # 1. Direct single-line matches (fast path, exact source line).
    for idx, line_text in enumerate(parsed.lines, start=1):
        for pattern, label in patterns:
            match = pattern.search(line_text)
            if match:
                add_finding(idx, label, match.group(0))

    # 2. Constant-folded strings: concat!, format!, +, push_str, adjacent literals
    #    and split constants returned together.
    try:
        candidates = _secret_candidates(parsed)
    except _FoldLimit:
        candidates = []
        findings.append(Finding(
            rule_id="OG010", severity=Severity.MEDIUM, title="Constant string analysis limit reached",
            message="Nested constant expressions exceeded the supported folding depth; this file has not received a complete secret scan.",
            remediation="Simplify the expression and rerun, or review the unresolved constants manually.",
            reference=REFS["security"], file=parsed.path, line=1, snippet="<constant analysis incomplete>",
        ))
    for value, line in candidates:
        for pattern, label in patterns:
            match = pattern.search(value)
            if match:
                add_finding(line, label, match.group(0))

    findings.sort(key=lambda finding: finding.line)
    return findings


def detect_unbounded_loop(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    runtime = _runtime_function_ids(parsed)
    for fn in parsed.functions:
        if id(fn) not in runtime:
            continue
        for idx, text in enumerate(fn.body.splitlines()):
            if re.search(r"\b(?:loop|while)\s*\{", text) or re.search(r"\bwhile\s+[^{]+\{", text):
                line = fn.body_start_line + idx
                findings.append(
                    Finding(
                        rule_id="OG011",
                        severity=Severity.MEDIUM,
                        title="Unbounded loop in contract entrypoint",
                        message=(
                            f"`{fn.name}` contains a while/loop whose iteration count is not fixed in "
                            "the source; attacker-shaped state can push it past the CPU budget (fee griefing)."
                        ),
                        remediation=(
                            "Loop over a bounded collection with an explicit cap constant, or move work "
                            "out of the entry point."
                        ),
                        reference=REFS["security"],
                        **_loc(parsed, fn, line),
                    )
                )
    return findings


def detect_raw_byte_slicing(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    runtime = _runtime_function_ids(parsed)
    for fn in parsed.functions:
        if id(fn) not in runtime:
            continue
        if _BYTE_SLICE_RE.search(fn.body) and _LEN_CHECK_RE.search(fn.body) is None:
            line = _find_line(fn, parsed, _BYTE_SLICE_RE) or fn.fn_line
            findings.append(
                Finding(
                    rule_id="OG012",
                    severity=Severity.MEDIUM,
                    title="Raw byte slicing without a length check",
                    message=(
                        f"`{fn.name}` slices or decodes raw bytes without checking .len() first; short "
                        "or malformed input traps the host with an opaque error."
                    ),
                    remediation=(
                        "Check payload.len() (or take BytesN<N>) before slice/copy_into_slice/from_xdr "
                        "and return a typed Error on mismatch."
                    ),
                    reference=REFS["security"],
                    **_loc(parsed, fn, line),
                )
            )
    return findings


def detect_privileged_without_auth(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for fn in parsed.functions:
        if not (fn.in_contractimpl and fn.is_pub):
            continue
        if fn.name not in _PRIVILEGED_NAMES:
            continue
        if _authorization_path(fn, parsed) is not None:
            continue
        findings.append(
            Finding(
                rule_id="OG013",
                severity=Severity.HIGH,
                title="Privileged function missing owner authorization",
                message=(
                    f"`{fn.name}` is a privileged control path (upgrade/ownership) without any "
                    "require_auth call — anyone can seize it."
                ),
                remediation="Load the owner/admin from storage and call require_auth() before acting.",
                reference=REFS["auth"],
                **_loc(parsed, fn, fn.fn_line),
            )
        )
    return findings


def detect_missing_contractmeta(parsed: ParsedFile) -> list[Finding]:
    if parsed.has_contract_attr and not parsed.has_contractmeta:
        line = 1
        for idx, text in enumerate(parsed.lines, start=1):
            if "#[contract]" in text:
                line = idx
                break
        return [
            Finding(
                rule_id="OG014",
                severity=Severity.LOW,
                title="Missing contractmeta! build metadata",
                message=(
                    "The contract has no contractmeta! entry (binver/description); on-chain tooling "
                    "and upgrade reviews cannot tell which source version a WASM hash came from."
                ),
                remediation='Add contractmeta!(key = "binver", val = "x.y.z") and a description.',
                reference="https://github.com/stellar/stellar-protocol/blob/2f46a44460e3b5bf8cad2c71ac74b1b220e24834/ecosystem/sep-0055.md",
                file=parsed.path,
                line=line,
                snippet=parsed.snippet(line),
            )
        ]
    return []


# ---------------------------------------------------------------------------
# Semantic capability / intent-binding rules (OG015–OG017)
# ---------------------------------------------------------------------------

# Names that indicate a delegated payment / execution entrypoint (not a plain
# owner withdraw or ERC-20 transfer).
_ACTION_NAME_RE = re.compile(
    r"(?:spend|pay|payment|execute|redeem|claim|settle|dispatch|forward|consume|transfer|charge|use|buy|invoke|withdraw)",
    re.I,
)
_DELEGATED_NAME_RE = re.compile(
    r"(?:(?:delegated|session|capability)[A-Za-z0-9_]*(?:spend|pay|execute|redeem|claim|settle|dispatch|forward)"
    r"|(?:spend|pay|execute|redeem|claim|settle|dispatch|forward)[A-Za-z0-9_]*(?:for|on_behalf_of|delegated|session|capability))",
    re.I,
)
# Parameters that carry capability / intent authority rather than a plain address.
_CAPABILITY_JEWEL_RE = re.compile(
    r"^(?:capability|capability_id|cap_id|cap|grant|grant_id|permit|permit_hash|intent|intent_hash"
    r"|action_hash|params_hash|task_id|nonce|nonce_id|session|session_key|session_id)$",
    re.I,
)
_DELEGATED_PRINCIPAL_RE = re.compile(r"^(?:agent|delegate|delegatee|operator|executor|spender|signer|payer)$", re.I)
_TOKEN_MOVE_RE = re.compile(r"(?:\.\s*transfer(?:_from)?\s*\(|invoke_contract\s*\()", re.I)
_EXPIRY_TERM = (
    r"(?:expiry_ledger|expires_at|expires_ledger|expiry|expires|expired|valid_until|valid_until_ledger"
    r"|live_until_ledger|deadline|expiration)"
)
_EXPIRY_NONZERO_COMPARE_RE = re.compile(
    rf"\b{_EXPIRY_TERM}\b[^;]{{0,120}}(?:<=|>=|(?<![A-Za-z0-9_:])<(?!\s*[A-Z_])|(?<!-)>(?!\s*[=:,;)\]}}]))\s*(?!0\b)\S+"
    rf"|(?:(?<!0\s)(?<!\b0)(?:<=|>=|(?<![A-Za-z0-9_:])<(?!\s*[A-Z_])|(?<!-)>))\s*[^;<>]{{0,120}}\b{_EXPIRY_TERM}\b"
    rf"|\b(?:now|ledger|sequence|timestamp)\b[^;]{{0,80}}(?:<=|<|>=|>)\s*[^;]{{0,80}}\b{_EXPIRY_TERM}\b",
    re.I,
)
_EXPIRY_COMPARE_RE = _EXPIRY_NONZERO_COMPARE_RE
_BINDING_TERM = r"(?:intent_hash|intent|params_hash|payload_hash|action_hash|calldata_hash|commitment|task_id|binding_hash)"
_BINDING_COMPARE_RE = re.compile(
    rf"(?:\b{_BINDING_TERM}\b[^;{{}}]{{0,120}}(?:==|!=)[^;{{}}]{{1,120}}|(?:==|!=)[^;{{}}]{{0,120}}\b{_BINDING_TERM}\b)"
    r"|require_auth_for_args",
    re.I,
)


def _is_delegated_spend_entrypoint(fn: RustFunction, parsed: ParsedFile) -> bool:
    """True for a public contract entrypoint that spends/executes on delegated authority."""
    if not _is_entrypoint(fn):
        return False
    if fn.name.startswith(_VIEW_PREFIXES):
        return False
    if not _ACTION_NAME_RE.search(fn.name):
        return False
    params = {p.lower() for p in fn.params}
    has_jewel = any(_CAPABILITY_JEWEL_RE.match(p) for p in params)
    has_principal = any(_DELEGATED_PRINCIPAL_RE.match(p) for p in params)
    if not (has_jewel or (has_principal and _DELEGATED_NAME_RE.search(fn.name))):
        return False
    return _mutation_path(fn, parsed) is not None


_NULLIFIER_WRITE_KEY_RE = re.compile(
    r"\b(?:[a-z0-9_]*nullifier[a-z0-9_]*|nonce|nonces|nonce_[a-z0-9_]+|used_nonce[a-z0-9_]*"
    r"|consumed|consumed_[a-z0-9_]+|redeemed|replay|is_used|already_used|permit_hash"
    r"|cap_id|capability_id|grant_id|session_id)\b",
    re.I,
)


def _live_body(body: str) -> str:
    """Keep offsets aligned with source_body while ignoring literal-false branches."""
    end = 0
    for branch in re.finditer(r"\bif\s+(?:false|\(\s*false\s*\))\s*\{", body):
        if branch.start() >= end:
            end = _match_brace(body, branch.end() - 1) + 1
            body = body[:branch.start()] + " " * (end - branch.start()) + body[end:]
    return body


_STORAGE_CALL = re.compile(
    r"(?:(?P<class>persistent|temporary|instance)\s*\(\s*\)|(?P<alias>\b\w+))\s*"
    r"\.\s*(?P<method>has|get|set|update|try_update)(?:::[^;(]+)?\s*\("
)


def _storage_key(expression: str) -> str:
    # Tokenize the original source, preserving literal values and tuple components.
    tokens = _tokenize_rust_strings(expression)
    parts = []
    for token in tokens:
        parts.append(repr(token.value) if token.kind == "str" else token.value)
        # Cloning an address or digest preserves the key. Never rewrite a literal.
        if parts[-4:] == [".", "clone", "(", ")"]:
            del parts[-4:]
    return "".join(parts).lstrip("&")


def _storage_actions(fn: RustFunction, body: str):
    bindings = list(re.finditer(r"\blet\s+(?:mut\s+)?(\w+)(?:\s*:[^=;]+)?\s*=\s*([^;]+);", body))
    aliases = {}
    for binding in bindings:
        storage = re.search(r"\.\s*(persistent|instance|temporary)\s*\(\s*\)\s*$", binding[2])
        if storage:
            aliases[binding[1]] = storage[1]
    for match in _STORAGE_CALL.finditer(body):
        kind = match["class"] or aliases.get(match["alias"])
        if not kind:
            continue
        depth = 0
        for end in range(match.end(), len(body)):
            ch = body[end]
            if depth == 0 and ch in ",)":
                break
            depth += int(ch in "([{") - int(ch in ")]}")
        else:
            continue
        key = _storage_key(fn.source_body[match.end():end])
        for binding in reversed(bindings):
            if binding.end() <= match.start() and binding[1] == key:
                key = _storage_key(fn.source_body[binding.start(2):binding.end(2)])
                break
        action = "read" if match["method"] in ("get", "has") else "write"
        if action == "write" and re.match(r",\s*&?\s*false\b", body[end:]):
            action = "clear"
        if action == "read":
            statement = body[max(body.rfind(c, 0, match.start()) for c in ";{}") + 1:match.start()]
            if re.search(r"\blet\s+_\s*(?::[^=]+)?=", statement):
                continue
            if not re.search(r"\b(?:if|match|return|while|let)\b|[=!(]", statement.split(".storage")[0]) and re.match(
                    r"\)\s*;", body[end:]):
                continue
        yield match.start(), action, (kind, key)


def _ordered_storage(fn: RustFunction, parsed: ParsedFile, seen=None):
    """Visit storage operations and resolved helpers in lexical order, once per function."""
    if seen is None:
        seen = set()
    if id(fn) in seen:
        return
    seen.add(id(fn))
    body = _live_body(fn.body)
    actions = list(_storage_actions(fn, body))
    for move in _TOKEN_MOVE_RE.finditer(body):
        actions.append((move.start(), "transfer", ""))
    for file, helper, _ in _callees(fn, parsed):
        call = re.search(r"\b" + re.escape(helper.name) + r"\s*\(", body)
        if call:
            actions.append((call.start(), "call", (file, helper)))
    for _, kind, data in sorted(actions, key=lambda row: row[0]):
        if kind == "call":
            yield from _ordered_storage(data[1], data[0], seen)
        else:
            yield kind, data


def _consumes_once(fn: RustFunction, parsed: ParsedFile) -> bool:
    reads = set()
    for kind, key in _ordered_storage(fn, parsed):
        if kind == "transfer":
            break
        expression = key[1]
        name = expression if expression.startswith("(") else expression.split("(", 1)[0]
        if not _NULLIFIER_WRITE_KEY_RE.search(name):
            continue
        if kind == "read":
            reads.add(key)
        elif kind == "write" and key in reads:
            return True
    return False


def _decision_guards(body: str):
    """Comparisons must influence a decision, not just compute a local value."""
    # Array lengths can contain semicolons inside a decision.
    normalized = re.sub(r"\[[^][]*\]", "[]", _live_body(body))
    for guard in re.finditer(r"\bif\s+([^;{}]+)\{\s*([^{}]*)\}", normalized):
        if re.search(r"\b(?:return|panic_with_error|panic|break|continue)\b", guard[2]) or re.fullmatch(
                r"\s*(?:false|Err\([^;]*\))\s*", guard[2]):
            yield from _comparisons(guard[1])
    for guard in re.finditer(r"\b(?:assert|require)!\s*\(([^;{}]+)\)", normalized):
        yield from _comparisons(guard[1])


def _comparisons(condition: str):
    for term in re.split(r"&&|\|\|", condition):
        pair = re.split(r"(?:==|!=|<=|>=|<|>)", term, maxsplit=1)
        if len(pair) == 2:
            left, right = (re.sub(r"\s+", "", operand).strip("()&*") for operand in pair)
            if left == right or any(re.fullmatch(r"0(?:[ui](?:8|16|32|64|128|size))?", x) for x in (left, right)):
                continue
        yield term


def _checks_expiry(fn: RustFunction) -> bool:
    return any(_EXPIRY_NONZERO_COMPARE_RE.search(guard)
               for guard in _decision_guards(fn.body)
               if not re.search(r"\.\s*(?:saturating_sub|checked_sub|wrapping_sub)\s*\(", guard))


def _binds_intent(fn: RustFunction) -> bool:
    return (re.search(r"\.\s*require_auth_for_args\s*\(", fn.body) is not None
            or any(_BINDING_COMPARE_RE.search(guard) for guard in _decision_guards(fn.body)))


def detect_missing_nullifier(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for fn in parsed.functions:
        if not _is_delegated_spend_entrypoint(fn, parsed):
            continue
        if _consumes_once(fn, parsed):
            continue
        findings.append(
            Finding(
                rule_id="OG015",
                severity=Severity.HIGH,
                title="Delegated spend entrypoint missing replay nullifier",
                message=(
                    f"`{fn.name}` is a delegated spend/execute entrypoint without a single-use nullifier: "
                    "no storage-backed nonce/capability consumption was found in the function or its helpers, "
                    "so a captured call can be replayed."
                ),
                remediation=(
                    "Persist a per-capability nullifier (e.g. DataKey::Nullifier(cap_id)) and reject an already "
                    "consumed id with a deterministic deny reason before moving tokens."
                ),
                reference=REFS["auth_framework"],
                **_loc(parsed, fn, fn.fn_line),
            )
        )
    return findings


def detect_missing_capability_expiry(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for fn in parsed.functions:
        if not _is_delegated_spend_entrypoint(fn, parsed):
            continue
        if _find_call_path(fn, parsed, _checks_expiry) is not None:
            continue
        findings.append(
            Finding(
                rule_id="OG016",
                severity=Severity.HIGH,
                title="Delegated spend entrypoint missing expiry check",
                message=(
                    f"`{fn.name}` is a delegated spend/execute entrypoint without any expiry/deadline check "
                    "(no expiry_ledger / expires_at / valid_until comparison in the function or its helpers), "
                    "so an old authorization stays valid forever."
                ),
                remediation=(
                    "Store an expiry ledger/timestamp on the authorization and deny with a deterministic reason "
                    "when the current ledger (or timestamp) is past it."
                ),
                reference=REFS["auth_framework"],
                **_loc(parsed, fn, fn.fn_line),
            )
        )
    return findings


def detect_missing_intent_binding(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for fn in parsed.functions:
        if not _is_delegated_spend_entrypoint(fn, parsed):
            continue
        if _find_call_path(fn, parsed, _binds_intent) is not None:
            continue
        findings.append(
            Finding(
                rule_id="OG017",
                severity=Severity.HIGH,
                title="Delegated spend entrypoint missing intent/parameter binding",
                message=(
                    f"`{fn.name}` is a delegated spend/execute entrypoint without intent/parameter binding "
                    "(no intent_hash/params_hash commitment comparison or require_auth_for_args in the function "
                    "or its helpers), so the same grant can pay a swapped resource, quantity or price."
                ),
                remediation=(
                    "Bind the authorization to a canonical intent hash (merchant, resource, action, qty, price, "
                    "currency, task id) and deny mismatches deterministically; or authorize exact arguments with "
                    "require_auth_for_args."
                ),
                reference=REFS["security"],
                **_loc(parsed, fn, fn.fn_line),
            )
        )
    return findings


_DELEGATE_ENTRYPOINT_RE = re.compile(
    r"^(?:delegate|subdelegate|sub_delegate|attenuate|sub_grant|forward_capability)(?:_[a-z0-9_]+)?$",
    re.I,
)
_DELEGATION_DEBIT_RE = re.compile(
    r"\b(?P<balance>parent(?:\.|_)(?:max_amount|limit|budget))"
    r"(?:-=child_max_amount\b|=(?P=balance)\.checked_sub\(child_max_amount\))"
)


def _is_delegation_entrypoint(fn: RustFunction, parsed: ParsedFile) -> bool:
    """True for a public contract entrypoint that sub-delegates capability authority."""
    if not _is_entrypoint(fn):
        return False
    if fn.name.startswith(_VIEW_PREFIXES):
        return False
    if not _DELEGATE_ENTRYPOINT_RE.match(fn.name):
        return False
    return _mutation_path(fn, parsed) is not None


def _bounds_delegated_authority(fn: RustFunction) -> bool:
    body = re.sub(r"\s+", "", fn.body)
    debit = _DELEGATION_DEBIT_RE.search(body)
    if debit is None:
        return False
    balance = debit.group("balance")
    parent = balance.split(".")[0]
    guards = re.findall(r"\bif([^;{}]+)\{(?:return|panic_with_error!)", body[:debit.start()])
    checks = [part.strip("()") for guard in guards for part in guard.split("||") if "&&" not in part]
    return ("child_max_amount>" + balance in checks
            and any(re.fullmatch(r"child_expiry(?:_ledger)?>parent(?:\.|_)expiry(?:_ledger)?", part)
                    for part in checks)
            and re.search(r"\.persistent\(\)\.set\([^,;]+,&?" + parent + r"[,)]", body[debit.end():]) is not None)


def detect_unbounded_delegation(parsed: ParsedFile) -> list[Finding]:
    findings: list[Finding] = []
    for fn in parsed.functions:
        if not _is_delegation_entrypoint(fn, parsed):
            continue
        if _find_call_path(fn, parsed, _bounds_delegated_authority) is not None:
            continue
        findings.append(
            Finding(
                rule_id="OG018",
                severity=Severity.HIGH,
                title="Capability delegation missing monotonic attenuation or budget conservation",
                message=(
                    f"`{fn.name}` sub-delegates authority without enforcing both monotonic attenuation "
                    "(child amount <= parent amount and child expiry <= parent expiry) and budget conservation "
                    "(deducting the delegated budget via checked_sub/saturating_sub or consuming the parent nullifier), "
                    "allowing a sub-agent to inflate budget or outlive the parent grant."
                ),
                remediation=(
                    "Verify child_max_amount <= parent.max_amount and child_expiry_ledger <= parent.expiry_ledger, "
                    "and deduct child_max_amount from parent.max_amount with checked_sub before storing the child."
                ),
                reference=REFS["auth_framework"],
                **_loc(parsed, fn, fn.fn_line),
            )
        )
    return findings


_CHECK_AUTH_SIG_VERIFY_RE = re.compile(
    r"\b(?:ed25519_verify|secp256r1_verify|secp256k1_recover|bls12_381|verify_sig|verify_signature|check_sig)\b",
    re.I,
)
_CHECK_AUTH_CONTEXT_RE = re.compile(
    r"\b(?:\w+\.)?(?:contract|fn_name)\s*(?:!=|==)\s*[^;{}]+|"
    r"\bmatches!\s*\([^;]*(?:ContractContext|Context::Contract)",
)


def _verifies_signature(fn: RustFunction) -> bool:
    return any(re.match(r"\s*\(", fn.body[match.end():]) for match in _CHECK_AUTH_SIG_VERIFY_RE.finditer(fn.body))


def _scopes_auth_contexts(fn: RustFunction) -> bool:
    # A discarded comparison next to an unrelated rejection is not a guard.
    for guard in re.finditer(r"\bif\s+([^;{}]+)\{\s*(?:return\s+Err\b|panic_with_error!)", fn.body):
        if _CHECK_AUTH_CONTEXT_RE.search(guard.group(1)):
            return True
    return False


def detect_unsafe_check_auth(parsed: ParsedFile) -> list[Finding]:
    """OG019: CAP-0046-11 custom account __check_auth missing signature check or context scoping."""
    findings: list[Finding] = []
    for fn in parsed.functions:
        if not fn.in_contractimpl or fn.name != "__check_auth":
            continue
        has_sig = _find_call_path(fn, parsed, _verifies_signature) is not None
        has_ctx = _find_call_path(fn, parsed, _scopes_auth_contexts) is not None
        if has_sig and has_ctx:
            continue
        missing: list[str] = []
        if not has_sig:
            missing.append("cryptographic signature verification (e.g. ed25519_verify / secp256r1_verify)")
        if not has_ctx:
            missing.append("authorization context inspection (Context::Contract / fn_name / contract scoping)")
        findings.append(
            Finding(
                rule_id="OG019",
                severity=Severity.HIGH,
                title="Custom account __check_auth missing signature verification or context scoping",
                message=(
                    f"`__check_auth` is missing {' and '.join(missing)}; an unscoped or unverified custom account "
                    "authorizer lets a session key or attacker authorize arbitrary contract calls or self-escalation."
                ),
                remediation=(
                    "Verify the signature payload with env.crypto().ed25519_verify/secp256r1_verify and inspect every "
                    "Context::Contract in auth_contexts to restrict session keys to allowlisted target contracts and functions."
                ),
                reference=REFS["auth_framework"],
                **_loc(parsed, fn, fn.fn_line),
            )
        )
    return findings


_MERKLE_FN_RE = re.compile(r"merkle", re.I)
_MERKLE_DEPTH_BOUND_RE = re.compile(
    r"(?:proof|merkle_proof)\s*\.\s*len\s*\(\s*\)\s*(?:>|>=)\s*(?:MAX_[A-Z_]+|[1-9][0-9]*)\b",
    re.I,
)
_MERKLE_DOMAIN_SEP_RE = re.compile(
    r"(?:b\"[^\"]{4,}\"|0x00|0x01|\b[A-Z0-9_]*(?:MERKLE_LEAF|MERKLE_NODE|LEAF_PREFIX|NODE_PREFIX|LEAF_TAG|NODE_TAG)[A-Z0-9_]*\b)"
)


def _checks_merkle_depth(fn: RustFunction) -> bool:
    before_work = re.split(r"\b(?:for|while|loop)\b|\.\s*sha256\s*\(", fn.body, maxsplit=1)[0]
    return any(_MERKLE_DEPTH_BOUND_RE.fullmatch(guard.group(1).strip()) for guard in
               re.finditer(r"\bif\s+([^;{}]+)\{\s*(?:return\s+(?:false|Err)\b|panic_with_error!)", before_work))


def _uses_merkle_domain_sep(fn: RustFunction) -> bool:
    # Recognize distinct literal prefixes on preimages actually extended and
    # passed to hashing. Unused LEAF/NODE names are not evidence. More elaborate
    # constructions remain findings for manual review, not inferred guarantees.
    body = _live_body(fn.body)
    prefixes: set[bytes] = set()
    pattern = r"\blet\s+(?:mut\s+)?(\w+)\s*=\s*Bytes::from_slice\([^,;]+,([^;]*?)\);"
    for match in re.finditer(pattern, body):
        name = re.escape(match.group(1))
        rest = body[match.end():]
        scope = re.split(rf"\b{name}\s*(?::[^;=]+)?=(?!=)", rest, maxsplit=1)[0]
        hashed = re.search(rf"\.\s*sha256\s*\(\s*&{name}\s*\)", scope)
        if not hashed or not re.search(rf"\b{name}\s*\.\s*append\s*\(", scope[:hashed.start()]):
            continue
        expression = fn.source_body[match.start(2):match.end(2)].strip()
        tokens = _tokenize_rust_strings(expression)
        if len(tokens) == 1 and tokens[0].kind == "str" and tokens[0].value:
            encoding = "latin-1" if expression.startswith(("b\"", "br")) else "utf-8"
            try:
                prefixes.add(tokens[0].value.encode(encoding))
            except UnicodeEncodeError:
                continue
        else:
            byte = re.fullmatch(r"&\s*\[\s*(0x[0-9a-fA-F]{1,2}|[0-9]{1,3})(?:u8)?\s*\]", expression)
            if byte:
                value = int(byte.group(1), 16 if byte.group(1).startswith("0x") else 10)
                if value <= 255:
                    prefixes.add(bytes([value]))
    return len(prefixes) >= 2


def detect_unsafe_merkle_proof(parsed: ParsedFile) -> list[Finding]:
    """OG020: Merkle proof verifier missing depth bound or leaf/node domain separation."""
    findings: list[Finding] = []
    runtime = _runtime_function_ids(parsed)
    for fn in parsed.functions:
        if id(fn) not in runtime:
            continue
        params_lower = {p.lower() for p in fn.params}
        is_merkle = _MERKLE_FN_RE.search(fn.name) is not None and (
            any("proof" in p for p in params_lower) or "proof" in fn.body.lower()
        )
        if not is_merkle:
            continue
        has_bound = _find_call_path(fn, parsed, _checks_merkle_depth) is not None
        has_domain = _find_call_path(fn, parsed, _uses_merkle_domain_sep) is not None
        if has_bound and has_domain:
            continue
        missing: list[str] = []
        if not has_bound:
            missing.append("explicit proof depth cap (proof.len() <= MAX_MERKLE_DEPTH)")
        if not has_domain:
            missing.append("leaf/node domain separation prefix (second-preimage defense)")
        findings.append(
            Finding(
                rule_id="OG020",
                severity=Severity.HIGH,
                title="Merkle proof verification missing depth bound or domain separation",
                message=(
                    f"`{fn.name}` verifies a Merkle proof without {' and '.join(missing)}, "
                    "exposing Soroban CPU-exhaustion DoS or second-preimage internal-node forgery."
                ),
                remediation=(
                    "Reject proofs with proof.len() > MAX_MERKLE_DEPTH (e.g. 20) and hash leaves/internal "
                    "nodes with distinct domain tags (e.g. SF_MERKLE_LEAF_V1 vs SF_MERKLE_NODE_V1)."
                ),
                reference=REFS["security"],
                **_loc(parsed, fn, fn.fn_line),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

RULES: list[Rule] = [
    Rule(
        id="OG001",
        title="State-mutating entrypoint missing authorization",
        severity=Severity.HIGH,
        description="A public #[contractimpl] function mutates storage or moves tokens without require_auth().",
        remediation="Authorize the owner/agent loaded from storage before changing state.",
        reference=REFS["auth"],
        detector=detect_missing_auth,
    ),
    Rule(
        id="OG002",
        title="Panicking unwrap/expect in contract code",
        severity=Severity.MEDIUM,
        description="unwrap()/expect() aborts the transaction with an opaque host error.",
        remediation="Return a typed #[contracterror] or use unwrap_or / panic_with_error!.",
        reference=REFS["errors"],
        detector=detect_unwrap,
    ),
    Rule(
        id="OG003",
        title="Arbitrary dynamic contract call",
        severity=Severity.HIGH,
        description="env.invoke_contract with a runtime-selected target allows arbitrary callee code.",
        remediation="Allowlist targets or use a typed client (TokenClient).",
        reference=REFS["security"],
        detector=detect_dynamic_call,
    ),
    Rule(
        id="OG004",
        title="Reinitialization risk: public initializer without existence guard",
        severity=Severity.HIGH,
        description="A public initialize/init writes state without checking whether it was already set.",
        remediation="Use __constructor or check storage.has(...) before writing.",
        reference=REFS["security"],
        detector=detect_reinitialization,
    ),
    Rule(
        id="OG005",
        title="Storage written without TTL extension",
        severity=Severity.MEDIUM,
        description="Persistent/instance storage is written but no extend_ttl call is visible in the file or reachable helpers.",
        remediation="Extend TTL in hot entry points and after writing persistent keys.",
        reference=REFS["storage"],
        detector=detect_missing_ttl,
    ),
    Rule(
        id="OG006",
        title="Untyped storage key (string or symbol literal)",
        severity=Severity.MEDIUM,
        description="Storage addressed by inline string/symbol literal risks key collisions and typos.",
        remediation="Use one #[contracttype] DataKey enum for the whole contract.",
        reference=REFS["storage"],
        detector=detect_untyped_storage_keys,
    ),
    Rule(
        id="OG007",
        title="Unchecked arithmetic on an amount-like value",
        severity=Severity.MEDIUM,
        description="Bare + - * on amount-like values without checked_/saturating_ methods.",
        remediation="Use checked_add/checked_sub/checked_mul and map None to an Error.",
        reference=REFS["security"],
        detector=detect_unchecked_arithmetic,
    ),
    Rule(
        id="OG008",
        title="Bare panic!/assert! instead of panic_with_error!",
        severity=Severity.LOW,
        description="Generic panics cannot be matched by callers as typed errors.",
        remediation="Use panic_with_error!(&env, Error::Variant).",
        reference=REFS["errors"],
        detector=detect_bare_panic,
    ),
    Rule(
        id="OG009",
        title="Deprecated env.events().publish API",
        severity=Severity.LOW,
        description="Legacy event publishing bypasses the typed #[contractevent] schema.",
        remediation="Define a #[contractevent] struct and publish it.",
        reference=REFS["events"],
        detector=detect_deprecated_events,
    ),
    Rule(
        id="OG010",
        title="Hardcoded secret or private key",
        severity=Severity.CRITICAL,
        description="A Stellar secret seed (S...) or PEM private key is embedded in the source.",
        remediation="Remove and rotate the key; load secrets from the environment or a signer.",
        reference="https://rules.dorahacks.io/",
        detector=detect_hardcoded_secrets,
    ),
    Rule(
        id="OG011",
        title="Unbounded loop in contract entrypoint",
        severity=Severity.MEDIUM,
        description="while/loop in an entry point whose iteration count is not fixed in source.",
        remediation="Loop over bounded collections with an explicit cap constant.",
        reference=REFS["security"],
        detector=detect_unbounded_loop,
    ),
    Rule(
        id="OG012",
        title="Raw byte slicing without a length check",
        severity=Severity.MEDIUM,
        description="Bytes::slice / copy_into_slice / from_xdr without a .len() check traps on bad input.",
        remediation="Check the length or take BytesN<N> and return a typed Error.",
        reference=REFS["security"],
        detector=detect_raw_byte_slicing,
    ),
    Rule(
        id="OG013",
        title="Privileged function missing owner authorization",
        severity=Severity.HIGH,
        description="upgrade/set_admin/set_owner/transfer_ownership without require_auth().",
        remediation="Load the owner from storage and call require_auth().",
        reference=REFS["auth"],
        detector=detect_privileged_without_auth,
    ),
    Rule(
        id="OG014",
        title="Missing contractmeta! build metadata",
        severity=Severity.LOW,
        description="No contractmeta! entry (binver/description) is declared.",
        remediation='Add contractmeta!(key = "binver", val = "x.y.z").',
        reference="https://github.com/stellar/stellar-protocol/blob/2f46a44460e3b5bf8cad2c71ac74b1b220e24834/ecosystem/sep-0055.md",
        detector=detect_missing_contractmeta,
    ),
    Rule(
        id="OG015",
        title="Delegated spend entrypoint missing replay nullifier",
        severity=Severity.HIGH,
        description=(
            "A public delegated spend/execute entrypoint (capability/nonce/intent parameter or *;for principal) "
            "mutates state with no storage-backed single-use nullifier in the function or its helper call graph."
        ),
        remediation="Persist a per-capability nullifier and deny already-consumed ids deterministically before moving tokens.",
        reference=REFS["auth_framework"],
        detector=detect_missing_nullifier,
    ),
    Rule(
        id="OG016",
        title="Delegated spend entrypoint missing expiry check",
        severity=Severity.HIGH,
        description=(
            "A public delegated spend/execute entrypoint has no expiry/deadline check "
            "(expiry_ledger/expires_at/valid_until) in the function or its helper call graph."
        ),
        remediation="Store an expiry ledger/timestamp and deny past-expiry redemptions deterministically.",
        reference=REFS["auth_framework"],
        detector=detect_missing_capability_expiry,
    ),
    Rule(
        id="OG017",
        title="Delegated spend entrypoint missing intent/parameter binding",
        severity=Severity.HIGH,
        description=(
            "A public delegated spend/execute entrypoint has no intent_hash/params_hash binding or "
            "require_auth_for_args in the function or its helper call graph."
        ),
        remediation="Bind authority to a canonical intent hash and deny mismatches deterministically.",
        reference=REFS["security"],
        detector=detect_missing_intent_binding,
    ),
    Rule(
        id="OG018",
        title="Capability delegation missing monotonic attenuation or budget conservation",
        severity=Severity.HIGH,
        description=(
            "A public A2A capability delegation entrypoint does not enforce monotonic amount/expiry attenuation "
            "and parent budget conservation (checked_sub / nullifier consumption), risking authority inflation."
        ),
        remediation="Bound child amount & expiry by parent limits and deduct delegated budget with checked_sub.",
        reference=REFS["auth_framework"],
        detector=detect_unbounded_delegation,
    ),
    Rule(
        id="OG019",
        title="Custom account __check_auth missing signature verification or context scoping",
        severity=Severity.HIGH,
        description=(
            "A CAP-0046-11 CustomAccountInterface __check_auth implementation lacks cryptographic signature "
            "verification or fails to inspect auth_contexts, risking arbitrary-call or self-escalation bypasses."
        ),
        remediation="Verify signatures via env.crypto() and enforce strict Context::Contract allowlisting.",
        reference=REFS["auth_framework"],
        detector=detect_unsafe_check_auth,
    ),
    Rule(
        id="OG020",
        title="Merkle proof verification missing depth bound or domain separation",
        severity=Severity.HIGH,
        description=(
            "A Soroban Merkle proof verifier lacks an explicit proof.len() depth cap or distinct leaf/node "
            "domain separation prefixes, risking CPU-exhaustion DoS or second-preimage node forgery."
        ),
        remediation="Enforce proof.len() <= MAX_MERKLE_DEPTH and use distinct leaf/node hash prefixes.",
        reference=REFS["security"],
        detector=detect_unsafe_merkle_proof,
    ),
]

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}
