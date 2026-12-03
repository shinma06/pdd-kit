#!/usr/bin/env python3
"""pdd-s2c-guard: keeps production wrappers a thin delegation to their verified kernel (S2C = 0).

A Verus proof protects production only while production keeps calling the proved code. The
classic regression ("spec-to-code drift") is a wrapper that quietly grows its own copy of the
decision: an off-by-one comparison, a hand-rolled subtraction, a loop that re-derives what the
kernel already decided. This guard reads a JSON config that maps each wrapper source file to its
kernel module and to the forbidden spellings of the delegated logic, and checks the production
view of every wrapper (comments, string/char/raw/C-string literal text and every
`#[cfg(test)]` / `#[cfg(kani)]` / test-only compound `cfg(...)` item removed):

  1. delegation   the wrapper still calls a *function* of `<kernel_crate>::<kernel_module>`
                  (an import, a re-export, a type, a comment or a string does not count), and
                  each `required_entries` pair `[wrapper_fn, kernel_fn]` calls that exact kernel
                  function from inside that exact wrapper function
  2. purity       none of the wrapper's `forbidden_patterns` (regexes over the whole production
                  view, so line breaks, casts, parentheses and method spellings cannot hide a copy)
                  matches outside its `exempt_functions`

  --check      run the guard over the configured wrappers (the default)
  --self-test  prove the engine on synthetic sources, then prove the project config: every
               forbidden pattern must catch each of its snippets in production code and ignore it
               in comments, strings and test-only code; allowed snippets stay legal; each real
               wrapper passes, fails once a snippet is injected, fails once any required kernel
               call is removed, and fails once every kernel call is replaced

Pure Python 3.10+ stdlib. Config lookup: `--config`, else `s2c_config` named by `pdd-kit.json` /
`docs/pdd/pdd-kit.json`, else `s2c-wrappers.json` / `docs/pdd/s2c-wrappers.json`.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
KIT_CONFIG_CANDIDATES = ("pdd-kit.json", "docs/pdd/pdd-kit.json")
S2C_CONFIG_CANDIDATES = ("s2c-wrappers.json", "docs/pdd/s2c-wrappers.json")
BUNDLED_EXAMPLE_CONFIG = SCRIPT_DIR.parent / "examples" / "quota-guard" / "docs" / "pdd" / "s2c-wrappers.json"
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


# --------------------------------------------------------------------------------------------
# Production view: comments, literal text and test-only items never reach the rules
# --------------------------------------------------------------------------------------------


def join_cfg_predicates(src: str) -> str:
    """Folds each multi-line `cfg(...)` / `cfg_attr(...)` / `cfg!(...)` onto its first line.

    The removed newlines are re-inserted right after the closing parenthesis, so every later
    line keeps its number while line-based rules still see the whole OS predicate.
    """
    out: list[str] = []
    pos = 0
    for m in re.finditer(r"\bcfg(?:_attr)?!?\(", src):
        if m.start() < pos:
            continue
        depth, j = 0, m.end() - 1
        while j < len(src):
            if src[j] == "(":
                depth += 1
            elif src[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        pred = src[m.start():j + 1]
        out.append(src[pos:m.start()])
        out.append(pred.replace("\n", " ") + "\n" * pred.count("\n"))
        pos = j + 1
    out.append(src[pos:])
    return "".join(out)


# The guard reads whole files, so comments and literals are recognised together in one left-to-right
# scan (a `//` inside "https://..." is not a comment, a quote inside a comment is not a string;
# block comments nest; raw strings and escaped newlines may span lines).
LITERAL_AT = re.compile(r'r(#*)(?s:".*?")\1|"(?:[^"\\]|(?s:\\.))*"' + r"|'(?:[^'\\]|\\.)'")


def blank_comments_and_literals(src: str) -> str:
    """Removes comments and literal text, keeping every newline so line numbers stay put."""
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            end = src.find("\n", i)
            i = n if end < 0 else end
        elif src.startswith("/*", i):
            depth, j = 0, i
            while j < n:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                    if depth == 0:
                        break
                else:
                    j += 1
            nl = src.count("\n", i, j)
            out.append("\n" * nl if nl else " ")
            i = j
        else:
            raw_prefix = (
                c != "r"
                or i == 0
                or not (src[i - 1].isalnum() or src[i - 1] == "_")
                or (
                    src[i - 1] in "bc"
                    and (i == 1 or not (src[i - 2].isalnum() or src[i - 2] == "_"))
                )
            )
            m = LITERAL_AT.match(src, i) if c in "\"'r" and raw_prefix else None
            if m:
                nl = m.group().count("\n")
                out.append("\n" * nl if nl else " ")
                i = m.end()
            else:
                out.append(c)
                i += 1
    return "".join(out)


def _split_cfg_args(text: str) -> list[str]:
    parts, depth, start = [], 0, 0
    for k, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:k])
            start = k + 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def _is_test_only_cfg(pred: str) -> bool:
    """True when a `#[cfg(...)]` predicate holds only under `test` or `kani` (never production)."""
    p = pred.strip()
    if p in {"test", "kani"}:
        return True
    m = re.fullmatch(r"(all|any)\s*\((.*)\)", p, re.S)
    if not m:
        return False
    args = _split_cfg_args(m.group(2))
    if not args:
        return False
    if m.group(1) == "all":
        return any(_is_test_only_cfg(a) for a in args)
    return all(_is_test_only_cfg(a) for a in args)


def _skip_ws_and_attrs(src: str, pos: int) -> int:
    n = len(src)
    while pos < n:
        while pos < n and src[pos].isspace():
            pos += 1
        if src.startswith("#[", pos):
            depth, pos = 0, pos + 1
            while pos < n:
                if src[pos] == "[":
                    depth += 1
                elif src[pos] == "]":
                    depth -= 1
                    if depth == 0:
                        pos += 1
                        break
                pos += 1
            continue
        break
    return pos


def _cfg_target_kind(src: str, pos: int) -> str:
    """Classifies the construct following `#[cfg(...)]`:
      - 'semi': `use`/`static`/`type`/`let` or non-fn `const` (ends at `;` at depth 0)
      - 'item': `fn`/`mod`/`struct`/`enum`/`union`/`trait`/`impl`/`extern`/`macro_rules` or
                block control flow (`if`/`while`/`for`/`loop`/`match`) (ends at `}` or `;`)
      - 'elem': struct field, enum variant, match arm, array/arg element or expression
                (also ends at `,` at depth 0, and never crosses an enclosing delimiter)
    """
    pos = _skip_ws_and_attrs(src, pos)
    m = re.match(r"pub\b", src[pos:])
    if m:
        pos += m.end()
        while pos < len(src) and src[pos].isspace():
            pos += 1
        if pos < len(src) and src[pos] == "(":
            depth = 0
            while pos < len(src):
                if src[pos] == "(":
                    depth += 1
                elif src[pos] == ")":
                    depth -= 1
                    if depth == 0:
                        pos += 1
                        break
                pos += 1
        while pos < len(src) and src[pos].isspace():
            pos += 1
    m = re.match(r"(use|static|type|let|const)\b", src[pos:])
    if m:
        if m.group(1) == "const":
            rest = src[pos + m.end():].lstrip()
            if re.match(r"(?:unsafe\s+|extern\s+)*fn\b", rest):
                return "item"
        return "semi"
    if re.match(r"(?:(?:default|async|unsafe)\s+)*(?:fn|mod|struct|enum|union|trait|impl|extern|macro_rules|if|while|for|loop|match)\b", src[pos:]):
        return "item"
    return "elem"


def strip_cfg_test_items(src: str) -> str:
    """Blanks every test/kani-only `#[cfg(...)]` item, including `use`, `const` and `static` items
    that end at a `;` (even with `{ ... }` blocks inside their initializer), while never swallowing
    sibling fields/arms/elements or escaping an enclosing delimiter. Run after comments and
    literals are gone."""
    out = list(src)
    for m in re.finditer(r"#\s*\[\s*cfg\s*\(", src):
        if out[m.start()] == " ":
            continue  # inside an item that is already blanked
        depth, p = 1, m.end()
        while p < len(src) and depth > 0:
            if src[p] == "(":
                depth += 1
            elif src[p] == ")":
                depth -= 1
            p += 1
        pred = src[m.end():p - 1]
        q = p
        while q < len(src) and src[q].isspace():
            q += 1
        if q >= len(src) or src[q] != "]" or not _is_test_only_cfg(pred):
            continue
        kind = _cfg_target_kind(src, q + 1)
        depth, j = 0, q + 1
        end = len(src)
        while j < len(src):
            ch = src[j]
            if ch in "{[(":
                depth += 1
            elif ch in "}])":
                if depth == 0:
                    end = j  # enclosing container closes here: never cross it
                    break
                depth -= 1
                if kind != "semi" and depth == 0 and ch == "}":
                    k = j + 1
                    while k < len(src) and src[k].isspace():
                        k += 1
                    if k < len(src) and (src[k] == ";" or (kind == "elem" and src[k] == ",")):
                        end = k + 1
                    else:
                        end = j + 1
                    break
            elif ch == ";" and depth == 0:
                end = j + 1
                break
            elif ch == "," and depth == 0 and kind == "elem":
                end = j + 1
                break
            j += 1
        for k in range(m.start(), min(end, len(src))):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


def production_view(raw: str) -> str:
    """Production view of one wrapper file: no comments, no literal text, no `#[cfg(test)]`/`#[cfg(kani)]` items."""
    return join_cfg_predicates(strip_cfg_test_items(blank_comments_and_literals(raw)))


def split_top(text: str) -> list[str]:
    """Splits on commas outside braces."""
    parts, depth, start = [], 0, 0
    for k, ch in enumerate(text):
        depth += (ch == "{") - (ch == "}")
        if ch == "," and depth == 0:
            parts.append(text[start:k])
            start = k + 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def flatten_use(tree: str, prefix: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], str]]:
    """Flattens a `use` tree (`a::{b::{self as c, d}, e}`) to (full path, bound name) pairs."""
    out: list[tuple[tuple[str, ...], str]] = []
    for item in split_top(tree):
        brace = item.find("{")
        if brace >= 0 and item.endswith("}"):
            head = tuple(p.strip() for p in item[:brace].split("::") if p.strip())
            out += flatten_use(item[brace + 1:-1], prefix + head)
            continue
        leaf = re.fullmatch(r"([\w\s:]*?)(?:\s+as\s+(\w+))?", item)
        if not leaf:
            continue
        parts = tuple(p.strip() for p in leaf.group(1).split("::") if p.strip())
        if not parts:
            continue
        path = prefix + (parts[:-1] if parts[-1] == "self" else parts)
        out.append((path, leaf.group(2) or path[-1]))
    return out


def _preceded_by_sep(src: str, pos: int, check_dot: bool) -> bool:
    """True when the nearest non-whitespace token before `pos` is `::` (or `.` if `check_dot`)."""
    i = pos - 1
    while i >= 0 and src[i].isspace():
        i -= 1
    if i < 0:
        return False
    if check_dot and src[i] == ".":
        return True
    return i >= 1 and src[i - 1:i + 1] == "::"


def _has_unqualified_call(code: str, pattern: str, check_dot: bool) -> bool:
    return any(
        not _preceded_by_sep(code, m.start(), check_dot)
        for m in re.finditer(pattern, code)
    )


def function_span(src: str, name: str) -> tuple[int, int] | None:
    """Bounds of a named wrapper's body in production_view (strings and comments already blanked)."""
    decl = re.search(rf"\bfn\s+{name}\b(?:\s*<[^{{;]*?>)?\s*\([^{{;]*\{{", src)
    if not decl:
        return None
    start = decl.end()
    depth = 1
    for brace in re.finditer(r"[{}]", src[start:]):
        depth += 1 if brace.group() == "{" else -1
        if depth == 0:
            return start, start + brace.start()
    return None


# --------------------------------------------------------------------------------------------
# Delegation: does production code call the kernel?
# --------------------------------------------------------------------------------------------


def kernel_bindings(src: str, crate: str, kernel: str, entry: str | None = None) -> tuple[set[str], set[str]]:
    """Names through which `src` reaches `<crate>::<kernel>`.

    Returns (module bindings, imported function names). A function is an imported name that starts
    with a lowercase letter; `Type`s and `CONST`s are not calls.
    """
    modules: set[str] = set()
    functions: set[str] = set()
    for m in re.finditer(rf"\buse\s+(?:::\s*)?({re.escape(crate)}\s*::[^;]*);", src):
        for path, bound in flatten_use(m.group(1)):
            if path[:2] != (crate, kernel):
                continue
            if len(path) == 2:
                modules.add(bound)
            elif len(path) == 3 and path[2][:1].islower() and (entry is None or path[2] == entry):
                functions.add(bound)
    return modules, functions


def delegates_to_kernel(src: str, crate: str, kernel: str, *, entry: str | None = None,
                        imports: str | None = None) -> bool:
    """True when production code calls a function of `<crate>::<kernel>` (or exactly `entry`).

    An import, a re-export, a type or a string alone does not count: the decision must actually
    run in the kernel.
    """
    code = re.sub(r"\bfn\s+\w+", "fn", src)  # a declaration is not a call
    call = r"\s*(?:::\s*<(?:[^<>]|<[^>]*>)*>\s*)?\("
    name = re.escape(entry) if entry else r"[a-z_]\w*"
    if re.search(rf"\b{re.escape(crate)}\s*::\s*{kernel}\s*::\s*{name}{call}", code):
        return True
    modules, functions = kernel_bindings(imports if imports is not None else code, crate, kernel, entry)
    if any(_has_unqualified_call(code, rf"(?<!\w){m}\s*::\s*{name}{call}", False) for m in modules):
        return True
    return any(_has_unqualified_call(code, rf"(?<!\w){f}{call}", True) for f in functions)


# --------------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------------


class ConfigError(ValueError):
    """The guard config is missing, malformed, or leaves a forbidden pattern untested."""


@dataclasses.dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern[str]
    why: str
    snippets: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class Wrapper:
    rel: str
    kernel_crate: str
    kernel_module: str
    forbidden: tuple[Pattern, ...]
    required_entries: tuple[tuple[str, str], ...] = ()
    exempt_functions: tuple[str, ...] = ()
    allowed_snippets: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class GuardConfig:
    root: Path
    wrappers: tuple[Wrapper, ...]
    path: Path | None = None


TOP_KEYS = {"root", "kernel_crate", "patterns", "wrappers"}
PATTERN_KEYS = {"regex", "why", "snippets"}
WRAPPER_KEYS = {"kernel_module", "kernel_crate", "forbidden_patterns", "required_entries", "exempt_functions",
                "allowed_snippets", "self_test_snippets"}


def _crate_ident(name: object, where: str) -> str:
    if not isinstance(name, str) or not IDENT.fullmatch(name.replace("-", "_")):
        raise ConfigError(f"{where}: `kernel_crate` must be a crate name")
    return name.replace("-", "_")


def _str_list(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"{where}: expected a list of non-empty strings")
    return tuple(value)


def _unknown(obj: dict, allowed: set[str], where: str) -> None:
    bad = sorted(k for k in obj if not k.startswith("_") and k not in allowed)
    if bad:
        raise ConfigError(f"{where}: unknown key(s) {bad}")


def parse_guard_config(raw: object, config_path: Path | None, default_root: Path,
                       root_override: Path | None = None) -> GuardConfig:
    """Validates the JSON and compiles every pattern. Each pattern a wrapper forbids must come with
    at least one snippet (its own `snippets` or the wrapper's `self_test_snippets`): an untested
    regex is a config error, not a silent gap."""
    where = str(config_path) if config_path else "<s2c config>"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: expected a JSON object")
    _unknown(raw, TOP_KEYS, where)
    if not isinstance(raw.get("wrappers"), dict) or not raw["wrappers"]:
        raise ConfigError(f"{where}: `wrappers` must be a non-empty object of <path> -> wrapper")
    default_crate = _crate_ident(raw["kernel_crate"], where) if "kernel_crate" in raw else None
    patterns_raw = raw.get("patterns", {})
    if not isinstance(patterns_raw, dict):
        raise ConfigError(f"{where}: `patterns` must be an object of <name> -> pattern")
    patterns: dict[str, Pattern] = {}
    for name, p in patterns_raw.items():
        pw = f"{where}: patterns.{name}"
        if not isinstance(p, dict) or not isinstance(p.get("regex"), str) or not p["regex"]:
            raise ConfigError(f"{pw}: expected an object with a non-empty `regex`")
        _unknown(p, PATTERN_KEYS, pw)
        try:
            regex = re.compile(p["regex"])
        except re.error as exc:
            raise ConfigError(f"{pw}: invalid regex: {exc}") from exc
        why = p.get("why", "")
        if not isinstance(why, str):
            raise ConfigError(f"{pw}: `why` must be a string")
        patterns[name] = Pattern(name, regex, why, _str_list(p.get("snippets", []), f"{pw}.snippets"))
    wrappers: list[Wrapper] = []
    for rel, w in raw["wrappers"].items():
        ww = f"{where}: wrappers[{rel!r}]"
        if not isinstance(w, dict):
            raise ConfigError(f"{ww}: expected an object")
        _unknown(w, WRAPPER_KEYS, ww)
        relp = Path(rel)
        if relp.is_absolute() or ".." in relp.parts or relp.suffix != ".rs":
            raise ConfigError(f"{ww}: the key must be a relative `.rs` path without `..`")
        crate = _crate_ident(w["kernel_crate"], ww) if "kernel_crate" in w else default_crate
        if crate is None:
            raise ConfigError(f"{ww}: no `kernel_crate` (set it here or at the top level)")
        module = w.get("kernel_module")
        if not isinstance(module, str) or not IDENT.fullmatch(module):
            raise ConfigError(f"{ww}: `kernel_module` must be a module name")
        names = _str_list(w.get("forbidden_patterns", []), f"{ww}.forbidden_patterns")
        extra = w.get("self_test_snippets", {})
        if not isinstance(extra, dict):
            raise ConfigError(f"{ww}: `self_test_snippets` must be an object of <pattern> -> [snippets]")
        for name in extra:
            if name not in names:
                raise ConfigError(f"{ww}: self_test_snippets names `{name}`, which this wrapper does not forbid")
        forbidden: list[Pattern] = []
        for name in names:
            if name not in patterns:
                raise ConfigError(f"{ww}: unknown pattern `{name}`")
            p = patterns[name]
            snippets = p.snippets + _str_list(extra.get(name, []), f"{ww}.self_test_snippets.{name}")
            if not snippets:
                raise ConfigError(f"{ww}: pattern `{name}` has no self-test snippet; every forbidden pattern "
                                  "must prove it catches at least one spelling")
            forbidden.append(dataclasses.replace(p, snippets=snippets))
        entries_raw = w.get("required_entries", [])
        if not isinstance(entries_raw, list) or not all(
                isinstance(e, list) and len(e) == 2 and all(isinstance(x, str) and IDENT.fullmatch(x) for x in e)
                for e in entries_raw):
            raise ConfigError(f"{ww}: `required_entries` must be a list of [wrapper_fn, kernel_fn] pairs")
        exempt = _str_list(w.get("exempt_functions", []), f"{ww}.exempt_functions")
        if not all(IDENT.fullmatch(x) for x in exempt):
            raise ConfigError(f"{ww}: `exempt_functions` must be function names")
        wrappers.append(Wrapper(
            rel=relp.as_posix(), kernel_crate=crate, kernel_module=module, forbidden=tuple(forbidden),
            required_entries=tuple((a, b) for a, b in entries_raw), exempt_functions=exempt,
            allowed_snippets=_str_list(w.get("allowed_snippets", []), f"{ww}.allowed_snippets")))
    if root_override is not None:
        root = root_override
    elif "root" in raw:
        if not isinstance(raw["root"], str) or not raw["root"]:
            raise ConfigError(f"{where}: `root` must be a non-empty string")
        root = (config_path.parent if config_path else default_root) / raw["root"]
    else:
        root = default_root
    return GuardConfig(root.resolve(), tuple(wrappers), config_path)


def locate_config(explicit: Path | None, start: Path) -> tuple[Path, Path] | None:
    """(guard config path, default root). A pdd-kit config is followed through its `s2c_config`."""
    candidates = [explicit] if explicit else [start / c for c in KIT_CONFIG_CANDIDATES + S2C_CONFIG_CANDIDATES]
    for path in candidates:
        if path is None or not path.is_file():
            if explicit:
                raise ConfigError(f"{explicit}: not found")
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise ConfigError(f"{path}: invalid JSON: {exc}") from exc
        if isinstance(raw, dict) and "s2c_config" in raw:
            kit_root = (path.parent / raw["root"]).resolve() if isinstance(raw.get("root"), str) else start
            return (kit_root / raw["s2c_config"]).resolve(), kit_root
        if isinstance(raw, dict) and "wrappers" in raw:
            return path.resolve(), start
        if explicit:
            raise ConfigError(f"{explicit}: neither an s2c config (`wrappers`) nor a pdd-kit config with `s2c_config`")
    return None


def load_guard_config(explicit: Path | None, cwd: Path, root_override: Path | None = None) -> GuardConfig:
    found = locate_config(explicit, root_override or cwd)
    if found is None:
        raise ConfigError("no s2c config: pass --config, add `s2c_config` to pdd-kit.json, or create one of "
                          f"{list(S2C_CONFIG_CANDIDATES)}")
    path, default_root = found
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    except ValueError as exc:
        raise ConfigError(f"{path}: invalid JSON: {exc}") from exc
    return parse_guard_config(raw, path, default_root, root_override)


# --------------------------------------------------------------------------------------------
# The guard
# --------------------------------------------------------------------------------------------


def blank_span(src: str, lo: int, hi: int) -> str:
    return src[:lo] + re.sub(r"[^\n]", " ", src[lo:hi]) + src[hi:]


def entry_violations(w: Wrapper, src: str) -> list[str]:
    """Each required `[wrapper_fn, kernel_fn]` pair: that wrapper function calls that kernel function.
    One remaining call elsewhere must not mask a decision that stopped delegating."""
    out = []
    for wrapper, entry in w.required_entries:
        span = function_span(src, wrapper)
        if not span or not delegates_to_kernel(src[span[0]:span[1]], w.kernel_crate, w.kernel_module,
                                               entry=entry, imports=src):
            out.append(f"{w.rel}: {wrapper} must call {w.kernel_crate}::{w.kernel_module}::{entry}")
    return out


def purity_violations(w: Wrapper, src: str) -> list[str]:
    """Delegation plus forbidden patterns for one wrapper; `src` is its production view."""
    out: list[str] = []
    if not delegates_to_kernel(src, w.kernel_crate, w.kernel_module):
        out.append(f"{w.rel} no longer calls a function of `{w.kernel_crate}::{w.kernel_module}` in production "
                   "code; the verified kernel must make this decision (S2C=0)")
    code = src  # whole-source match, so line breaks inside the expression do not hide it
    for name in w.exempt_functions:
        span = function_span(code, name)
        if span:
            code = blank_span(code, *span)
    for p in w.forbidden:
        for m in p.regex.finditer(code):
            n = code.count("\n", 0, m.start()) + 1
            out.append(f"{w.rel}:{n}: [{p.name}] hand-rolled logic duplicates `{w.kernel_crate}::{w.kernel_module}`: "
                       f"{' '.join(m.group().split())}")
    return out


def wrapper_violations(w: Wrapper, raw: str) -> list[str]:
    src = production_view(raw)
    return purity_violations(w, src) + entry_violations(w, src)


def check(cfg: GuardConfig) -> list[str]:
    out: list[str] = []
    for w in cfg.wrappers:
        path = cfg.root / w.rel
        if not path.is_file():
            out.append(f"{w.rel} is missing; update the s2c config if the wrapper moved")
            continue
        out += wrapper_violations(w, path.read_text(encoding="utf-8"))
    return out


# --------------------------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------------------------

ENGINE_CRATE = "demo_kernel"
ENGINE_MODULE = "plan"
ENGINE_PATTERNS = (
    Pattern("scale-then-divide", re.compile(r"(?:\*\s*SCALE\s*\)?|\bSCALE\s*\))\s*(?:/|\.\s*(?:div_euclid|checked_div)\s*\()"), "",
            ("x * SCALE / d", "(x * SCALE) / d", "(x\n    * SCALE\n)\n    / d", "(x * SCALE).div_euclid(d)",
             "x.saturating_mul(SCALE) / d")),
    Pattern("reverse-scan", re.compile(r"\b(?:rev|rposition|rfind|rfold|next_back)\s*\)*\s*\("), "",
            (".rposition(|x| x < w)", "(Iterator::rposition)\n(iter, f)", ".rev( ).position(f)",
             "(Iterator::rev)\n(items.iter())", "items.iter().rfold(None, pick)")),
)


class Cases:
    """Collects expectations; every case is one named check."""

    def __init__(self) -> None:
        self.count = 0
        self.problems: list[str] = []

    def expect(self, label: str, w: Wrapper, raw: str, violations: bool) -> None:
        self.count += 1
        got = purity_violations(w, production_view(raw))
        if bool(got) != violations:
            self.problems.append(f"{label}: expected {'a violation' if violations else 'no violation'}, got {got}")

    def true(self, label: str, ok: bool) -> None:
        self.count += 1
        if not ok:
            self.problems.append(label)


def delegation_suite(c: Cases, w: Wrapper) -> None:
    """Every way of calling the kernel counts; no way of merely mentioning it does."""
    k, m = w.kernel_crate, w.kernel_module
    clean = {
        "module alias": f"use {k}::{m}::{{self as kernel, Type}};\nfn f() {{ kernel::go(); }}\n",
        "self import": f"use {k}::{m}::{{self, Type}};\nfn f() {{ {m}::go::<u8>(1); }}\n",
        "plain alias": f"use {k}::{m} as kernel;\nfn f() {{ kernel::go(); }}\n",
        "grouped crate import": f"use {k}::{{{m}, other}};\nfn f() {{ {m}::go(); }}\n",
        "function import": f"use {k}::{m}::{{Type, go}};\nfn f() {{ go(1); }}\n",
        "full path": f"fn f() {{ {k}::{m}::go(1); }}\n",
        "cfg(test) items beside a real call": f"#[cfg(test)]\nuse std::fmt;\n#[cfg(test)]\nconst T: u8 = 1;\nuse {k}::{m} as kernel;\nfn f() {{ kernel::go(); }}\n",
        "nested use group": f"use {k}::{{{m}::{{self as kernel, Type}}, other}};\nfn f() {{ kernel::go(); }}\n",
        "nested block comment around code": f"/* a /* b */ c */\nuse {k}::{m} as kernel;\nfn f() {{ kernel::go(); }}\n",
        "call after a URL literal": f'use {k}::{m} as kernel;\nconst U: &str = "https://example.test";\nfn f() {{ kernel::go(); }}\nconst V: &str = "x";\n',
        "leading :: crate path in use": f"use ::{k}::{m} as kernel;\nfn f() {{ kernel::go(); }}\n",
        "nested turbofish call": f"use {k}::{m} as kernel;\nfn f() {{ kernel::go::<Option<u64>>(1); }}\n",
        "struct field initializer call": f"use {k}::{m} as kernel;\nfn f() {{ let _ = S {{ a:kernel::go() }}; }}\n",
        "inline block comment between tokens": f"use/*c*/{k}::{m} as kernel;\nfn f() {{ kernel::go(); }}\n",
        "cfg(any(windows, test)) stays production": f"#[cfg(any(windows, test))]\nfn f() {{ {k}::{m}::go(1); }}\n",
    }
    for label, raw in clean.items():
        c.expect(f"{w.rel}: delegating wrapper ({label}) is clean", w, raw, False)
    bad = {
        "kernel never mentioned": "fn f() { local_copy(); }\n",
        "kernel only imported": f"use {k}::{m}::{{self as kernel, Type}};\nfn f() {{ local_copy(); }}\n",
        "kernel type used, never called": f"use {k}::{m}::{{self as kernel, Type}};\n"
                                          "fn f() { let _ = kernel::Type::A; local_copy(); }\n",
        "kernel function imported, never called": f"use {k}::{m}::{{go}};\nfn f() {{ local_copy(); }}\n",
        "call only in a comment": f"// {k}::{m}::go(1)\nfn f() {{ local_copy(); }}\n",
        "call only in a string": f'const S: &str = "{k}::{m}::go(1)";\nfn f() {{ local_copy(); }}\n',
        "call only under cfg(test)": f"#[cfg(test)]\nmod tests {{ fn t() {{ {k}::{m}::go(1); }} }}\n",
        "kernel function only re-exported": f"pub use {k}::{m}::{{Type, go}};\nfn f() {{ local_copy(); }}\n",
        "call only in a multi-line raw string": f'const S: &str = r#"\n"\n{k}::{m}::go(1)\n"#;\nfn f() {{ local_copy(); }}\n',
        "call only in a multi-line raw C-string": f'const S: &CStr = cr#"\n"\n{k}::{m}::go(1)\n"#;\nfn f() {{ local_copy(); }}\n',
        "call only between URL literals": f'const U: &str = "https://example.test";\nconst S: &str = "a // b {k}::{m}::go(1)";\nfn f() {{ local_copy(); }}\n',
        "call only in a nested block comment": f"/* a /* b */ {k}::{m}::go(1) */\nfn f() {{ local_copy(); }}\n",
        "function imported, same-named fn declared": f"pub use {k}::{m}::go;\nimpl Local {{ pub fn go() {{}} }}\n",
        "function imported, multi-line method call": f"use {k}::{m}::go;\nfn f(x: Foo) {{ x.\n    go(); }}\n",
        "function imported, multi-line qualified call": f"use {k}::{m}::go;\nfn f() {{ other::\n    go(); }}\n",
        "module imported, multi-line qualified call": f"use {k}::{m} as kernel;\nfn f() {{ other::\n    kernel::go(); }}\n",
        "call only in a cfg(test) const": f"#[cfg(test)]\nconst _: (i64, i64) = {k}::{m}::go(0);\nfn f() {{ local_copy(); }}\n",
        "call only in a cfg(test) const after block": f"#[cfg(test)]\nconst _: u128 = {{ 1 }} + {k}::{m}::go(0);\nfn f() {{ local_copy(); }}\n",
        "call only under cfg(any(test, kani))": f"#[cfg(any(test, kani))]\nfn t() {{ {k}::{m}::go(1); }}\nfn f() {{ local_copy(); }}\n",
        "call only under cfg(all(feature, test))": f'#[cfg(all(feature = "x", test))]\nfn t() {{ {k}::{m}::go(1); }}\nfn f() {{ local_copy(); }}\n',
        "call only under cfg( test ) with spaces": f"#[cfg( test )]\nfn t() {{ {k}::{m}::go(1); }}\nfn f() {{ local_copy(); }}\n",
        "import only under cfg(test)": f"#[cfg(test)]\nuse {k}::{m}::{{self as kernel}};\nfn f() {{ kernel::go(); }}\n",
        "other kernel module called": f"fn f() {{ {k}::other_module::go(1); }}\n",
        "other crate with the same module called": f"fn f() {{ not_{k}::{m}::go(1); }}\n",
    }
    for label, raw in bad.items():
        c.expect(f"{w.rel}: {label}", w, raw, True)


def pattern_suite(c: Cases, w: Wrapper) -> None:
    """Each snippet of each forbidden pattern is caught in production and nowhere else."""
    base = f"use {w.kernel_crate}::{w.kernel_module}::{{self as kernel, Type}};\nfn f() {{ kernel::go(); }}\n"
    for p in w.forbidden:
        for literal in p.snippets:
            tag = f"[{p.name}] `{literal.replace(chr(10), '⏎')}`"
            c.true(f"{w.rel}: {tag} does not match its own regex", bool(p.regex.search(literal)))
            c.expect(f"{w.rel}: {tag} in production", w, f"{base}fn g() {{ let _ = {literal}; }}\n", True)
            c.expect(f"{w.rel}: {tag} in cfg(test)", w, f"{base}#[cfg(test)]\nmod tests {{ fn g() {{ let _ = {literal}; }} }}\n", False)
            c.expect(f"{w.rel}: {tag} in a cfg(test) const", w, f"{base}#[cfg(test)]\nconst T: u128 = {literal};\n", False)
            c.expect(f"{w.rel}: {tag} under cfg(any(test, kani))", w,
                     f"{base}#[cfg(any(test, kani))]\nfn t() {{ let _ = {literal}; }}\n", False)
            c.expect(f"{w.rel}: {tag} in a comment", w, f"{base}/* {literal} */\n", False)
            c.expect(f"{w.rel}: {tag} in a line comment", w, base + "".join(f"// {ln}\n" for ln in literal.split("\n")), False)
            c.expect(f"{w.rel}: {tag} in a nested block comment", w, f"{base}/* a /* b */ {literal} */\n", False)
            c.expect(f"{w.rel}: {tag} in a string", w, f'{base}const S: &str = "{literal}";\n', False)
            c.expect(f"{w.rel}: {tag} between URL literals", w,
                     f'{base}const U: &str = "https://example.test";\nfn g() {{ let _ = {literal}; }}\nconst V: &str = "x";\n', True)
            c.expect(f"{w.rel}: {tag} in a multi-line raw string", w, f'{base}const S: &str = r#"\n" {literal}\n"#;\n', False)
            c.expect(f"{w.rel}: {tag} in a multi-line raw C-string", w, f'{base}const S: &CStr = cr#"\n" {literal}\n"#;\n', False)
            c.expect(f"{w.rel}: {tag} under cfg(any(windows, test)) stays production", w,
                     f"{base}#[cfg(any(windows, test))]\nfn g() {{ let _ = {literal}; }}\n", True)
            for name in w.exempt_functions:
                c.expect(f"{w.rel}: {tag} inside exempt `{name}`", w, f"{base}fn {name}() {{ let _ = {literal}; }}\n", False)
    for literal in w.allowed_snippets:
        c.expect(f"{w.rel}: allowed `{literal.replace(chr(10), '⏎')}` stays legal", w,
                 f"{base}fn g() {{ let _ = {literal}; }}\n", False)


def real_wrapper_suite(c: Cases, w: Wrapper, raw: str) -> None:
    """The real wrapper passes today, fails once delegated logic comes back, fails once any required
    kernel call is removed, and fails once every kernel call is replaced by a local stand-in."""
    c.expect(f"{w.rel}: real wrapper", w, raw, False)
    prod = production_view(raw)
    c.true(f"{w.rel}: a required entry does not delegate: {entry_violations(w, prod)}", not entry_violations(w, prod))
    for p in w.forbidden:
        for literal in p.snippets:
            c.expect(f"{w.rel}: real wrapper + injected [{p.name}] `{literal.replace(chr(10), '⏎')}`", w,
                     raw + f"\nfn injected() {{ let _ = {literal}; }}\n", True)
    for wrapper, entry in w.required_entries:
        span = function_span(prod, wrapper)
        c.true(f"{w.rel}: required wrapper function `{wrapper}` not found", span is not None)
        if span:
            lo, hi = span
            changed = prod[:lo] + re.sub(rf"\b{entry}\b", "local_copy", prod[lo:hi]) + prod[hi:]
            c.true(f"{w.rel}: removing just {wrapper}'s call to {entry} went unnoticed", bool(entry_violations(w, changed)))
    modules, functions = kernel_bindings(prod, w.kernel_crate, w.kernel_module)
    stripped = prod
    for name in sorted(modules | functions):
        stripped = re.sub(rf"(?<![\w:.]){name}(\s*::\s*[a-z_]\w*)?(\s*(?:::\s*<[^>]*>\s*)?\()", r"local_copy\2", stripped)
    stripped = re.sub(rf"\b{w.kernel_crate}\s*::\s*{w.kernel_module}\s*::\s*[a-z_]\w*", "local_copy", stripped)
    c.true(f"{w.rel}: real wrapper with every kernel call replaced still passes", bool(purity_violations(w, stripped)))


def engine_suite(c: Cases) -> None:
    """Project-independent proof of the engine on a synthetic wrapper."""
    w = Wrapper("demo/src/wrapper.rs", ENGINE_CRATE, ENGINE_MODULE, ENGINE_PATTERNS,
                required_entries=(("decide", "decide"),), exempt_functions=("legacy_reference",),
                allowed_snippets=("x * SCALE", "items.iter().position(f)", "self.reverse_index", "revision(1)"))
    delegation_suite(c, w)
    pattern_suite(c, w)
    k, m = ENGINE_CRATE, ENGINE_MODULE
    for body, expected in [
        (f"use {k}::{m} as c; c::\ndecide(args)", True),
        (f"use {k}::{m}::{{decide as choose}}; choose(args)", True),
        (f"use {k}::{m}::{{refuse as choose}}; choose(args)", False),
        (f"use {k}::{m}::decide; other::\ndecide(args)", False),
        (f"consume({k}::{m}::decide)(args)", False),
    ]:
        c.true(f"named kernel call resolved incorrectly: {body}",
               delegates_to_kernel(body, k, m, entry="decide") == expected)
    good = (f"use {k}::{m};\n/// Adapter.\npub fn decide(x: u64) -> u64 {{\n    {m}::decide(x)\n}}\n"
            f"pub fn other() -> u64 {{\n    {m}::refuse(1)\n}}\n"
            "#[cfg(test)]\nmod tests {\n    fn oracle(x: u64) -> u64 { x * SCALE / 3 }\n}\n")
    real_wrapper_suite(c, w, good)
    c.true("a required entry served only by another function went unnoticed",
           bool(entry_violations(w, production_view(good.replace(f"{m}::decide(x)", "local(x)")))))
    c.true("a kernel call inside an exempt function no longer counts as delegation",
           bool(purity_violations(w, production_view(f"fn legacy_reference() {{ {k}::{m}::go(1); }}\n"))) is False)
    # Nested #[cfg(test)] must never swallow following siblings or cross an enclosing delimiter.
    nested_base = f"use {k}::{m} as kernel;\nfn f() {{ kernel::go(); }}\n"
    for label, snippet in {
        "struct field without comma": "struct S { #[cfg(test)] tag: u64 }\nfn g() -> u64 { x * SCALE / d }\n",
        "struct field with comma": "struct S { #[cfg(test)] tag: u64, x: u64 }\nfn g() -> u64 { x * SCALE / d }\n",
        "match arm": "fn g(x: u64) -> u64 { match x { #[cfg(test)] 0 => 1, _ => x * SCALE / d } }\n",
        "match arm block": "fn g(x: u64) -> u64 { match x { #[cfg(test)] 0 => { 1 } _ => x * SCALE / d } }\n",
        "array element": "fn g(x: u64) -> u64 { let a = [#[cfg(test)] 1u64, x * SCALE / d]; a[0] }\n",
        "let statement": "fn g(x: u64) -> u64 { #[cfg(test)] let _t = 1; x * SCALE / d }\n",
    }.items():
        c.expect(f"{w.rel}: nested cfg(test) ({label}) must not swallow production code", w, nested_base + snippet, True)
    c.expect(
        f"{w.rel}: nested cfg(test) field stays ignored when production code is clean",
        w,
        nested_base + "struct S { #[cfg(test)] tag: u64, pub x: u64 }\nfn g(x: u64) -> u64 { #[cfg(test)] let _ = x * SCALE / d; x }\n",
        False,
    )
    # Config validation: every forbidden pattern needs a snippet; bad regexes and typos fail loudly.
    base_cfg = {"kernel_crate": "k", "patterns": {"p": {"regex": "x", "snippets": ["x"]}},
                "wrappers": {"a/src/w.rs": {"kernel_module": "m", "forbidden_patterns": ["p"]}}}
    c.true("a valid config is rejected", _config_ok(base_cfg))
    for label, mutate in [
        ("untested pattern", lambda d: d["patterns"]["p"].pop("snippets")),
        ("invalid regex", lambda d: d["patterns"]["p"].update(regex="(")),
        ("unknown pattern", lambda d: d["wrappers"]["a/src/w.rs"].update(forbidden_patterns=["q"])),
        ("typo in a key", lambda d: d["wrappers"]["a/src/w.rs"].update(forbiden_patterns=["p"])),
        ("missing kernel crate", lambda d: d.pop("kernel_crate")),
        ("bad module name", lambda d: d["wrappers"]["a/src/w.rs"].update(kernel_module="a::b")),
        ("escaping path", lambda d: d["wrappers"].update({"../w.rs": d["wrappers"].pop("a/src/w.rs")})),
        ("bad required entry", lambda d: d["wrappers"]["a/src/w.rs"].update(required_entries=[["f"]])),
        ("snippets for an unforbidden pattern", lambda d: d["wrappers"]["a/src/w.rs"].update(self_test_snippets={"q": ["x"]})),
        ("no wrappers", lambda d: d.update(wrappers={})),
    ]:
        doc = json.loads(json.dumps(base_cfg))
        mutate(doc)
        c.true(f"config with {label} was accepted", not _config_ok(doc))
    doc = json.loads(json.dumps(base_cfg))
    doc["patterns"]["p"]["snippets"] = []
    doc["wrappers"]["a/src/w.rs"]["self_test_snippets"] = {"p": ["x"]}
    c.true("wrapper-level self_test_snippets are not accepted as the pattern's snippets", _config_ok(doc))
    c.true("hyphenated crate names are not normalised",
           parse_guard_config({**base_cfg, "kernel_crate": "my-kernel"}, None, Path(".")).wrappers[0].kernel_crate == "my_kernel")


def _config_ok(doc: dict) -> bool:
    try:
        parse_guard_config(doc, None, Path("."))
    except ConfigError:
        return False
    return True


def project_suite(c: Cases, cfg: GuardConfig) -> None:
    for w in cfg.wrappers:
        delegation_suite(c, w)
        pattern_suite(c, w)
        path = cfg.root / w.rel
        if not path.is_file():
            c.true(f"{w.rel}: wrapper file is missing", False)
            continue
        real_wrapper_suite(c, w, path.read_text(encoding="utf-8"))


def self_test(cfg: GuardConfig | None) -> int:
    """Needs no cargo and never writes to the working tree."""
    engine = Cases()
    engine_suite(engine)
    project = Cases()
    if cfg is not None:
        project_suite(project, cfg)
    problems = engine.problems + project.problems
    for p in problems:
        print(f"pdd-s2c-guard self-test: {p}", file=sys.stderr)
    if problems:
        print(f"pdd-s2c-guard self-test: FAILED ({len(problems)} of {engine.count + project.count} case(s))", file=sys.stderr)
        return 1
    if cfg is None:
        scope = "no project config found; engine only"
    else:
        patterns = len({p.name for w in cfg.wrappers for p in w.forbidden})
        snippets = sum(len(p.snippets) for w in cfg.wrappers for p in w.forbidden)
        entries = sum(len(w.required_entries) for w in cfg.wrappers)
        scope = (f"project {project.count} cases over {len(cfg.wrappers)} wrapper(s), {patterns} forbidden pattern(s), "
                 f"{snippets} snippet(s), {entries} required entr{'y' if entries == 1 else 'ies'}")
    print(f"pdd-s2c-guard self-test: OK ({engine.count + project.count} cases: engine {engine.count}; {scope})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="check the configured wrappers (the default)")
    mode.add_argument("--self-test", action="store_true", help="prove the engine and the project config")
    ap.add_argument("--config", type=Path, help="s2c config, or a pdd-kit config with `s2c_config`")
    ap.add_argument("--root", type=Path, help="project root (default: the config's `root`, else the current directory)")
    args = ap.parse_args()
    cwd = Path.cwd()
    try:
        if args.self_test:
            cfg: GuardConfig | None = None
            if locate_config(args.config, args.root or cwd) is not None:
                cfg = load_guard_config(args.config, cwd, args.root)
            elif BUNDLED_EXAMPLE_CONFIG.is_file():
                cfg = load_guard_config(BUNDLED_EXAMPLE_CONFIG, cwd)
            return self_test(cfg)
        cfg = load_guard_config(args.config, cwd, args.root)
    except ConfigError as exc:
        print(f"pdd-s2c-guard: FAIL [config] {exc}", file=sys.stderr)
        return 2
    violations = check(cfg)
    for v in violations:
        print(f"pdd-s2c-guard: {v}", file=sys.stderr)
    if violations:
        print(f"pdd-s2c-guard: FAILED ({len(violations)} violation(s))", file=sys.stderr)
        return 1
    patterns = len({p.name for w in cfg.wrappers for p in w.forbidden})
    entries = sum(len(w.required_entries) for w in cfg.wrappers)
    print(f"pdd-s2c-guard: OK ({len(cfg.wrappers)} wrapper(s), {patterns} forbidden pattern(s), "
          f"{entries} required entr{'y' if entries == 1 else 'ies'}; 0 violations)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
