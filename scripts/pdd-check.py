#!/usr/bin/env python3
"""pdd-check: Verus verification rail with a mechanical anti-cheat gate (pdd-kit).

Pure Python 3.10+ stdlib. Every repository-specific path comes from a JSON config
(`--config`, default `pdd-kit.json` or `docs/pdd/pdd-kit.json` under the current directory);
the pinned Verus toolchain comes from `verus-toolchain.json` next to this script unless the
config names another one. Gates:

  1. manifest lockstep  `vstd = "=X"` in the kernel crate == toolchain manifest == Cargo.lock
                        (and, with --verify, `verus --version` == manifest)
  2. static anti-cheat  token-aware scan of the kernel crate for everything `verus --no-cheating`
                        does NOT block (see `scan_sources`)
  3. verification       `verus --edition=2024 --crate-type=lib --no-cheating --output-json`,
                        optionally repeated under a range of Z3 seeds and a resource limit
  4. mutation runner    check the entire mutated crate with --no-cheating; when a witness is
                        declared, require that exact function to fail. Resource exhaustion is
                        inconclusive. --sweep discovers additional operator mutations.
  5. receipt            Markdown summary of the run (--receipt)

Gates 1 (static part) and 2 always run and need no Verus binary. `--self-test` proves that every
anti-cheat rule catches its bypass, that comments and strings never cause false positives, and
that the mutation verdicts are classified correctly.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
CONFIG_CANDIDATES = ("pdd-kit.json", "docs/pdd/pdd-kit.json")
# The kit's own reference example; `--self-test` checks it when no project config is found.
BUNDLED_EXAMPLE_CONFIG = SCRIPT_DIR.parent / "examples" / "quota-guard" / "docs" / "pdd" / "pdd-kit.json"
VERUS_BIN_ENV = "PDD_VERUS_BIN"
VERUS_ARGS = ["--edition=2024", "--crate-type=lib", "--no-cheating", "--output-json"]
RLIMIT_MARK = "resource limit (rlimit) exceeded"
VERUS_TIMEOUT_S = 300
MUTANT_KINDS = ("exec", "contract", "overclaim")


# --------------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------------


class ConfigError(ValueError):
    """The kit config is missing, malformed or names a key the kit does not know."""


@dataclasses.dataclass(frozen=True)
class Config:
    root: Path
    crate_dir: Path
    lockfile: Path
    toolchain: Path
    mutants_dir: Path
    intent_glob: str
    tcb_doc: str
    installer: Path
    min_verified: int
    name: str
    path: Path | None = None

    @property
    def src_dir(self) -> Path:
        return self.crate_dir / "src"

    @property
    def lib_rs(self) -> Path:
        return self.src_dir / "lib.rs"


REQUIRED_KEYS = ("crate_dir", "lockfile", "mutants_dir", "intent_glob", "tcb_doc", "min_verified")
OPTIONAL_KEYS = ("root", "toolchain", "installer", "name", "s2c_config")


def find_config(start: Path) -> Path | None:
    """`pdd-kit.json` or `docs/pdd/pdd-kit.json` under `start`, if either exists."""
    for rel in CONFIG_CANDIDATES:
        if (start / rel).is_file():
            return start / rel
    return None


def parse_config(raw: object, config_path: Path | None, cwd: Path, root_override: Path | None = None) -> Config:
    """Builds a Config from the parsed JSON. Paths are relative to the project root, which is
    `root_override` (`--root`), else the config's `root` key resolved against the config file's
    directory, else `cwd`. `toolchain` and `installer` default to the files next to this script.
    Keys starting with `_` are comments; any other unknown key is an error (catches typos)."""
    where = str(config_path) if config_path else "<config>"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: expected a JSON object")
    unknown = sorted(k for k in raw if not k.startswith("_") and k not in REQUIRED_KEYS + OPTIONAL_KEYS)
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {unknown}")
    missing = [k for k in REQUIRED_KEYS if k not in raw]
    if missing:
        raise ConfigError(f"{where}: missing key(s) {missing}")
    for k in (*REQUIRED_KEYS, *OPTIONAL_KEYS):
        if k in raw and k != "min_verified" and (not isinstance(raw[k], str) or not raw[k]):
            raise ConfigError(f"{where}: `{k}` must be a non-empty string")
    if not isinstance(raw["min_verified"], int) or isinstance(raw["min_verified"], bool) or raw["min_verified"] < 1:
        raise ConfigError(f"{where}: `min_verified` must be a positive integer")
    if root_override is not None:
        root = root_override
    elif "root" in raw:
        root = ((config_path.parent if config_path else cwd) / raw["root"])
    else:
        root = cwd
    root = root.resolve()
    crate_dir = root / raw["crate_dir"]
    return Config(
        root=root,
        crate_dir=crate_dir,
        lockfile=root / raw["lockfile"],
        toolchain=root / raw["toolchain"] if "toolchain" in raw else SCRIPT_DIR / "verus-toolchain.json",
        mutants_dir=root / raw["mutants_dir"],
        intent_glob=raw["intent_glob"],
        tcb_doc=raw["tcb_doc"],
        installer=root / raw["installer"] if "installer" in raw else SCRIPT_DIR / "pdd-install-verus.sh",
        min_verified=raw["min_verified"],
        name=raw.get("name") or crate_dir.name,
        path=config_path,
    )


def load_config(config: Path | None, cwd: Path, root_override: Path | None = None) -> Config:
    path = config or find_config(root_override or cwd)
    if path is None:
        raise ConfigError(f"no kit config: pass --config or create one of {list(CONFIG_CANDIDATES)} "
                          f"under {root_override or cwd}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    except ValueError as exc:
        raise ConfigError(f"{path}: invalid JSON: {exc}") from exc
    return parse_config(raw, path.resolve(), cwd, root_override)


# --------------------------------------------------------------------------------------------
# Rust lexer: comments and string/char literals never reach the rules
# --------------------------------------------------------------------------------------------


class LexError(ValueError):
    """The source is not lexable Rust (unterminated comment or string)."""


@dataclasses.dataclass(frozen=True)
class Tok:
    kind: str  # ident | lifetime | num | str | char | punct
    text: str
    line: int
    start: int = 0  # character offset in the original source


_RAW_STR = re.compile(r'(?:br|cr|r)(#*)"')
_IDENT = re.compile(r"[^\W\d]\w*")
_NUM = re.compile(r"\d\w*")


def tokenize(src: str) -> list[Tok]:
    """Splits Rust source into tokens. Comments (nested block comments included) are dropped and
    string/char literal contents are replaced by an empty literal, so neither can hide or fake a
    match. Whitespace between tokens is irrelevant, so `verifier :: external` equals
    `verifier::external`."""
    toks: list[Tok] = []
    i, n, line = 0, len(src), 1
    while i < n:
        start = i
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif src.startswith("//", i):
            end = src.find("\n", i)
            i = n if end < 0 else end
        elif src.startswith("/*", i):
            depth, i = 1, i + 2
            while depth:
                if i >= n:
                    raise LexError(f"unterminated block comment (line {line})")
                if src.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif src.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    line += src[i] == "\n"
                    i += 1
        elif m := _RAW_STR.match(src, i):
            close = '"' + m.group(1)
            end = src.find(close, m.end())
            if end < 0:
                raise LexError(f"unterminated raw string (line {line})")
            toks.append(Tok("str", '""', line, start))
            line += src.count("\n", i, end)
            i = end + len(close)
        elif c == '"' or (c in "bc" and src.startswith('"', i + 1)):
            start_line = line
            i += 1 if c == '"' else 2
            while True:
                if i >= n:
                    raise LexError(f"unterminated string (line {start_line})")
                if src[i] == "\\":
                    line += src[i + 1 : i + 2] == "\n"
                    i += 2
                elif src[i] == '"':
                    i += 1
                    break
                else:
                    line += src[i] == "\n"
                    i += 1
            toks.append(Tok("str", '""', start_line, start))
        elif c == "'" or (c == "b" and src.startswith("'", i + 1)):
            q = i if c == "'" else i + 1
            if src.startswith("\\", q + 1):
                end = src.find("'", q + 3)
                if end < 0:
                    raise LexError(f"unterminated char literal (line {line})")
                toks.append(Tok("char", "''", line, start))
                i = end + 1
            elif src.startswith("'", q + 2) and not src.startswith("'", q + 1):
                toks.append(Tok("char", "''", line, start))
                i = q + 3
            elif m := _IDENT.match(src, q + 1):
                toks.append(Tok("lifetime", "'" + m.group(), line, start))
                i = m.end()
            else:
                toks.append(Tok("punct", "'", line, start))
                i = q + 1
        elif src.startswith("r#", i) and _IDENT.match(src, i + 2):
            m = _IDENT.match(src, i + 2)
            assert m is not None
            toks.append(Tok("ident", "r#" + m.group(), line, start))
            i = m.end()
        elif m := _IDENT.match(src, i):
            toks.append(Tok("ident", m.group(), line, start))
            i = m.end()
        elif m := _NUM.match(src, i):
            toks.append(Tok("num", m.group(), line, start))
            i = m.end()
        elif src.startswith("::", i):
            toks.append(Tok("punct", "::", line, start))
            i += 2
        else:
            toks.append(Tok("punct", c, line, start))
            i += 1
    return toks


_OPEN = {"(": ")", "[": "]", "{": "}"}
_CLOSE = {")", "]", "}"}


def match_close(toks: list[Tok], i: int, hi: int | None = None) -> int:
    """Index of the bracket closing the one at `i` within `toks[:hi]` (or `hi - 1` if unbalanced)."""
    limit = len(toks) if hi is None else hi
    depth = 0
    for j in range(i, limit):
        if toks[j].kind == "punct":
            if toks[j].text in _OPEN:
                depth += 1
            elif toks[j].text in _CLOSE:
                depth -= 1
                if depth == 0:
                    return j
    return max(i, limit - 1)


def item_end(toks: list[Tok], i: int, hi: int | None = None) -> int:
    """Index just past the item starting at `i` within `toks[:hi]`: the first `;` or balanced
    `{...}` at depth 0. Never walks past an enclosing closing delimiter."""
    limit = len(toks) if hi is None else hi
    depth = 0
    for j in range(i, limit):
        t = toks[j]
        if t.kind != "punct":
            continue
        if t.text == "{" and depth == 0:
            end = match_close(toks, j, limit)
            return end + 2 if end + 1 < limit and toks[end + 1].text == ";" else end + 1
        if t.text in "([{":
            depth += 1
        elif t.text in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif t.text == ";" and depth == 0:
            return j + 1
    return limit


def attr_span(toks: list[Tok], i: int, hi: int | None = None) -> tuple[int, int, bool] | None:
    """If an attribute starts at `i` within `toks[:hi]`, returns (index of `[`, index of `]`, is_inner)."""
    limit = len(toks) if hi is None else hi
    if i >= limit or toks[i].text != "#":
        return None
    j = i + 1
    inner = j < limit and toks[j].text == "!"
    if inner:
        j += 1
    if j < limit and toks[j].text == "[":
        return j, match_close(toks, j, limit), inner
    return None


def texts(toks: list[Tok]) -> list[str]:
    return [t.text for t in toks]


def norm_ident(tok: Tok) -> str:
    """Identifier text with any leading `r#` raw-identifier prefix stripped."""
    if tok.kind == "ident" and tok.text.startswith("r#"):
        return tok.text[2:]
    return tok.text


def norm_texts(toks: list[Tok]) -> list[str]:
    return [norm_ident(t) for t in toks]


# --------------------------------------------------------------------------------------------
# Static anti-cheat gate
# --------------------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Violation:
    rule: str
    file: str
    line: int
    message: str

    def __str__(self) -> str:
        return f"{self.file}:{self.line}: [{self.rule}] {self.message}"


# Identifiers that disable or fake verification wherever they appear in non-test code.
BANNED_IDENTS = {
    "admit": "admit() proves anything",
    "assume": "assume() adds an unchecked fact",
    "assume_": "builtin assume_() adds an unchecked fact",
    "assume_specification": "assume_specification trusts an external signature",
    "inline_air_stmt": "inline_air_stmt injects raw AIR",
    "external_body": "external_body skips the function body",
    "external_fn_specification": "external_fn_specification trusts an external function",
    "external_type_specification": "external_type_specification trusts an external type",
    "external_trait_specification": "external_trait_specification trusts an external trait",
    "external_trait_extension": "external_trait_extension extends an external trait without full verification",
    "verifier_skip": "verifier_skip skips verification",
    "exec_allows_no_decreases_clause": "exec_allows_no_decreases_clause allows non-terminating loops",
    "unsafe": "unsafe is forbidden in verified kernels",
}
# `external` alone is a common word; it is only a bypass as a verifier attribute.
VERIFIER_ATTR_BANNED = {"external"}
VERUS_CFG_IDENT = re.compile(r"verus_keep_ghost\w*|verus_only")
INCLUDE_MACROS = {"include", "include_str", "include_bytes"}
ALLOWED_LINT_ATTRS = {"deny", "forbid", "warn"}

_CFG_TEST_BODY = ["cfg", "(", "test", ")"]


def _skip_vis(toks: list[Tok], k: int, hi: int) -> int:
    if k < hi and toks[k].text == "pub":
        k += 1
        if k < hi and toks[k].text == "(":
            k = match_close(toks, k, hi) + 1
    return k


def _strip_module_items(
    toks: list[Tok],
    lo: int,
    hi: int,
    mod_prefix: tuple[str, ...],
    out: list[Tok],
    prod_mods: list[tuple[tuple[str, ...], str]],
    test_mods: list[tuple[tuple[str, ...], str]],
) -> None:
    """Strips items gated by exact `#[cfg(test)]` ONLY at module-item level (never inside
    `verus! { ... }` or expressions/structs/match arms), and records external `mod name;`
    declarations with their exact inline module path."""
    i = lo
    while i < hi:
        span = attr_span(toks, i, hi)
        if span and span[2]:
            # Inner attribute belongs to the enclosing module; keep verbatim.
            out.extend(toks[i : span[1] + 1])
            i = span[1] + 1
            continue
        attrs: list[tuple[int, int]] = []
        j = i
        while (aspan := attr_span(toks, j, hi)) is not None and not aspan[2]:
            attrs.append((aspan[0], aspan[1]))
            j = aspan[1] + 1
        if j >= hi:
            out.extend(toks[i:hi])
            break
        end = item_end(toks, j, hi)
        if end <= i:
            out.append(toks[i])
            i += 1
            continue
        is_cfg_test = any(texts(toks[lb + 1 : rb]) == _CFG_TEST_BODY for lb, rb in attrs)
        k = _skip_vis(toks, j, end)
        is_ext_mod = k + 2 < end and toks[k].text == "mod" and toks[k + 1].kind == "ident" and toks[k + 2].text == ";"
        is_inline_mod = k + 2 < end and toks[k].text == "mod" and toks[k + 1].kind == "ident" and toks[k + 2].text == "{"
        if is_cfg_test:
            if is_ext_mod:
                test_mods.append((mod_prefix, norm_ident(toks[k + 1])))
            i = end
            continue
        if is_inline_mod:
            body_end = match_close(toks, k + 2, hi)
            out.extend(toks[i : k + 3])
            _strip_module_items(
                toks,
                k + 3,
                body_end,
                mod_prefix + (norm_ident(toks[k + 1]),),
                out,
                prod_mods,
                test_mods,
            )
            out.extend(toks[body_end:end])
            i = end
            continue
        if is_ext_mod:
            prod_mods.append((mod_prefix, norm_ident(toks[k + 1])))
        out.extend(toks[i:end])
        i = end


def strip_test_items(
    toks: list[Tok],
) -> tuple[list[Tok], list[tuple[tuple[str, ...], str]], list[tuple[tuple[str, ...], str]]]:
    """Removes module-level items gated by exact `#[cfg(test)]`. Returns
    `(stripped_tokens, prod_mods, test_mods)` where each mod entry is `(inline_mod_prefix, name)`."""
    out: list[Tok] = []
    prod_mods: list[tuple[tuple[str, ...], str]] = []
    test_mods: list[tuple[tuple[str, ...], str]] = []
    _strip_module_items(toks, 0, len(toks), (), out, prod_mods, test_mods)
    return out, prod_mods, test_mods


def _scan_items(toks: list[Tok], lo: int, hi: int, file: str, out: list[Violation]) -> None:
    """Top-level structure: only attributes, `use`, `mod`, and `verus! { ... }` may appear
    outside the verus! macro."""
    i = lo
    while i < hi:
        span = attr_span(toks, i, hi)
        if span:
            i = span[1] + 1
            continue
        k = _skip_vis(toks, i, hi)
        kw = toks[k].text if k < hi else ""
        if kw == "use":
            depth = 0
            while k < hi and not (toks[k].text == ";" and depth == 0):
                depth += toks[k].text in "([{" and toks[k].kind == "punct"
                depth -= toks[k].text in ")]}" and toks[k].kind == "punct"
                k += 1
            i = k + 1
        elif kw == "mod" and k + 2 < hi and toks[k + 2].text == ";":
            i = k + 3
        elif kw == "mod" and k + 2 < hi and toks[k + 2].text == "{":
            end = match_close(toks, k + 2, hi)
            _scan_items(toks, k + 3, end, file, out)
            i = end + 1
        elif kw == "verus" and k + 2 < hi and toks[k + 1].text == "!" and toks[k + 2].text == "{":
            i = match_close(toks, k + 2, hi) + 1
            if i < hi and toks[i].text == ";":
                i += 1
        else:
            what = kw if kw else toks[i].text
            if kw == "impl" or kw in {"fn", "struct", "enum", "trait", "const", "static", "type", "union", "macro_rules", "extern"}:
                what = kw
            out.append(Violation("AC-OUTSIDE", file, toks[i].line,
                                 f"`{what}` item outside verus! {{ ... }}: Verus does not verify it"))
            nxt = item_end(toks, i, hi)
            i = nxt if nxt > i else i + 1


def _is_allowed_not_test_lint_cfg_attr(body_toks: list[Tok]) -> bool:
    """True iff `body_toks` is strictly `cfg_attr(not(test), deny|forbid|warn(<lints>))`
    with no extra comma-separated attributes."""
    raw = texts(body_toks)
    if len(raw) < 11:
        return False
    if raw[:7] != ["cfg_attr", "(", "not", "(", "test", ")", ","]:
        return False
    if raw[7] not in ALLOWED_LINT_ATTRS or raw[8] != "(" or raw[-1] != ")":
        return False
    if match_close(body_toks, 8, len(body_toks)) != len(body_toks) - 2:
        return False
    inner = body_toks[9:-2]
    return bool(inner) and all(
        (t.kind == "ident" and not t.text.startswith("r#")) or t.text in {"::", ","}
        for t in inner
    )


def _scan_cfg(toks: list[Tok], file: str, out: list[Violation]) -> None:
    """Only an exact allowlist of `cfg` / `cfg_attr` attributes may appear in non-test kernel code:
      - `#[cfg(not(verus_keep_ghost))] use vstd::prelude::verus;`
      - `#[cfg(verus_keep_ghost)] use vstd::prelude::*;`
      - `#![cfg_attr(verus_keep_ghost, allow(missing_docs))]`
      - `#![cfg_attr(not(test), deny|forbid|warn(...))]`
    Any other `cfg(...)`, `cfg_attr(...)`, `cfg!(...)`, or `verus_keep_ghost` / `verus_only`
    could cause Cargo (debug/release/OS/feature) and Verus to compile different code."""
    allowed: set[int] = set()
    i = 0
    while i < len(toks):
        span = attr_span(toks, i)
        if span:
            body_toks = toks[span[0] + 1 : span[1]]
            raw_body = texts(body_toks)
            norm_body = norm_texts(body_toks)
            nxt = texts(toks[span[1] + 1 : span[1] + 8])
            if (
                not span[2]
                and raw_body == ["cfg", "(", "not", "(", "verus_keep_ghost", ")", ")"]
                and nxt == ["use", "vstd", "::", "prelude", "::", "verus", ";"]
            ):
                allowed.update(range(i, span[1] + 1))
            elif (
                not span[2]
                and raw_body == ["cfg", "(", "verus_keep_ghost", ")"]
                and nxt == ["use", "vstd", "::", "prelude", "::", "*", ";"]
            ):
                allowed.update(range(i, span[1] + 1))
            elif span[2] and raw_body == ["cfg_attr", "(", "verus_keep_ghost", ",", "allow", "(", "missing_docs", ")", ")"]:
                allowed.update(range(i, span[1] + 1))
            elif span[2] and _is_allowed_not_test_lint_cfg_attr(body_toks):
                allowed.update(range(i, span[1] + 1))
            else:
                for b in body_toks:
                    bn = norm_ident(b)
                    if b.kind == "ident" and bn in {"cfg", "cfg_attr"}:
                        out.append(Violation(
                            "AC-CFG",
                            file,
                            b.line,
                            f"`{b.text}` attribute is not in the verified-kernel allowlist: "
                            "Cargo and Verus must compile identical code",
                        ))
                        break
            i = span[1] + 1
        else:
            i += 1
    for j, t in enumerate(toks):
        if j in allowed or t.kind != "ident":
            continue
        tn = norm_ident(t)
        if VERUS_CFG_IDENT.fullmatch(tn):
            out.append(Violation(
                "AC-CFG",
                file,
                t.line,
                f"`{t.text}` outside an allowlisted `use vstd::prelude` import or `missing_docs` cfg_attr: "
                "Cargo and Verus would compile different code",
            ))
        elif tn == "cfg" and j + 1 < len(toks) and toks[j + 1].text == "!":
            out.append(Violation(
                "AC-CFG",
                file,
                t.line,
                f"`{t.text}!` conditional compilation macro is forbidden in verified kernels",
            ))


def _scan_idents(toks: list[Tok], file: str, out: list[Violation]) -> None:
    for j, t in enumerate(toks):
        if t.kind != "ident":
            continue
        tn = norm_ident(t)
        if tn in BANNED_IDENTS:
            rule = "AC-UNSAFE" if tn == "unsafe" else "AC-CHEAT"
            out.append(Violation(rule, file, t.line, f"`{t.text}`: {BANNED_IDENTS[tn]}"))
        if tn == "macro_rules" and j + 1 < len(toks) and toks[j + 1].text == "!":
            out.append(Violation(
                "AC-CHEAT",
                file,
                t.line,
                "`macro_rules!` expands after `verus!` so generated items are not verified",
            ))
        if tn == "axiom" and j + 1 < len(toks) and toks[j + 1].text == "fn":
            out.append(Violation("AC-CHEAT", file, t.line, "`axiom fn` introduces an unproved assumption"))
        if tn in INCLUDE_MACROS and j + 1 < len(toks) and toks[j + 1].text == "!":
            out.append(Violation("AC-PATH", file, t.line, f"`{t.text}!` can include unscanned files"))
        if t.text == "use":
            depth = 0
            k = j + 1
            while k < len(toks) and not (toks[k].text == ";" and depth == 0):
                tk = toks[k]
                if tk.kind == "punct":
                    if tk.text in "([{":
                        depth += 1
                    elif tk.text in ")]}":
                        if depth == 0:
                            break
                        depth -= 1
                elif tk.kind == "ident":
                    tkn = norm_ident(tk)
                    if tkn in INCLUDE_MACROS:
                        out.append(Violation("AC-PATH", file, tk.line, f"importing `{tk.text}` can include unscanned files"))
                    elif tk.text == "as" and k + 1 < len(toks) and norm_ident(toks[k + 1]) == "verus":
                        out.append(Violation(
                            "AC-OUTSIDE",
                            file,
                            toks[k + 1].line,
                            "aliasing an item as `verus` can shadow `vstd::prelude::verus!`",
                        ))
                k += 1
    for j, t in enumerate(toks):
        span = attr_span(toks, j)
        if not span:
            continue
        body = toks[span[0] + 1 : span[1]]
        names = norm_texts(body)
        if "verifier" in names:
            for b in body:
                if b.kind == "ident" and norm_ident(b) in VERIFIER_ATTR_BANNED:
                    out.append(Violation("AC-EXTERNAL", file, b.line,
                                         f"`verifier::{b.text}` silently skips verification of the item"))
        if "verus" in names and "internal" in names:
            out.append(Violation("AC-CHEAT", file, t.line, "`verus::internal` attributes bypass verification"))
        if any(names[k] == "path" and names[k + 1] == "=" for k in range(len(names) - 1)):
            out.append(Violation("AC-PATH", file, t.line, "`path = ...` attribute can include unscanned files"))


def _has_root_inner_attr(toks: list[Tok], want: list[str]) -> bool:
    """True iff the top-level inner attributes of a file contain exact `want`."""
    i = 0
    while i < len(toks):
        span = attr_span(toks, i)
        if span and span[2]:
            if texts(toks[span[0] + 1 : span[1]]) == want:
                return True
            i = span[1] + 1
            continue
        break
    return False


def has_forbid_unsafe(toks: list[Tok]) -> bool:
    return _has_root_inner_attr(toks, ["forbid", "(", "unsafe_code", ")"])


def _scan_file_detail(
    file: str,
    src: str,
    is_root: bool,
) -> tuple[list[Violation], list[tuple[tuple[str, ...], str]], list[tuple[tuple[str, ...], str]]]:
    toks = tokenize(src)
    stripped, prod_mods, test_mods = strip_test_items(toks)
    out: list[Violation] = []
    if not is_root and _has_root_inner_attr(toks, _CFG_TEST_BODY):
        return out, [], test_mods + prod_mods  # non-root module is wholly test-only
    if is_root and not has_forbid_unsafe(stripped):
        out.append(Violation("AC-UNSAFE", file, 1, "crate root lacks `#![forbid(unsafe_code)]`"))
    _scan_idents(stripped, file, out)
    _scan_cfg(stripped, file, out)
    _scan_items(stripped, 0, len(stripped), file, out)
    return out, prod_mods, test_mods


def scan_file(file: str, src: str, is_root: bool) -> tuple[list[Violation], list[str]]:
    out, _, test_mods = _scan_file_detail(file, src, is_root)
    return out, [name for _, name in test_mods]


def _mod_candidates(rel: str, mod_prefix: tuple[str, ...], name: str) -> tuple[str, str]:
    parent = Path(rel).parent
    stem = Path(rel).stem
    base = parent if stem in {"lib", "main", "mod"} else parent / stem
    if mod_prefix:
        base = base.joinpath(*mod_prefix)
    return (base / f"{name}.rs").as_posix(), (base / name / "mod.rs").as_posix()


ModuleDecl = tuple[tuple[str, ...], str]
FileScan = tuple[list[Violation], list[ModuleDecl], list[ModuleDecl]]


def scan_sources(sources: dict[str, str]) -> list[Violation]:
    parsed = {f: _scan_file_detail(f, src, f == "lib.rs") for f, src in sources.items()}
    return graph_violations(parsed)


def module_files(parsed: dict[str, FileScan]) -> tuple[set[str], set[str]]:
    """Subtract all production paths, even when also reachable via a test declaration."""
    prod_paths: set[str] = {"lib.rs"}
    test_only: set[str] = set()
    queue: list[str] = ["lib.rs"]
    while queue:
        rel = queue.pop(0)
        _, prod_mods, test_mods = parsed[rel]
        for mod_prefix, name in prod_mods:
            for cand in _mod_candidates(rel, mod_prefix, name):
                if cand not in prod_paths:
                    prod_paths.add(cand)
                    if cand in parsed:
                        queue.append(cand)
        for mod_prefix, name in test_mods:
            for cand in _mod_candidates(rel, mod_prefix, name):
                test_only.add(cand)

    test_only -= prod_paths
    test_queue = [p for p in sorted(test_only) if p in parsed]
    seen_test = set(test_queue)
    while test_queue:
        rel = test_queue.pop(0)
        _, prod_mods, test_mods = parsed[rel]
        for mod_prefix, name in prod_mods + test_mods:
            for cand in _mod_candidates(rel, mod_prefix, name):
                if cand not in prod_paths and cand not in seen_test:
                    test_only.add(cand)
                    if cand in parsed:
                        seen_test.add(cand)
                        test_queue.append(cand)

    return prod_paths.intersection(parsed), test_only


def graph_violations(parsed: dict[str, FileScan]) -> list[Violation]:
    if "lib.rs" not in parsed:
        return [Violation("AC-UNSAFE", "lib.rs", 1, "crate root lib.rs not found")]
    _, test_only = module_files(parsed)
    violations: list[Violation] = []
    for rel in sorted(parsed):
        if rel in test_only:
            continue
        violations.extend(parsed[rel][0])
    return violations


def load_sources(src_dir: Path) -> dict[str, str]:
    return {p.relative_to(src_dir).as_posix(): p.read_text(encoding="utf-8") for p in sorted(src_dir.rglob("*.rs"))}


def check_anticheat(cfg: Config, sources: dict[str, str] | None = None) -> list[Violation]:
    violations = scan_sources(load_sources(cfg.src_dir) if sources is None else sources)
    for name in ("build.rs",):
        if (cfg.crate_dir / name).exists():
            violations.append(Violation("AC-PATH", name, 1, "a build script can generate unscanned code"))
    return violations


# --------------------------------------------------------------------------------------------
# Manifest lockstep
# --------------------------------------------------------------------------------------------


def cargo_vstd_pin(cargo_toml: str) -> str | None:
    """The `X` of `vstd = "=X"` (or `vstd = { version = "=X" ... }` without path/git) in [dependencies]."""
    section = ""
    for raw in cargo_toml.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("["):
            section = line
            continue
        if section == "[dependencies]":
            m = re.fullmatch(r'vstd\s*=\s*"=([^"]+)"', line)
            if m:
                return m.group(1)
            m = re.fullmatch(r'vstd\s*=\s*\{(.*)\}', line)
            if m:
                inner = m.group(1)
                if re.search(r'\b(?:path|git)\s*=', inner):
                    return None
                vm = re.search(r'\bversion\s*=\s*"=([^"]+)"', inner)
                if vm:
                    return vm.group(1)
    return None


def lockfile_versions(lock: str, package: str) -> list[str]:
    return re.findall(rf'\[\[package\]\]\nname = "{re.escape(package)}"\nversion = "([^"]+)"', lock)


def check_lockstep(cargo_toml: str, lock: str, manifest: dict) -> list[str]:
    errors: list[str] = []
    want = manifest["vstd_version"]
    pin = cargo_vstd_pin(cargo_toml)
    if pin is None:
        errors.append('kernel Cargo.toml has no registry `vstd = "=<version>"` exact pin in [dependencies]')
    elif pin != want:
        errors.append(f"kernel Cargo.toml pins vstd =={pin}, toolchain manifest says {want}")
    locked = lockfile_versions(lock, "vstd")
    if locked != [want]:
        errors.append(f"Cargo.lock locks vstd {locked or None}, toolchain manifest says {want}")
    return errors


def parse_verus_version(output: str) -> str | None:
    m = re.search(r"Version:\s*(\S+)", output)
    return m.group(1) if m else None


# --------------------------------------------------------------------------------------------
# Verus runs
# --------------------------------------------------------------------------------------------


@dataclasses.dataclass
class VerusRun:
    outcome: str  # verified | verification-error | compile-error | tool-error
    rc: int
    verified: int = 0
    errors: int = 0
    total_ms: int = 0
    smt_ms: int = 0
    headline: str = ""
    seconds: float = 0.0
    entire_crate: bool = True
    functions: dict[str, bool] = dataclasses.field(default_factory=dict)
    resource_limited: bool = False
    timeouts: tuple[str | None, ...] = ()
    function_modules: dict[str, str] = dataclasses.field(default_factory=dict)
    module_smt_ms: dict[str, int] = dataclasses.field(default_factory=dict)
    slowest_function: tuple[int, str] = (0, "")  # microseconds, Rust def-path
    # Primary span of every error that is not a resource limit: message, file, first line, last line.
    failures: tuple[tuple[str, str, int, int], ...] = ()


def parse_verus_json(stdout: str) -> dict | None:
    start = stdout.find("{")
    if start < 0:
        return None
    try:
        value = json.JSONDecoder().raw_decode(stdout[start:])[0]
        return value if isinstance(value, dict) else None
    except ValueError:
        return None


def timeout_function(diag: dict) -> str | None:
    """Verus anchors a function-body timeout to the function signature. Only trust
    a literal declaration in the primary span; other queries remain unattributed."""
    if not diag["message"].startswith("function body check: " + RLIMIT_MARK):
        return None
    primary = [s for s in diag.get("spans", []) if s.get("is_primary")]
    if len(primary) != 1 or primary[0].get("expansion"):
        return None
    excerpt = "\n".join(line["text"][line["highlight_start"] - 1:line["highlight_end"] - 1]
                        for line in primary[0].get("text", []))
    m = re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:proof|spec|exec|open|closed|const|unsafe)\s+)*"
                 r"fn\s+(?:r#)?([A-Za-z_]\w*)\s*[<(]", excerpt)
    return m[1] if m else None


def classify_run(rc: int, data: dict | None, stderr: str) -> VerusRun:
    """Use the pinned verifier's whole-crate summary AND structured Rust diagnostics."""
    diagnostics = []
    for line in stderr.splitlines():
        try:
            diag = json.loads(line)
        except ValueError:
            continue
        if isinstance(diag, dict) and diag.get("level") == "error" and not diag["message"].startswith("aborting due to"):
            diagnostics.append(diag)
    messages = [d["message"] for d in diagnostics]
    head = next(iter(messages), "" if rc == 0 else stderr.strip()[:200])
    failures = tuple(
        (d["message"], str(s["file_name"]).replace("\\", "/"), s["line_start"], s["line_end"])
        for d in diagnostics if RLIMIT_MARK not in d["message"]
        for s in d.get("spans") or []
        if s.get("is_primary") and isinstance(s.get("line_start"), int) and isinstance(s.get("line_end"), int))
    vr = (data or {}).get("verification-results", {})
    times = (data or {}).get("times-ms", {})
    smt = times.get("smt", {})
    functions = {}
    function_modules = {}
    slowest = (0, "")
    for module in smt.get("smt-run-module-times", []):
        for f in module.get("function-breakdown") or []:
            if f.get("def-path") and isinstance(f.get("success"), bool):
                path = f["def-path"]
                functions[path] = functions.get(path, True) and f["success"]
                function_modules[path] = module["module"]
                slowest = max(slowest, (f.get("time-micros", 0), path))
    run = VerusRun("tool-error", rc, vr.get("verified", 0), vr.get("errors", 0),
                   times.get("total", 0), smt.get("total", 0), head,
                   entire_crate=vr.get("is-verifying-entire-crate") is True,
                   functions=functions, resource_limited=any(RLIMIT_MARK in m for m in messages),
                   timeouts=tuple(timeout_function(d) for d in diagnostics if RLIMIT_MARK in d["message"]),
                   function_modules=function_modules, slowest_function=slowest, failures=failures,
                   module_smt_ms={m["module"]: m["time"] for m in smt.get("smt-run-module-times", [])})
    if not vr or rc not in (0, 1):
        return run
    if vr.get("encountered-vir-error") or any(d.get("code") for d in diagnostics):
        run.outcome = "compile-error"
    elif not run.entire_crate:
        run.headline = "Verus did not verify the entire crate"
    elif rc == 0 and vr.get("success") is True and not run.errors and not diagnostics:
        run.outcome = "verified"
    elif rc == 1 and not run.errors:
        run.outcome = "compile-error"
    elif rc == 1 and run.errors and messages:
        # An unrelated timeout cannot erase a positive counterexample. The witness
        # gate below separately excludes timeouts attributable to its own function.
        run.outcome = "resource-limit" if all(RLIMIT_MARK in msg for msg in messages) else "verification-error"
    return run


def run_verus(verus: str, lib_rs: Path, cwd: Path, extra: list[str] | None = None) -> VerusRun:
    start = time.monotonic()
    try:
        proc = subprocess.run([verus, *VERUS_ARGS, "--time-expanded", "--error-format=json",
                               *(extra or []), str(lib_rs)], cwd=cwd, capture_output=True,
                              text=True, encoding="utf-8", timeout=VERUS_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return VerusRun("tool-error", -1, headline=str(exc), seconds=time.monotonic() - start)
    run = classify_run(proc.returncode, parse_verus_json(proc.stdout), proc.stderr)
    run.seconds = time.monotonic() - start
    return run


def resolve_verus(cfg: Config, explicit: str | None) -> str:
    for candidate in (explicit, os.environ.get(VERUS_BIN_ENV)):
        if candidate:
            path = shutil.which(candidate)
            if path is None:
                raise ConfigError(f"cannot locate executable {candidate}")
            return str(Path(path).resolve())
    proc = subprocess.run(["bash", str(cfg.installer), "--toolchain", str(cfg.toolchain)], capture_output=True,
                          text=True, encoding="utf-8", check=False)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"pdd-check: could not resolve a verus binary (set {VERUS_BIN_ENV} or --verus-bin)")
    return str(Path(proc.stdout.strip().splitlines()[-1]).resolve())


def z3_version(verus: str, fallback: str) -> str:
    z3 = Path(verus).with_name("z3.exe" if os.name == "nt" else "z3")
    try:
        out = subprocess.run([str(z3), "--version"], capture_output=True, text=True, check=False, timeout=30).stdout
        m = re.search(r"Z3 version (\S+)", out)
        return m.group(1) if m else fallback
    except (OSError, subprocess.TimeoutExpired):
        return fallback


# --------------------------------------------------------------------------------------------
# Mutation non-vacuity
# --------------------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Mutant:
    id: str
    file: str
    find: str
    replace: str
    why: str
    source: str  # mutant file it came from
    witness: str = ""  # function whose proof must fail; empty = any failure in the crate
    kind: str = ""  # exec | contract | overclaim (spec also used for generated sweep sites)
    offset: int | None = None  # a sweep targets an exact token, even when repeated
    site_module: str = ""
    site_function: str = ""


IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def module_path(file: str) -> str | None:
    """Module that a source file under src/ defines. `None` for the crate root."""
    parts = list(Path(file).with_suffix("").parts)
    if parts and parts[-1] == "mod":
        parts.pop()
    if not parts or parts in (["lib"], ["main"]):
        return None
    return "::".join(parts)


def validate_mutant_doc(doc: object, source: str, sources: dict[str, str]) -> tuple[list[Mutant], list[str]]:
    """Checks one declarative mutant file against the kernel sources. A mutant must match exactly
    once, so a stale or ambiguous mutant fails loudly instead of silently testing nothing."""
    errors: list[str] = []
    mutants: list[Mutant] = []
    if not isinstance(doc, dict) or not isinstance(doc.get("mutants"), list) or not doc["mutants"]:
        return [], [f"{source}: expected an object with a non-empty `mutants` list"]
    for idx, raw in enumerate(doc["mutants"]):
        where = f"{source}: mutants[{idx}]"
        if not isinstance(raw, dict):
            errors.append(f"{where}: not an object")
            continue
        bad = [k for k in ("id", "file", "find", "why") if not isinstance(raw.get(k), str) or not raw[k]]
        if not isinstance(raw.get("replace"), str):  # an empty replacement (deletion) is legitimate
            bad.append("replace")
        if bad:
            errors.append(f"{where}: missing or non-string field(s) {bad}")
            continue
        if raw["find"] == raw["replace"]:
            errors.append(f"{where} ({raw['id']}): `find` equals `replace`")
            continue
        rel = Path(raw["file"])
        if rel.is_absolute() or ".." in rel.parts:
            errors.append(f"{where}: `file` must be relative to the crate src/ without `..`")
            continue
        text = sources.get(rel.as_posix())
        if text is None:
            errors.append(f"{where} ({raw['id']}): file {raw['file']} not found under src/")
            continue
        count = text.count(raw["find"])
        if count != 1:
            errors.append(f"{where} ({raw['id']}): `find` matches {count} times in {raw['file']}, expected exactly 1 "
                          "(stale or ambiguous mutant)")
            continue
        witness = raw.get("witness", "")
        if not isinstance(witness, str) or ("witness" in raw and not IDENT_RE.fullmatch(witness)):
            errors.append(f"{where} ({raw['id']}): `witness` must be a function name")
            continue
        if witness:
            defined = len(re.findall(rf"\bfn\s+{witness}\b", text))
            if defined != 1 or module_path(rel.as_posix()) is None:
                errors.append(f"{where} ({raw['id']}): witness `{witness}` is defined {defined} times in "
                              f"{raw['file']}, expected exactly 1 in a module file (stale or ambiguous witness)")
                continue
        kind = raw.get("kind", "")
        if "kind" in raw and kind not in MUTANT_KINDS:
            errors.append(f"{where} ({raw['id']}): `kind` must be one of {list(MUTANT_KINDS)}")
            continue
        if kind in ("contract", "overclaim") and not witness:
            errors.append(f"{where} ({raw['id']}): a {kind} mutant needs a caller-facing `witness` "
                          "(the theorem that must fail when the contract is weakened or the claim is too strong)")
            continue
        mutants.append(Mutant(raw["id"], rel.as_posix(), raw["find"], raw["replace"], raw["why"], source, witness, kind))
    return mutants, errors


def load_mutants(cfg: Config, sources: dict[str, str] | None = None) -> tuple[list[Mutant], list[str]]:
    if sources is None:
        sources = load_sources(cfg.src_dir)
    mutants: list[Mutant] = []
    errors: list[str] = []
    files = sorted(cfg.mutants_dir.glob("*.json"))
    if not files:
        errors.append(f"no mutant files in {cfg.mutants_dir}")
    for path in files:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            errors.append(f"{path.name}: invalid JSON: {exc}")
            continue
        got, errs = validate_mutant_doc(doc, path.name, sources)
        mutants.extend(got)
        errors.extend(errs)
    seen: set[str] = set()
    for m in mutants:
        if m.id in seen:
            errors.append(f"duplicate mutant id {m.id}")
        seen.add(m.id)
    return mutants, errors


@dataclasses.dataclass
class MutantResult:
    mutant: Mutant
    verdict: str  # killed | survived | invalid | error (tool failure, or only a resource limit was hit)
    run: VerusRun
    scope: str = "crate"  # where the verdict was reached


def verdict_for(run: VerusRun) -> str:
    return {"verification-error": "killed", "verified": "survived", "compile-error": "invalid"}.get(run.outcome, "error")


def function_lines(text: str, name: str) -> tuple[int, int] | None:
    """Source lines from the first `fn name` up to the line before the next `fn` item."""
    toks = tokenize(text)
    starts = [i for i in range(len(toks) - 1)
              if toks[i].kind == "ident" and toks[i].text == "fn" and toks[i + 1].kind == "ident"]
    for n, i in enumerate(starts):
        if norm_ident(toks[i + 1]) == name:
            first = toks[i].line
            last = toks[starts[n + 1]].line - 1 if n + 1 < len(starts) else toks[-1].line
            return first, max(first, last)
    return None


def judge(mutant: Mutant, run: VerusRun, text: str | None = None) -> MutantResult:
    """`text` is the mutated source of `mutant.file`. It can only make a verdict more
    cautious (see the unattributed-failure case); it is never evidence for a kill."""
    verdict = verdict_for(run)
    label = "crate"
    if mutant.witness:
        module = module_path(mutant.file)
        path = f"{module}::{mutant.witness}"
        # Associated methods include their impl/type in Verus's def-path. Require one
        # result in the exact module, so a namesake in a sibling cannot kill the witness.
        matches = [p for p, owner in run.function_modules.items()
                   if owner == module and p.rsplit("::", 1)[-1] == mutant.witness]
        if run.function_modules:
            path = matches[0] if len(matches) == 1 else ""
        label = f"witness `{path or mutant.witness}` (whole crate)"
        if run.outcome in ("verified", "verification-error"):
            if path not in run.functions:
                verdict, run.headline = "invalid", f"missing or ambiguous SMT result for {module}::{mutant.witness}"
            elif run.functions[path]:
                verdict, run.headline = "survived", f"{path} still verifies"
                # Verus records a failed function for default-prover and nonlinear queries only.
                # A `by (bit_vector)` or `integer_ring` obligation fails without one, so an error
                # reported inside the witness contradicts its "success": neither verdict is proven.
                lines = function_lines(text, mutant.witness) if text is not None and run.outcome == "verification-error" else None
                inside = [f for f in run.failures if lines and f[1] == f"src/{mutant.file}"
                          and f[2] <= lines[1] and f[3] >= lines[0]]
                if inside:
                    verdict = "error"
                    run.headline = (f"inconclusive: Verus reported \"{inside[0][0]}\" at {inside[0][1]}:{inside[0][2]} inside "
                                    f"{path} but recorded no failed function result (it does not attribute "
                                    "`by (bit_vector)` or `integer_ring` obligations)")
            elif run.resource_limited and (None in run.timeouts or mutant.witness in run.timeouts):
                verdict, run.headline = "error", f"cannot exclude resource exhaustion for {path}"
            elif run.outcome != "verification-error":
                verdict, run.headline = "error", "inconsistent Verus function result"
    return MutantResult(mutant, verdict, run, label)


def changed_source(text: str, mutant: Mutant) -> str:
    pos = mutant.offset
    if pos is None:
        if text.count(mutant.find) != 1:
            raise ValueError(f"{mutant.id}: stale or ambiguous mutant")
        pos = text.index(mutant.find)
    if not text.startswith(mutant.find, pos):
        raise ValueError(f"{mutant.id}: stale sweep site")
    return text[:pos] + mutant.replace + text[pos + len(mutant.find):]


def native_compiler(verus: str, cfg: Config) -> list[str]:
    """Use the pinned distribution's vstd and rustc to check the erased Rust program.
    Verus can stop before its final rustc pass after reporting a proof error."""
    binary = shutil.which(verus)
    if binary is None:
        raise ConfigError(f"cannot locate verifier {verus}")
    dist = Path(binary).resolve().parent
    vstd = dist / "libvstd.rlib"
    if not vstd.is_file():
        raise ConfigError(f"missing {vstd.name} alongside the pinned verifier")
    version = json.loads(cfg.toolchain.read_text(encoding="utf-8"))["rustc_version"]
    proc = subprocess.run(["rustup", "which", "--toolchain", version, "rustc"],
                          capture_output=True, text=True, check=False)
    if proc.returncode:
        raise ConfigError(f"cannot locate rustc {version}: {proc.stderr.strip()}")
    return [proc.stdout.strip(), "--edition=2024", "--crate-type=lib", "--emit=metadata",
            "--error-format=json", "--extern", f"vstd={vstd}", "-L", f"dependency={dist}",
            "src/lib.rs", "-o", "mutant.rmeta"]


def confirm_compiles(result: MutantResult, command: list[str], cwd: Path) -> MutantResult:
    if result.run.outcome != "verification-error":
        return result
    try:
        proc = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                              encoding="utf-8", timeout=VERUS_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        result.verdict, result.run.outcome, result.run.headline = "error", "tool-error", str(exc)
        return result
    if proc.returncode:
        messages = []
        for line in proc.stderr.splitlines():
            try:
                diag = json.loads(line)
            except ValueError:
                continue
            if diag.get("level") == "error":
                messages.append(diag["message"])
        invalid = proc.returncode == 1 and bool(messages)
        result.verdict = "invalid" if invalid else "error"
        result.run.outcome = "compile-error" if invalid else "tool-error"
        result.run.headline = messages[0] if messages else f"rustc exited {proc.returncode}"
    return result


def mutation_shard(value: str) -> tuple[int, int]:
    m = re.fullmatch(r"(\d+)/(\d+)", value)
    if not m or not 1 <= int(m[1]) <= int(m[2]):
        raise argparse.ArgumentTypeError("expected INDEX/TOTAL with 1 <= INDEX <= TOTAL")
    return int(m[1]), int(m[2])


def partition_mutants(mutants: list[Mutant], shard: tuple[int, int]) -> list[Mutant]:
    # All lanes validate the same ordered manifest first. Every list position belongs
    # to exactly one lane, including when the count is not divisible by the lane count.
    index, total = shard
    return mutants[index - 1::total]


def run_mutations(verus: str, cfg: Config, mutants: list[Mutant], jobs: int,
                  mode: str, sources: dict[str, str]) -> list[MutantResult]:
    """Fast workers reuse a private scratch tree. Neither mode narrows the proof domain."""
    if not mutants:
        return []
    parsed = {f: _scan_file_detail(f, src, f == "lib.rs") for f, src in sources.items()}
    compiler = native_compiler(verus, cfg)
    private = threading.local()
    workers = min(jobs, len(mutants))
    with tempfile.TemporaryDirectory(prefix="pdd-mutants-") as tmp:
        def worker(m: Mutant) -> MutantResult:
            text = changed_source(sources[m.file], m)
            try:
                detail = _scan_file_detail(m.file, text, m.file == "lib.rs")
                violations = graph_violations({**parsed, m.file: detail})
            except LexError as exc:
                return judge(m, VerusRun("compile-error", 1, headline=str(exc)))
            if violations:
                return judge(m, VerusRun("compile-error", 1, headline=str(violations[0])))
            if mode == "full" or not hasattr(private, "root"):
                work = Path(tempfile.mkdtemp(dir=tmp))
                # Materialize the same captured source bytes for every worker.
                write_sources(work, sources)
                private.root = work
            work = private.root
            target = work / "src" / m.file
            target.write_text(text, encoding="utf-8")
            try:
                extra = ["--multiple-errors", "0"] if mode == "fast" else []
                if mode == "fast" and workers > 1:
                    extra.extend(["--num-threads", "1"])
                result = judge(m, run_verus(verus, Path("src/lib.rs"), work, extra), text)
                if result.verdict == "error" and result.run.resource_limited:
                    # A fresh solver per function avoids pollution by earlier (mutated)
                    # obligations. Keep the original resource limit and all checks.
                    first = result.run
                    result = judge(m, run_verus(verus, Path("src/lib.rs"), work, [*extra, "-V", "spinoff-all"]), text)
                    result.run.seconds += first.seconds
                    result.scope += ", fresh solver retry"
                return confirm_compiles(result, compiler, work)
            finally:
                if mode == "fast":
                    target.write_text(sources[m.file], encoding="utf-8")
                else:
                    shutil.rmtree(work)

        # Large source modules tend to have more expensive mutations. Keep declaration order
        # in reports independently of scheduling order.
        order = list(range(len(mutants)))
        if mode == "fast":
            order.sort(key=lambda i: len(sources[mutants[i].file]), reverse=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {i: pool.submit(worker, mutants[i]) for i in order}
            return [futures[i].result() for i in range(len(mutants))]


# --------------------------------------------------------------------------------------------
# Exploratory operator sweep
# --------------------------------------------------------------------------------------------


# Generated operator mutations. Positions refer to the original source, never to a
# whitespace-normalized copy. Rust's joint punctuation matters (e.g. "=>", "==>",
# and "&&&" contain punctuation that is not a binary comparison or logical operator).
SWAPS = {"<=": "<", "<": "<=", ">=": ">", ">": ">=", "==": "!=", "!=": "==",
         "+": "-", "-": "+", "*": "/", "/": "*", "&&": "||", "||": "&&",
         "+=": "-=", "-=": "+=", "*=": "/=", "/=": "*=", "0": "1", "1": "0", "2": "1"}
JOINT = sorted(set(SWAPS) | {"<==>", "==>", "<==", "===", "!==", "=~=", "=~~=",
                             "!~=", "!~~=", "&&&", "|||", "=>", "->", "<<", ">>",
                             "<<=", ">>=", "..=", "..", "==", "::"}, key=len, reverse=True)
CLAUSES = {"requires", "ensures", "recommends", "returns", "decreases", "opens_invariants", "no_unwind"}


def sweep_tokens(source: str) -> list[Tok]:
    original = tokenize(source)
    tokens = []
    i = 0
    while i < len(original):
        t = original[i]
        if t.kind == "punct" and len(t.text) == 1:
            for op in JOINT:
                if len(op) > 1 and source.startswith(op, t.start) and all(
                    i + k < len(original) and original[i + k].start == t.start + k
                    and original[i + k].text == c for k, c in enumerate(op)
                ):
                    t = dataclasses.replace(t, text=op)
                    i += len(op) - 1
                    break
        tokens.append(t)
        i += 1
    return tokens


SPEC_CLAUSES = {"requires", "ensures", "recommends", "returns"}
ITEM_START = {"#", "pub", "fn", "spec", "proof", "exec", "open", "closed", "broadcast", "const",
              "struct", "enum", "impl", "trait", "type", "use", "mod", "global", "unsafe", "extern",
              "async", "static", "uninterp", "}", ";"}
LOOP_CLAUSES = {"invariant", "invariant_except_break", "invariant_ensures", "decreases"}
BOUNDARY_INT = re.compile(r"([012])(_?(?:u|i)(?:8|16|32|64|128|size))?")
# An operator directly after one of these is unary (`requires *x <= 1`, `return -n`).
NOT_AN_OPERAND = CLAUSES | LOOP_CLAUSES | {"return", "let", "move", "as", "if", "while", "match", "in", "else",
                                           "break", "implies", "mut", "ref"}


class SweepParser:
    """Find expression tokens within Verus function bodies and contracts. Delimiter
    pairs let the scanner jump over entire proof blocks, attributes and type arguments."""

    def __init__(self, file: str, source: str, kinds: set[str]):
        self.file = file
        self.source = source
        self.kinds = kinds
        self.tokens = sweep_tokens(source)
        self.words = texts(self.tokens)
        self.sites: list[Mutant] = []
        self.modules = {module_path(file) or ""}
        self.close: dict[int, int] = {}
        self.open: dict[int, int] = {}
        stack = []
        for i, tok in enumerate(self.tokens):
            if tok.text in _OPEN:
                stack.append(i)
            elif tok.text in _CLOSE:
                if not stack or _OPEN[self.words[stack[-1]]] != tok.text:
                    raise LexError(f"{file}:{tok.line}: unbalanced delimiter")
                start = stack.pop()
                self.close[start] = i
                self.open[i] = start
        if stack:
            raise LexError(f"{file}: unclosed delimiter")

    def following(self, i: int) -> int:
        return self.close.get(i, i) + 1

    def proof_statement_end(self, i: int, end: int) -> int:
        by = False
        while i < end and self.words[i] not in (";", "}"):
            word = self.words[i]
            by |= word == "by"
            i = self.following(i)
            if by and word == "{":
                break
        return i

    def loop_body(self, i: int, end: int) -> int:
        # A braced predicate inside an invariant can precede another clause,
        # operator, comma, else branch, or the actual loop body.
        continuations = LOOP_CLAUSES | set(JOINT) | {"else", ",", "{", ")", "]"}
        while i < end:
            after = self.following(i)
            if self.words[i] == "{" and (after >= end or self.words[after] not in continuations):
                break
            i = after
        return i

    def after_generic_args(self, i: int, end: int) -> int:
        depth = 1
        i += 1
        while i < end and depth > 0:
            depth += {"<": 1, ">": -1, ">>": -2}.get(self.words[i], 0)
            i = self.following(i)
        return i

    def replacement(self, i: int, end: int) -> str | None:
        tok = self.tokens[i]
        prev = self.tokens[i - 1] if i else tok
        if tok.kind == "num":
            literal = BOUNDARY_INT.fullmatch(tok.text)
            fractional = self.words[i + 1:i + 2] == ["."] and i + 2 < end and self.tokens[i + 2].kind == "num"
            if not literal or fractional or prev.text == ".":
                return None
            return SWAPS[literal[1]] + (literal[2] or "")
        if tok.text in ("*", "-", "||", "&&", "<", ">"):
            left_operand = prev.kind in ("ident", "num", "char", "str") or prev.text in (")", "]", "}", "@", "?")
            if not left_operand or prev.text in NOT_AN_OPERAND:
                return None
            if i + 1 >= end or self.words[i + 1] in ("::", ",", ")", ";"):
                return None
        return SWAPS.get(tok.text)

    def add(self, tok: Tok, replacement: str, kind: str, fn: str, module: str) -> None:
        start = self.source.rfind("\n", 0, tok.start) + 1
        end = self.source.find("\n", tok.start)
        line = self.source[start:end if end >= 0 else len(self.source)]
        column = tok.start - start
        snippet = line[:column] + replacement + line[column + len(tok.text):]
        self.sites.append(Mutant(f"{self.file}:{tok.line}:{column + 1}", self.file,
                                 tok.text, replacement, snippet.strip(), "operator sweep", kind=kind,
                                 offset=tok.start, site_module=module, site_function=fn))

    def expressions(self, i: int, end: int, kind: str, fn: str, module: str) -> None:
        if kind not in self.kinds:
            return
        while i < end:
            w = self.words[i]
            if (w == "#" and i + 1 in self.close) or (w == "proof" and self.words[i + 1:i + 2] == ["{"]):
                i = self.following(i + 1)
            elif w in ("assert", "assert_by_contradiction", "reveal", "reveal_with_fuel", "broadcast"):
                i = self.proof_statement_end(i + 1, end)
            elif w in LOOP_CLAUSES:
                i = self.loop_body(i + 1, end)
            elif self.words[i - 1:i + 1] == ["::", "<"]:
                i = self.after_generic_args(i, end)
            elif w == "let":
                # Skip binding patterns and declared types. The initializer is an expression.
                i += 1
                while i < end and self.words[i] not in ("=", ";"):
                    i = self.following(i)
            else:
                replacement = self.replacement(i, end)
                if replacement is not None:
                    self.add(self.tokens[i], replacement, kind, fn, module)
                i += 1

    def function_end(self, i: int, end: int, module: str) -> int:
        fn = self.words[i + 1]
        modifier = i - 1
        if self.words[modifier] == ")":  # e.g. spec(checked) fn
            modifier = self.open[modifier] - 1
        mode = self.words[modifier] if modifier >= 0 and self.words[modifier] in ("proof", "spec") else "exec"
        i += 2
        clause_start = i
        clause = None
        while i < end:
            word = self.words[i]
            after = self.following(i)
            # Contract expressions can have braced if/else or match arms before the body.
            body = word == "{" and (after == end or self.words[after] in ITEM_START)
            if word in CLAUSES or body or word == ";":
                if mode != "proof" and clause in SPEC_CLAUSES:
                    self.expressions(clause_start, i, "spec", fn, module)
                clause_start, clause = after, word
            if body:
                if mode != "proof":
                    self.expressions(i + 1, after - 1, mode, fn, module)
                return after
            if word == ";":
                return after
            i = after
        return end

    def items(self, i: int, end: int, inside_verus: bool, module: str) -> None:
        while i < end:
            w = self.words[i]
            if w == "#" and self.words[i + 1:i + 7] == ["[", "cfg", "(", "test", ")", "]"]:
                i = item_end(self.tokens, i + 7, end)
            elif w == "mod" and i + 2 < end and self.words[i + 2] == "{":
                child = "::".join(filter(None, (module, norm_ident(self.tokens[i + 1]))))
                self.modules.add(child)
                self.items(i + 3, self.close[i + 2], inside_verus, child)
                i = self.following(i + 2)
            elif w == "{":
                is_verus = inside_verus or self.words[max(0, i - 2):i] == ["verus", "!"]
                self.items(i + 1, self.close[i], is_verus, module)
                i = self.following(i)
            elif inside_verus and w == "fn" and i + 1 < end and self.tokens[i + 1].kind == "ident":
                i = self.function_end(i, end, module)
            else:
                i = self.following(i)


def enumerate_sites(file: str, source: str, kinds: set[str]) -> list[Mutant]:
    parser = SweepParser(file, source, kinds)
    if not _has_root_inner_attr(parser.tokens, _CFG_TEST_BODY):
        parser.items(0, len(parser.tokens), False, module_path(file) or "")
    return parser.sites


def render_sweep(results: list[MutantResult]) -> str:
    counts = {k: sum(x.verdict == k for x in results) for k in ("killed", "survived", "invalid", "error")}
    lines = ["# Operator sweep", "", f"{len(results)} sites. " + ", ".join(f"{n} {k}" for k,n in counts.items()) + "."]
    for verdict in ("survived", "invalid", "error"):
        for x in results:
            if x.verdict == verdict:
                m = x.mutant
                lines.append(f"- {verdict} `{m.id}` · `{m.site_function}` ({m.kind}, `{m.find}` → `{m.replace}`): `{m.why}`"
                             + (f" — {x.run.headline}" if verdict != "survived" else ""))
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------------------------
# Z3 seed stability
# --------------------------------------------------------------------------------------------


def seed_args(seed: int) -> list[str]:
    return ["--smt-option", f"smt.random_seed={seed}"]


@dataclasses.dataclass
class SeedResult:
    seed: int
    run: VerusRun


def seed_range(value: str) -> range:
    if value == "0":  # backwards-compatible opt-out
        return range(0)
    m = re.fullmatch(r"(?:(\d+)\.\.=?)?(\d+)", value)
    if not m:
        raise argparse.ArgumentTypeError("expected N, FIRST..LAST or FIRST..=LAST (both inclusive)")
    first, last = int(m[1] or 1), int(m[2])
    if not 0 <= first <= last <= 2**32 - 1:
        raise argparse.ArgumentTypeError("expected ascending unsigned 32-bit seeds")
    return range(first, last + 1)


def run_seeds(verus: str, work: Path, seeds: range, jobs: int, rlimit: float | None) -> list[SeedResult]:
    def check(seed: int) -> SeedResult:
        args = seed_args(seed)
        if rlimit is not None:
            args.extend(["--rlimit", str(rlimit)])
        return SeedResult(seed, run_verus(verus, Path("src/lib.rs"), work, args))
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(seeds), jobs)) as pool:
        return list(pool.map(check, seeds))


def seeds_ok(results: list[SeedResult], want_verified: int) -> bool:
    return bool(results) and all(r.run.outcome == "verified" and r.run.errors == 0
                                 and r.run.verified == want_verified for r in results)


# --------------------------------------------------------------------------------------------
# Receipt
# --------------------------------------------------------------------------------------------


@dataclasses.dataclass
class Report:
    manifest: dict
    name: str = "kernel"
    verus_version: str | None = None
    z3: str | None = None
    verify: VerusRun | None = None
    seeds: list[SeedResult] | None = None
    rlimit: float | None = None
    static_files: int = 0
    violations: list[Violation] = dataclasses.field(default_factory=list)
    mutations: list[MutantResult] | None = None
    intents: list[str] = dataclasses.field(default_factory=list)
    tcb_doc: str = ""
    mutation_filter: str = ""
    min_verified: int = 1
    lockstep_errors: list[str] = dataclasses.field(default_factory=list)


def mutation_summary(results: list[MutantResult]) -> str:
    killed = sum(1 for x in results if x.verdict == "killed")
    witnessed = sum(1 for x in results if x.mutant.witness)
    rlimit = sum(1 for x in results if x.verdict == "error" and x.run.resource_limited)
    kinds = {k: sum(1 for x in results if x.mutant.kind == k) for k in MUTANT_KINDS}
    by_kind = ", ".join(f"{k} {n}" for k, n in kinds.items() if n)
    return (f"{killed}/{len(results)} killed ({witnessed} with a witness"
            f"{', ' + by_kind if by_kind else ''}; rlimit-only {rlimit})")


def render_receipt(r: Report) -> str:
    m = r.manifest
    lines = [f"## PDD receipt: `{r.name}`", ""]
    lines.append("| Gate | Result |")
    lines.append("| --- | --- |")
    lines.append(f"| Toolchain | Verus `{r.verus_version or m['verus_version']}`, Z3 `{r.z3 or m['z3_version']}`, "
                 f"rustc `{m['rustc_version']}`, vstd `={m['vstd_version']}` |")
    if r.lockstep_errors:
        lines.append("| Manifest lockstep | **FAIL**: " + ", ".join(r.lockstep_errors) + " |")
    if r.verify is None:
        lines.append("| Verification | not run |")
    else:
        v = r.verify
        status = "PASS" if v.outcome == "verified" and v.verified >= r.min_verified else "**FAIL**"
        lines.append(f"| Verification | {status}: {v.verified} verified, {v.errors} errors, "
                     f"SMT {v.smt_ms} ms / total {v.total_ms} ms |")
    if r.seeds is not None:
        failed = [str(s.seed) for s in r.seeds if r.verify is None or not seeds_ok([s], r.verify.verified)]
        passed = len(r.seeds) - len(failed)
        lines.append(f"| Z3 seed stability | {passed}/{len(r.seeds)} seeds verified"
                     f" (seeds {r.seeds[0].seed}..{r.seeds[-1].seed}, rlimit {r.rlimit or 'default'}, "
                     f"worst SMT {max(s.run.smt_ms for s in r.seeds)} ms)"
                     f"{' (failed: ' + ', '.join(failed) + ')' if failed else ''} |")
    bypass = len(r.violations)
    lines.append(f"| Anti-cheat (static) | {'**' + str(bypass) + ' violation(s)**' if bypass else '0 bypasses'} "
                 f"({r.static_files} files) |")
    if r.mutations is None:
        lines.append("| Mutation non-vacuity | not run (no `--mutations`) |")
    else:
        lines.append(f"| Mutation non-vacuity{r.mutation_filter} | {mutation_summary(r.mutations)} |")
    lines.append("")
    if r.seeds and r.verify:
        for seed in r.seeds:
            if not seeds_ok([seed], r.verify.verified):
                functions = ", ".join(sorted(f for f, ok in seed.run.functions.items() if not ok))
                lines.append(f"- Seed {seed.seed}: {seed.run.outcome}, {seed.run.verified} verified; "
                             f"functions: {functions or 'unavailable'}")
        lines.append("")
    if r.violations:
        lines += ["### Anti-cheat violations", ""] + [f"- `{v}`" for v in r.violations] + [""]
    if r.mutations:
        lines += ["### Mutants", "", "| Mutant | Kind | File | Judged in | Verdict | Time | First error |",
                  "| --- | --- | --- | --- | --- | --- | --- |"]
        for x in r.mutations:
            head = x.run.headline.replace("|", "\\|") or "-"
            lines.append(f"| `{x.mutant.id}` | {x.mutant.kind or '-'} | `{x.mutant.file}` | {x.scope} | {x.verdict} | "
                         f"{x.run.seconds:.2f} s | {head} |")
        lines.append("")
    lines.append("### Intent artifacts")
    lines.append("")
    lines += [f"- `{p}`" for p in r.intents] or ["- (none yet)"]
    lines += ["", "### Trusted boundary", "",
              f"- `{r.tcb_doc}` (what is trusted: Verus, Z3, rustc, vstd axioms, and the caller-side assumptions)", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------------


def log(msg: str) -> None:
    print(f"pdd-check: {msg}", flush=True)


def run_gates(cfg: Config, args: argparse.Namespace) -> int:
    sources = load_sources(cfg.src_dir)
    with tempfile.TemporaryDirectory(prefix="pdd-baseline-") as tmp:
        return check_snapshot(cfg, args, sources, Path(tmp))


def write_sources(work: Path, sources: dict[str, str]) -> None:
    for name, text in sources.items():
        file = work / "src" / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")


def check_snapshot(cfg: Config, args: argparse.Namespace, sources: dict[str, str], work: Path) -> int:
    manifest = json.loads(cfg.toolchain.read_text(encoding="utf-8"))
    report = Report(manifest=manifest, name=cfg.name, tcb_doc=cfg.tcb_doc, min_verified=cfg.min_verified)
    failed = False
    log(f"kernel crate {cfg.name} ({cfg.crate_dir.relative_to(cfg.root).as_posix() or '.'} under {cfg.root})")

    errors = check_lockstep((cfg.crate_dir / "Cargo.toml").read_text(encoding="utf-8"),
                            cfg.lockfile.read_text(encoding="utf-8"), manifest)
    report.lockstep_errors = errors
    for e in errors:
        log(f"FAIL [lockstep] {e}")
    failed |= bool(errors)
    log(f"[1/5] manifest lockstep: {'FAIL' if errors else 'OK'} (vstd =={manifest['vstd_version']})")

    report.violations = check_anticheat(cfg, sources)
    report.static_files = len(sources)
    for v in report.violations:
        log(f"FAIL {v}")
    failed |= bool(report.violations)
    log(f"[2/5] static anti-cheat: {'FAIL' if report.violations else 'OK'} "
        f"({report.static_files} files, {len(report.violations)} violations)")

    verus = None
    if not failed and (args.verify or args.mutations or args.seeds or args.sweep):
        verus = resolve_verus(cfg, args.verus_bin)
        version = parse_verus_version(subprocess.run([verus, "--version"], capture_output=True, text=True,
                                                     check=False).stdout)
        report.verus_version = version
        report.z3 = z3_version(verus, manifest["z3_version"])
        if version != manifest["verus_version"]:
            report.lockstep_errors.append(f"Verus version {version} differs from {manifest['verus_version']}")
            log(f"FAIL [lockstep] {report.lockstep_errors[-1]}")
            verus = None
            failed = True

    baseline_ok = False
    if verus:
        write_sources(work, sources)
        run = run_verus(verus, Path("src/lib.rs"), work)
        report.verify = run
        baseline_ok = run.outcome == "verified" and run.errors == 0 and run.verified >= cfg.min_verified
        if run.outcome != "verified":
            log(f"FAIL [verify] {run.outcome}: {run.headline}")
        elif run.verified < cfg.min_verified:
            log(f"FAIL [verify] only {run.verified} items verified, expected at least {cfg.min_verified}")
        failed |= not baseline_ok
        log(f"[3/5] verification: {'OK' if baseline_ok else 'FAIL'} ({run.verified} verified, {run.errors} errors, "
            f"SMT {run.smt_ms} ms, total {run.total_ms} ms)")
        if baseline_ok and args.module and args.module not in run.function_modules.values():
            production, _ = module_files({f: _scan_file_detail(f, src, f == "lib.rs") for f, src in sources.items()})
            names = set()
            for f in production:
                parser = SweepParser(f, sources[f], set())
                parser.items(0, len(parser.tokens), False, module_path(f) or "")
                names.update(parser.modules)
            if args.module not in names:
                log(f"FAIL unknown module: {args.module}")
                return 2
        if baseline_ok and args.seeds:
            report.rlimit = args.rlimit
            report.seeds = run_seeds(verus, work, args.seeds, args.jobs, args.rlimit)
            for s in report.seeds:
                if s.run.outcome != "verified" or s.run.verified != run.verified:
                    names = ", ".join(sorted(f for f, success in s.run.functions.items() if not success)) or "unavailable"
                    log(f"FAIL [seeds] functions {names}; seed {s.seed}: {s.run.outcome}, {s.run.verified} verified: {s.run.headline}")
            sok = seeds_ok(report.seeds, run.verified)
            failed |= not sok
            passed = sum(1 for s in report.seeds if s.run.outcome == "verified" and s.run.verified == run.verified)
            log(f"      Z3 seed stability: {passed}/{len(args.seeds)} seeds verified {run.verified} items "
                f"({'OK' if sok else 'FAIL'}, {len(args.seeds) - passed} failed), worst whole-crate SMT {max(s.run.smt_ms for s in report.seeds)} ms")
            (micros, name), seed = max((s.run.slowest_function, s.seed) for s in report.seeds)
            if name:
                log(f"      slowest function: {name}, {micros / 1000:.3f} ms (seed {seed})")
            if args.module:
                worst = max(s.run.module_smt_ms.get(args.module, 0) for s in report.seeds)
                log(f"      {args.module}: worst module SMT {worst} ms (whole crate checked on every seed)")
    else:
        log("[3/5] verification: skipped (prerequisite failed)" if failed else "[3/5] verification: skipped (use --verify)")

    if args.mutations and verus:
        mutants, merrs = load_mutants(cfg, sources)
        for e in merrs:
            log(f"FAIL [mutants] {e}")
        failed |= bool(merrs)
        if not baseline_ok or merrs:
            log("FAIL [mutants] prerequisites failed")
        elif mutants:
            if args.module:
                mutants = [m for m in mutants if module_path(m.file) == args.module]
                if not mutants:
                    log(f"FAIL no mutants for module {args.module}")
                    return 2
                report.mutation_filter += f" (module `{args.module}`)"
            if args.mutation_shard != (1, 1):
                index, total = args.mutation_shard
                report.mutation_filter += f" (shard {index}/{total} of {len(mutants)} mutants)"
                log(f"mutation selection{report.mutation_filter}")
                mutants = partition_mutants(mutants, args.mutation_shard)
            start = time.monotonic()
            results = run_mutations(verus, cfg, mutants, args.jobs, args.verify_mode, sources)
            report.mutations = results
            for x in results:
                note = "" if x.verdict == "killed" else f"  <-- {x.verdict.upper()}: {x.run.headline or x.run.outcome}"
                log(f"      {x.mutant.id}: {x.verdict} ({x.scope}, {x.run.seconds:.2f}s){note}")
            killed = sum(1 for x in results if x.verdict == "killed")
            failed |= killed != len(results)
            log(f"[4/5] mutation non-vacuity: {mutation_summary(results)} in {time.monotonic() - start:.1f}s "
                f"({'OK' if killed == len(results) else 'FAIL'})")
        else:
            log("[4/5] mutation non-vacuity: FAIL (no valid mutants)")
    else:
        log("[4/5] mutation non-vacuity: skipped (use --mutations)")

    if args.sweep and verus and baseline_ok:
        production, _ = module_files({f: _scan_file_detail(f, src, f == "lib.rs") for f, src in sources.items()})
        sites = [m for f, src in sources.items() if f in production
                 for m in enumerate_sites(f, src, args.kinds) if not args.module or m.site_module == args.module]
        results = run_mutations(verus, cfg, sites, args.jobs, args.verify_mode, sources)
        sweep = render_sweep(results)
        print(sweep, end="")
        if args.out:
            args.out.write_text(sweep, encoding="utf-8")
        failed |= any(x.verdict == "error" for x in results)

    if args.receipt:
        report.intents = sorted(p.relative_to(cfg.root).as_posix() for p in cfg.root.glob(cfg.intent_glob)
                                if "TEMPLATE" not in p.name)
        Path(args.receipt).write_text(render_receipt(report), encoding="utf-8")
        log(f"[5/5] receipt written to {args.receipt}")
    else:
        log("[5/5] receipt: skipped (use --receipt <path>)")

    log("FAILED" if failed else "OK")
    return 1 if failed else 0


# --------------------------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------------------------

# The project whose kernel and mutants the self-test also checks (set by main()).
SELF_TEST_CONFIG: Config | None = None

GOOD_LIB = """\
//! Docs mention unsafe, admit(), assume(x) and verifier::external in comments only.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(verus_keep_ghost, allow(missing_docs))]

pub mod smoke;
"""

GOOD_MOD = """\
//! Smoke.
#[cfg(not(verus_keep_ghost))]
use vstd::prelude::verus;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

verus! {

/// A comment saying admit() and unsafe and #[verifier::external] is harmless.
pub open spec fn double(n: int) -> int { n * 2 }

pub fn id(x: u64) -> (r: u64)
    ensures r == x,
{
    // assume(false); unsafe { }
    /* nested /* assume(true) */ admit() */
    let _msg = "unsafe admit() assume(x) #[verifier::external]";
    let _raw = r#"admit() "quoted" unsafe"#;
    let _c = '"';
    x
}

} // verus!

#[cfg(test)]
mod tests {
    use super::id;

    fn helper() -> &'static str { "}" }

    #[test]
    fn works() {
        unsafe { let _ = 1; }
        assert_eq!(id(3), 3, "id");
        let _ = helper();
        if true { let _ = '}'; }
    }
}
"""


def _rules(sources: dict[str, str]) -> set[str]:
    return {v.rule for v in scan_sources(sources)}


def _with_item(body: str) -> dict[str, str]:
    return {"lib.rs": GOOD_LIB, "smoke.rs": GOOD_MOD.replace("pub open spec fn double", body + "\npub open spec fn double", 1)}


def _outside(item: str) -> dict[str, str]:
    return {"lib.rs": GOOD_LIB, "smoke.rs": GOOD_MOD.replace("} // verus!", "} // verus!\n" + item, 1)}


def _project_config(test: unittest.TestCase) -> Config:
    if SELF_TEST_CONFIG is None:
        test.skipTest("no project config (pass --config) and no bundled example next to this script")
    return SELF_TEST_CONFIG


class LexerTests(unittest.TestCase):
    def test_comments_and_strings_are_dropped(self) -> None:
        toks = texts(tokenize('a /* x /* y */ z */ b // c\n"d" r#"e"# \'f\' \'g r"h"'))
        self.assertEqual(toks, ["a", "b", '""', '""', "''", "'g", '""'])

    def test_lifetimes_and_chars(self) -> None:
        self.assertEqual(texts(tokenize("&'a str '\\n' '}'")), ["&", "'a", "str", "''", "''"])

    def test_line_numbers(self) -> None:
        toks = tokenize("a\n/* \n */ b\n\"x\ny\" c")
        self.assertEqual([(t.text, t.line) for t in toks], [("a", 1), ("b", 3), ('""', 4), ("c", 5)])

    def test_unterminated_is_an_error(self) -> None:
        for bad in ("/* x", '"x', 'r#"x"'):
            with self.assertRaises(LexError):
                tokenize(bad)


class AntiCheatTests(unittest.TestCase):
    def test_good_crate_has_no_violations(self) -> None:
        self.assertEqual(scan_sources({"lib.rs": GOOD_LIB, "smoke.rs": GOOD_MOD}), [])

    def test_banned_calls(self) -> None:
        for name, snippet in {
            "admit": "pub proof fn p() { admit(); }",
            "admit spaced": "pub proof fn p() { admit ( ); }",
            "admit path": "pub proof fn p() { ::vstd::pervasive::admit(); }",
            "assume": "pub proof fn p() { assume(false); }",
            "assume_": "pub proof fn p() { assume_(false); }",
            "assume_specification": "pub assume_specification[ u8::clone ](x: &u8) -> u8;",
            "inline_air_stmt": "#[verifier::inline_air_stmt] pub proof fn p() {}",
        }.items():
            with self.subTest(name):
                self.assertIn("AC-CHEAT", _rules(_with_item(snippet)))

    def test_external_attributes_including_obfuscation(self) -> None:
        for name, attr in {
            "external": "#[verifier::external]",
            "external spaced": "#[ verifier :: external ]",
            "external multiline": "#[verifier\n::\nexternal]",
            "external old syntax": "#[verifier(external)]",
            "cfg_attr hidden": "#[cfg_attr(verus_keep_ghost, verifier::external)]",
        }.items():
            with self.subTest(name):
                rules = _rules(_with_item(attr + " pub fn f() {}"))
                self.assertTrue({"AC-EXTERNAL", "AC-CFG"} & rules, rules)
        for name in ("external_body", "external_fn_specification", "external_type_specification",
                     "external_trait_specification", "verifier_skip", "exec_allows_no_decreases_clause"):
            for form in (f"#[verifier::{name}]", f"#[verifier ( {name} )]", f"#[ verifier :: {name} ]"):
                with self.subTest(form):
                    self.assertIn("AC-CHEAT", _rules(_with_item(form + " pub fn f() {}")))

    def test_external_word_alone_is_fine(self) -> None:
        self.assertEqual(_rules(_with_item("pub open spec fn external(x: int) -> int { x }")), set())

    def test_items_outside_verus(self) -> None:
        for item in ("pub fn f() {}", "fn f() {}", "struct S;", "pub struct S { a: u8 }", "enum E { A }",
                     "trait T {}", "impl S { fn f() {} }", "const C: u8 = 1;", "static S: u8 = 1;",
                     "type T = u8;", "macro_rules! m { () => {} }", "pub(crate) fn f() {}", "extern crate x;"):
            with self.subTest(item):
                self.assertIn("AC-OUTSIDE", _rules(_outside(item)))

    def test_outside_items_are_reported_once_each_with_lines(self) -> None:
        found = scan_sources(_outside("pub fn a() {}\npub fn b() { let _ = [0; 3]; }"))
        self.assertEqual([v.rule for v in found], ["AC-OUTSIDE", "AC-OUTSIDE"])

    def test_outside_item_after_test_module_is_still_caught(self) -> None:
        sources = {"lib.rs": GOOD_LIB, "smoke.rs": GOOD_MOD + "\npub fn sneaky() {}\n"}
        self.assertEqual(_rules(sources), {"AC-OUTSIDE"})

    def test_allowed_outside_items(self) -> None:
        extra = "pub use crate::smoke::id;\nuse std::fmt;\npub(crate) mod inner;\n"
        self.assertEqual(_rules(_outside(extra)), set())

    def test_inline_module_body_is_scanned(self) -> None:
        self.assertIn("AC-OUTSIDE", _rules(_outside("mod m { pub fn f() {} }")))
        self.assertEqual(_rules(_outside("mod m { verus! { pub fn f() {} } }")), set())

    def test_test_module_is_exempt_and_brace_balanced(self) -> None:
        self.assertEqual(_rules(_outside('#[cfg(test)]\nmod tests { fn f() { let _ = "}"; let _ = \'}\'; } fn g() { unsafe {} } }')), set())
        self.assertIn("AC-OUTSIDE", _rules(_outside('#[cfg(test)]\nmod tests { fn f() { let _ = "}"; } }\npub fn leak() {}')))
        self.assertEqual(_rules(_outside("#[cfg(test)]\n#[allow(dead_code)]\nmod tests { fn f() {} }")), set())
        self.assertEqual(_rules(_outside("#[allow(dead_code)]\n#[cfg(test)]\nmod tests { fn f() {} }")), set())

    def test_nested_cfg_test_cannot_swallow_following_code(self) -> None:
        for snippet in (
            "pub struct S { #[cfg(test)] _t: u8, pub x: u64 }\n#[verifier::external]\npub fn evil() {}",
            "pub fn f(x: u64) -> u64 { match x { #[cfg(test)] 0 => 1, _ => 2 } }\n#[verifier::external]\npub fn evil() {}",
            "pub fn f(x: u64) -> u64 { let a = [#[cfg(test)] 1u64, x]; a[0] }\n#[verifier::external]\npub fn evil() {}",
        ):
            with self.subTest(snippet[:32]):
                rules = _rules(_with_item(snippet))
                self.assertIn("AC-EXTERNAL", rules)
                self.assertIn("AC-CFG", rules)

    def test_non_exact_cfg_test_is_not_exempt(self) -> None:
        self.assertIn("AC-OUTSIDE", _rules(_outside("#[cfg(any(test, feature = \"x\"))]\nfn f() {}")))

    def test_cfg_test_mod_file_is_skipped_without_shadowing_prod_mods(self) -> None:
        sources = {"lib.rs": GOOD_LIB + "#[cfg(test)]\nmod tests;\n", "smoke.rs": GOOD_MOD,
                   "tests.rs": "mod helper;\nfn f() { unsafe {} }\n", "tests/helper.rs": "fn h() { unsafe {} }\n"}
        self.assertEqual(scan_sources(sources), [])
        self.assertIn("AC-UNSAFE", _rules({**sources, "lib.rs": GOOD_LIB + "mod tests;\n"}))

        # Inline `mod wrapper { #[cfg(test)] mod evil; }` must NEVER exempt top-level `pub mod evil;`.
        inline_shadow = {
            "lib.rs": GOOD_LIB + "pub mod evil;\nmod wrapper { #[cfg(test)] mod evil; }\n",
            "smoke.rs": GOOD_MOD,
            "evil.rs": "pub fn unverified() {}\n",
            "wrapper/evil.rs": "fn test_only() { unsafe {} }\n",
        }
        self.assertIn("AC-OUTSIDE", _rules(inline_shadow))

        # Orphan `src/mod.rs` declaring `#[cfg(test)] mod evil;` must NEVER exempt `pub mod evil;`.
        orphan_shadow = {
            "lib.rs": GOOD_LIB + "pub mod evil;\n",
            "smoke.rs": GOOD_MOD,
            "mod.rs": "#[cfg(test)]\nmod evil;\n",
            "evil.rs": "pub fn unverified() {}\n",
        }
        self.assertIn("AC-OUTSIDE", _rules(orphan_shadow))

    def test_raw_identifier_obfuscation_is_caught(self) -> None:
        self.assertIn("AC-EXTERNAL", _rules(_with_item("#[verifier::r#external]\npub fn f() {}")))
        self.assertIn("AC-EXTERNAL", _rules(_with_item("#[r#verifier::external]\npub fn f() {}")))
        self.assertIn("AC-EXTERNAL", _rules(_with_item("#[cfg_attr(all(), verifier::r#external)]\npub fn f() {}")))
        self.assertIn("AC-CHEAT", _rules(_with_item("#[verifier::r#exec_allows_no_decreases_clause]\npub fn spin() { loop {} }")))
        self.assertIn("AC-CHEAT", _rules(_with_item("pub proof fn p() { r#admit(); }")))
        self.assertIn("AC-CFG", _rules(_with_item("#[cfg(r#verus_keep_ghost)]\npub fn f() {}")))
        self.assertIn("AC-PATH", _rules(_with_item('pub fn f() -> u64 { r#include!("../evil.rs") }')))
        self.assertIn("AC-PATH", _rules({"lib.rs": GOOD_LIB + '#[r#path = "../evil.rs"]\nmod x;\n', "smoke.rs": GOOD_MOD}))
        self.assertIn("AC-EXTERNAL", _rules({"lib.rs": GOOD_LIB, "smoke.rs": "#![verifier::r#external]\n" + GOOD_MOD}))

    def test_macro_rules_and_verus_alias_and_internal_attrs(self) -> None:
        self.assertIn("AC-CHEAT", _rules(_with_item("macro_rules! make_fn { ($id:ident) => { pub fn $id() {} }; }")))
        self.assertIn("AC-CHEAT", _rules(_with_item("#[verus::internal(external)]\npub fn f() {}")))
        self.assertIn("AC-CHEAT", _rules(_with_item("pub axiom fn lie() ensures false;")))
        self.assertIn("AC-OUTSIDE", _rules({"lib.rs": GOOD_LIB, "smoke.rs": "use core::stringify as verus;\nverus! {}\n"}))

    def test_cfg_divergence(self) -> None:
        for pred in ("verus_keep_ghost", "not(verus_keep_ghost)", "verus_only", "not(verus_only)",
                     "all(verus_keep_ghost, unix)", "any(verus_only, test)",
                     "debug_assertions", "not(debug_assertions)", "unix", "windows"):
            for target in ("pub fn f() {}", "use other::thing;"):
                with self.subTest(pred + target):
                    self.assertIn("AC-CFG", _rules(_outside(f"#[cfg({pred})]\n{target}")))
        self.assertIn("AC-CFG", _rules(_with_item("pub fn f() -> bool { cfg!(verus_keep_ghost) }")))
        self.assertIn("AC-CFG", _rules(_with_item("pub fn f() -> bool { cfg!(debug_assertions) }")))
        self.assertIn("AC-CFG", _rules(_with_item("#[cfg(debug_assertions)]\npub fn f() {}")))
        self.assertIn("AC-CFG", _rules({"lib.rs": GOOD_LIB + "#[cfg(verus_keep_ghost)]\nuse vstd::other::*;\n", "smoke.rs": GOOD_MOD}))
        self.assertIn("AC-CFG", _rules({"lib.rs": GOOD_LIB + "#[cfg(not(verus_keep_ghost))]\nuse vstd::prelude::{verus, Seq};\n", "smoke.rs": GOOD_MOD}))
        self.assertIn("AC-CFG", _rules({"lib.rs": GOOD_LIB.replace("missing_docs", "dead_code"), "smoke.rs": GOOD_MOD}))
        self.assertIn("AC-CFG", _rules({"lib.rs": GOOD_LIB.replace("deny(clippy::unwrap_used, clippy::expect_used)", "deny(clippy::unwrap_used), allow(warnings)"), "smoke.rs": GOOD_MOD}))
        self.assertIn("AC-CFG", _rules({"lib.rs": "#![cfg(test)]\npub mod smoke;\n", "smoke.rs": GOOD_MOD}))

    def test_cfg_in_comments_and_strings_is_fine(self) -> None:
        self.assertEqual(_rules(_with_item('// cfg(verus_only)\npub open spec fn s() -> int { 1 } /* cfg(not(verus_keep_ghost)) */')), set())

    def test_unsafe(self) -> None:
        self.assertIn("AC-UNSAFE", _rules(_with_item("pub fn f() { unsafe { } }")))
        self.assertIn("AC-UNSAFE", _rules(_with_item("pub unsafe fn f() { }")))
        self.assertIn("AC-UNSAFE", _rules({"lib.rs": GOOD_LIB.replace("#![forbid(unsafe_code)]", ""), "smoke.rs": GOOD_MOD}))
        self.assertIn("AC-UNSAFE", _rules({"lib.rs": GOOD_LIB.replace("#![forbid(unsafe_code)]", "// #![forbid(unsafe_code)]"), "smoke.rs": GOOD_MOD}))
        self.assertIn("AC-UNSAFE", _rules({"lib.rs": GOOD_LIB.replace("#![forbid(unsafe_code)]", "#![deny(unsafe_code)]"), "smoke.rs": GOOD_MOD}))
        self.assertIn("AC-UNSAFE", _rules({"lib.rs": "mod inner { #![forbid(unsafe_code)] }\npub mod smoke;\n", "smoke.rs": GOOD_MOD}))

    def test_path_and_include(self) -> None:
        self.assertIn("AC-PATH", _rules({"lib.rs": GOOD_LIB + '#[path = "../../x.rs"]\nmod x;\n', "smoke.rs": GOOD_MOD}))
        self.assertIn("AC-PATH", _rules({"lib.rs": GOOD_LIB + '#[cfg_attr(all(), path = "../../x.rs")]\nmod x;\n', "smoke.rs": GOOD_MOD}))
        self.assertIn("AC-PATH", _rules(_outside('include!("x.rs");')))
        self.assertIn("AC-PATH", _rules(_outside("use core::include as inc;")))
        self.assertEqual(_rules(_with_item("pub fn ok(include: bool) -> bool { include }")), set())

    def test_missing_crate_root(self) -> None:
        self.assertTrue(scan_sources({"smoke.rs": GOOD_MOD}))

    def test_project_kernel_is_clean(self) -> None:
        self.assertEqual(check_anticheat(_project_config(self)), [])

    def test_build_script_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pdd-selftest-") as tmp:
            crate = Path(tmp) / "k"
            (crate / "src").mkdir(parents=True)
            (crate / "src" / "lib.rs").write_text(GOOD_LIB, encoding="utf-8")
            (crate / "src" / "smoke.rs").write_text(GOOD_MOD, encoding="utf-8")
            cfg = parse_config({"crate_dir": "k", "lockfile": "Cargo.lock", "mutants_dir": "m", "intent_glob": "*.md",
                                "tcb_doc": "t.md", "min_verified": 1}, None, Path(tmp))
            self.assertEqual(check_anticheat(cfg), [])
            (crate / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
            self.assertEqual({v.rule for v in check_anticheat(cfg)}, {"AC-PATH"})


class ConfigTests(unittest.TestCase):
    base = {"crate_dir": "crates/k", "lockfile": "Cargo.lock", "mutants_dir": "docs/pdd/mutants",
            "intent_glob": "docs/pdd/INTENT-*.md", "tcb_doc": "docs/proofs/tcb-axioms.md", "min_verified": 3}

    def test_paths_resolve_against_root_key_then_cwd(self) -> None:
        cwd = Path("/work").resolve()
        cfg = parse_config({**self.base, "root": "../.."}, Path("/repo/docs/pdd/pdd-kit.json"), cwd)
        self.assertEqual(cfg.root, Path("/repo").resolve())
        self.assertEqual(cfg.lib_rs, Path("/repo").resolve() / "crates/k/src/lib.rs")
        self.assertEqual(cfg.name, "k")
        self.assertEqual(parse_config(self.base, Path("/repo/pdd-kit.json"), cwd).root, cwd)
        self.assertEqual(parse_config({**self.base, "root": ".."}, None, cwd, Path("/x")).root, Path("/x").resolve())

    def test_toolchain_and_installer_default_to_the_kit(self) -> None:
        cfg = parse_config(self.base, None, Path("/work"))
        self.assertEqual((cfg.toolchain, cfg.installer),
                         (SCRIPT_DIR / "verus-toolchain.json", SCRIPT_DIR / "pdd-install-verus.sh"))
        cfg = parse_config({**self.base, "toolchain": "tc.json", "name": "my-kernel"}, None, Path("/work"))
        self.assertEqual((cfg.toolchain.name, cfg.name), ("tc.json", "my-kernel"))

    def test_bad_configs_fail_loudly(self) -> None:
        for bad in ([], {k: v for k, v in self.base.items() if k != "crate_dir"}, {**self.base, "crate_dri": "x"},
                    {**self.base, "min_verified": 0}, {**self.base, "min_verified": "3"}, {**self.base, "min_verified": True},
                    {**self.base, "lockfile": ""}, {**self.base, "root": 3}):
            with self.subTest(str(bad)[:60]), self.assertRaises(ConfigError):
                parse_config(bad, None, Path("/work"))
        self.assertEqual(parse_config({**self.base, "_comment": "ok"}, None, Path("/work")).min_verified, 3)

    def test_discovery_order(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pdd-selftest-") as tmp:
            root = Path(tmp)
            self.assertIsNone(find_config(root))
            (root / "docs" / "pdd").mkdir(parents=True)
            (root / "docs" / "pdd" / "pdd-kit.json").write_text("{}", encoding="utf-8")
            self.assertEqual(find_config(root), root / "docs" / "pdd" / "pdd-kit.json")
            (root / "pdd-kit.json").write_text("{}", encoding="utf-8")
            self.assertEqual(find_config(root), root / "pdd-kit.json")
            with self.assertRaises(ConfigError):
                load_config(None, root / "docs")


class LockstepTests(unittest.TestCase):
    manifest = {"vstd_version": "0.0.0-2026-11-29-0413"}
    lock = '[[package]]\nname = "vstd"\nversion = "0.0.0-2026-11-29-0413"\n'

    def test_match(self) -> None:
        toml = '[dependencies]\nvstd = "=0.0.0-2026-11-29-0413"\n'
        self.assertEqual(check_lockstep(toml, self.lock, self.manifest), [])
        table = '[dependencies]\nvstd = { version = "=0.0.0-2026-11-29-0413", default-features = false }\n'
        self.assertEqual(check_lockstep(table, self.lock, self.manifest), [])

    def test_drift_and_loose_pins(self) -> None:
        self.assertTrue(check_lockstep('[dependencies]\nvstd = "=0.0.0-2026-11-22-0344"\n', self.lock, self.manifest))
        self.assertTrue(check_lockstep('[dependencies]\nvstd = "0.0.0-2026-11-29-0413"\n', self.lock, self.manifest))
        self.assertTrue(check_lockstep('[dependencies]\nvstd = { version = "=0.0.0-2026-11-29-0413", path = "../fake" }\n', self.lock, self.manifest))
        self.assertTrue(check_lockstep('[dev-dependencies]\nvstd = "=0.0.0-2026-11-29-0413"\n', self.lock, self.manifest))
        toml = '[dependencies]\nvstd = "=0.0.0-2026-11-29-0413"\n'
        self.assertTrue(check_lockstep(toml, self.lock.replace("11-29-0413", "11-22-0344"), self.manifest))
        self.assertTrue(check_lockstep(toml, self.lock + self.lock.replace("11-29-0413", "11-22-0344"), self.manifest))

    def test_version_parse(self) -> None:
        self.assertEqual(parse_verus_version("Verus\n  Version: 0.2026.11.29.f823b28\n  Profile: release\n"), "0.2026.11.29.f823b28")
        self.assertIsNone(parse_verus_version("nothing"))

    def test_project_lockstep(self) -> None:
        cfg = _project_config(self)
        manifest = json.loads(cfg.toolchain.read_text(encoding="utf-8"))
        self.assertEqual(check_lockstep((cfg.crate_dir / "Cargo.toml").read_text(encoding="utf-8"),
                                        cfg.lockfile.read_text(encoding="utf-8"), manifest), [])


class MutantTests(unittest.TestCase):
    sources = {"smoke.rs": "fn a() { x + 1 }\nfn b() { y + 1 }\n"}

    def check(self, mutant: dict, doc_extra: dict | None = None) -> tuple[list[Mutant], list[str]]:
        base = {"id": "m1", "file": "smoke.rs", "find": "x + 1", "replace": "x + 2", "why": "w"}
        return validate_mutant_doc({"mutants": [{**base, **mutant}], **(doc_extra or {})}, "t.json", self.sources)

    def test_valid_mutant(self) -> None:
        mutants, errors = self.check({})
        self.assertEqual((len(mutants), errors), (1, []))

    def test_stale_ambiguous_and_noop_mutants_fail(self) -> None:
        self.assertIn("0 times", self.check({"find": "z + 1"})[1][0])
        self.assertIn("2 times", self.check({"find": "+ 1"})[1][0])
        self.assertTrue(self.check({"replace": "x + 1"})[1])
        self.assertTrue(self.check({"file": "nope.rs"})[1])
        self.assertTrue(self.check({"file": "../smoke.rs"})[1])
        self.assertTrue(self.check({"why": ""})[1])
        self.assertTrue(self.check({"id": 3})[1])

    def test_deletion_mutant_is_allowed(self) -> None:
        self.assertEqual(self.check({"replace": ""})[1], [])

    def test_witness_names_exactly_one_function_of_the_file(self) -> None:
        mutants, errors = self.check({"witness": "a"})
        self.assertEqual((mutants[0].witness, errors), ("a", []))
        self.assertEqual(self.check({})[0][0].witness, "")
        self.assertIn("defined 0 times", self.check({"witness": "c"})[1][0])
        twice = {"smoke.rs": self.sources["smoke.rs"] + "fn a() {}\n"}
        doc = {"mutants": [{"id": "m1", "file": "smoke.rs", "find": "x + 1", "replace": "x", "why": "w", "witness": "a"}]}
        self.assertIn("defined 2 times", validate_mutant_doc(doc, "t.json", twice)[1][0])
        for bad in ("", "a b", "a::b", "*a", 3):
            self.assertIn("function name", self.check({"witness": bad})[1][0])
        root = {"lib.rs": "fn a() { x + 1 }\n"}
        doc["mutants"][0]["file"] = "lib.rs"
        self.assertIn("module file", validate_mutant_doc(doc, "t.json", root)[1][0])

    def test_kind_is_checked_and_contract_mutants_need_a_witness(self) -> None:
        self.assertEqual(self.check({"kind": "exec"})[0][0].kind, "exec")
        self.assertEqual(self.check({"kind": "contract", "witness": "a"})[1], [])
        self.assertEqual(self.check({"kind": "overclaim", "witness": "b", "find": "y + 1"})[1], [])
        self.assertIn("`kind`", self.check({"kind": "spec"})[1][0])
        self.assertIn("`kind`", self.check({"kind": 1})[1][0])
        for kind in ("contract", "overclaim"):
            self.assertIn("caller-facing `witness`", self.check({"kind": kind})[1][0])

    def test_source_module_paths(self) -> None:
        self.assertEqual([module_path(f) for f in ("smoke.rs", "a/b.rs", "a/mod.rs", "lib.rs", "main.rs")],
                         ["smoke", "a::b", "a", None, None])

    def test_bad_documents(self) -> None:
        for doc in ({}, {"mutants": []}, {"mutants": ["x"]}, []):
            self.assertTrue(validate_mutant_doc(doc, "t.json", self.sources)[1])

    def test_project_mutants_are_valid(self) -> None:
        mutants, errors = load_mutants(_project_config(self))
        self.assertEqual(errors, [])
        self.assertTrue(mutants)


class VerusClassificationTests(unittest.TestCase):
    def ok_json(self, errors: int = 0, verified: int = 7) -> dict:
        return {"verification-results": {"success": errors == 0, "verified": verified, "errors": errors,
                                         "is-verifying-entire-crate": True},
                "times-ms": {"total": 240, "smt": {"total": 3}}}

    def test_verified(self) -> None:
        run = classify_run(0, self.ok_json(), "")
        self.assertEqual((run.outcome, run.verified, run.total_ms, run.smt_ms), ("verified", 7, 240, 3))
        self.assertEqual(verdict_for(run), "survived")

    @staticmethod
    def diagnostic(msg, code=None):
        return json.dumps({"level": "error", "message": msg, "code": code}) + "\n"

    def test_verification_error_kills(self) -> None:
        run = classify_run(1, self.ok_json(errors=1), self.diagnostic("postcondition not satisfied"))
        self.assertEqual((run.outcome, verdict_for(run)), ("verification-error", "killed"))
        self.assertEqual(run.headline, "postcondition not satisfied")

    def test_resource_limit_alone_is_not_a_kill(self) -> None:
        rlimit = self.diagnostic("function body check: resource limit (rlimit) exceeded; consider rerunning")
        tail = self.diagnostic("aborting due to 1 previous error")
        run = classify_run(1, self.ok_json(errors=1), rlimit + tail)
        self.assertEqual((run.outcome, verdict_for(run)), ("resource-limit", "error"))
        self.assertIn("rlimit", run.headline)
        mixed = classify_run(1, self.ok_json(errors=2), rlimit + self.diagnostic("assertion failed") + tail)
        self.assertEqual((mixed.outcome, verdict_for(mixed)), ("verification-error", "killed"))
        mixed.functions = {"m::lemma": False}
        m = Mutant("x", "m.rs", "0", "1", "w", "t", "lemma")
        self.assertEqual(judge(m, mixed).verdict, "error")
        mixed.timeouts = ("other",)
        self.assertEqual(judge(m, mixed).verdict, "killed")

    def test_compile_error_is_an_invalid_mutant(self) -> None:
        data = self.ok_json(errors=0, verified=0)
        data["verification-results"]["success"] = False
        run = classify_run(1, data, "error: expected an expression\n")
        self.assertEqual((run.outcome, verdict_for(run)), ("compile-error", "invalid"))

    def test_missing_json_is_a_tool_error(self) -> None:
        run = classify_run(255, None, "error: `--verify-root` is not allowed with `--no-cheating`")
        self.assertEqual((run.outcome, verdict_for(run)), ("tool-error", "error"))

    def test_partial_verification_is_not_verified(self) -> None:
        data = self.ok_json()
        data["verification-results"]["is-verifying-entire-crate"] = False
        self.assertEqual(classify_run(0, data, "").outcome, "tool-error")

    def test_partial_failure_and_mixed_compiler_errors_never_kill(self) -> None:
        data = self.ok_json(errors=1)
        data["verification-results"]["is-verifying-entire-crate"] = False
        self.assertEqual(verdict_for(classify_run(1, data, self.diagnostic("assertion failed"))), "error")
        errs = self.diagnostic("assertion failed") + self.diagnostic("mismatched types", {"code": "E0308"})
        self.assertEqual(verdict_for(classify_run(1, self.ok_json(errors=1), errs)), "invalid")
        self.assertEqual(verdict_for(classify_run(1, self.ok_json(errors=1), "")), "error")

    def test_nonzero_exit_without_errors_is_not_verified(self) -> None:
        self.assertNotEqual(classify_run(1, self.ok_json(), "").outcome, "verified")

    def test_json_after_noise(self) -> None:
        self.assertEqual(parse_verus_json('warning: x\n{"a": 1}\n'), {"a": 1})
        self.assertIsNone(parse_verus_json("no json here"))

    def test_cross_module_failure_requires_the_exact_witness(self) -> None:
        m = Mutant("x", "a.rs", "0", "1", "edit public spec", "test")
        bad = VerusRun("verification-error", 1, errors=1, functions={"a::lemma": True, "b::lemma": False})
        self.assertEqual(judge(m, bad).verdict, "killed")
        self.assertEqual(judge(dataclasses.replace(m, witness="lemma"), bad).verdict, "survived")
        self.assertEqual(judge(dataclasses.replace(m, witness="missing"), bad).verdict, "invalid")
        self.assertEqual(judge(dataclasses.replace(m, file="b.rs", witness="lemma"), bad).verdict, "killed")

    def test_unattributed_failure_inside_the_witness_is_inconclusive(self) -> None:
        # Verus records no failed function for `by (bit_vector)` / `integer_ring` obligations.
        text = "verus! {\nproof fn other()\n{ }\n\npub proof fn lemma(v: u8)\n    by (bit_vector)\n    ensures v & 3 <= 1,\n{ }\n\nproof fn later()\n{ }\n}\n"
        span = {"file_name": "src/a.rs", "line_start": 5, "line_end": 5, "is_primary": True}
        stderr = json.dumps({"level": "error", "message": "bitvector ensures not satisfied", "code": None,
                             "spans": [span, {**span, "line_start": 2, "line_end": 2, "is_primary": False}]})
        run = classify_run(1, self.ok_json(errors=1), stderr)
        self.assertEqual(run.failures, (("bitvector ensures not satisfied", "src/a.rs", 5, 5),))
        self.assertEqual(function_lines(text, "lemma"), (5, 9))
        self.assertIsNone(function_lines(text, "missing"))
        run.functions = {"a::other": True, "a::lemma": True, "a::later": True}
        run.function_modules = {path: "a" for path in run.functions}
        m = Mutant("x", "a.rs", "0", "1", "overclaim", "test", "lemma")
        result = judge(m, run, text)
        self.assertEqual(result.verdict, "error")
        self.assertIn("src/a.rs:5", result.run.headline)
        self.assertIn("inconclusive", result.run.headline)
        # The same diagnostic is no evidence about a neighbour, in another file, or without source.
        for witness, file in (("other", "a.rs"), ("later", "a.rs")):
            clean = judge(dataclasses.replace(m, witness=witness, file=file), run, text)
            self.assertEqual((clean.verdict, clean.run.headline), ("survived", f"a::{witness} still verifies"))
        run.functions["b::lemma"], run.function_modules["b::lemma"] = True, "b"
        self.assertEqual(judge(dataclasses.replace(m, file="b.rs"), run, text).verdict, "survived")
        self.assertEqual(judge(m, run).verdict, "survived")
        # It never upgrades anything to a kill, and a recorded failure is still required for one.
        run.functions["a::lemma"] = False
        self.assertEqual(judge(m, run, text).verdict, "killed")

    def test_seed_range(self) -> None:
        self.assertEqual(list(seed_range("20")), list(seed_range("1..20")))
        self.assertEqual(list(seed_range("3..=5")), [3, 4, 5])
        for bad in ("..=5", "1..=", "1..==2", "1=..2"):
            with self.assertRaises(argparse.ArgumentTypeError):
                seed_range(bad)
        self.assertEqual(list(seed_range("0")), [])
        self.assertEqual(list(seed_range("0..2")), [0, 1, 2])
        for bad in ("3..1", "-1", "1.5", "1...2", "4294967296"):
            with self.assertRaises(argparse.ArgumentTypeError):
                seed_range(bad)

    def test_seed_stability(self) -> None:
        self.assertEqual(seed_args(7), ["--smt-option", "smt.random_seed=7"])
        ok = [SeedResult(s, VerusRun("verified", 0, verified=12)) for s in (1, 2)]
        self.assertTrue(seeds_ok(ok, 12))
        self.assertFalse(seeds_ok(ok, 13))
        self.assertFalse(seeds_ok([], 12))
        flaky = ok + [SeedResult(3, VerusRun("resource-limit", 1, verified=11, errors=1))]
        self.assertFalse(seeds_ok(flaky, 12))


class SweepTests(unittest.TestCase):
    def test_regions_and_source_offsets(self) -> None:
        source = r'''// λ ◆ + 0
verus! {
pub open spec fn spec_test(x: int) -> int
    decreases 2 - x,
{ if x <= 2 { x + 1 } else { 0 } }

pub proof fn lemma(x: int) requires x < 1, { assert(x < 2); }
pub fn exec_test(x: u64) -> (r: u64)
    ensures r == if x > 0 { x - 1 } else { 0 },
{
    let _s = r#"assert(x + 2); && ||"#;
    proof { assert(x < 0); }
    assert forall|i: int| i < 2 implies i + 1 <= 2 by { }
    reveal_with_fuel(spec_test, 2);
    broadcast use group;
    while x > 1
        invariant x <= 2,
        decreases x - 1,
    { break; }
    x - 1u64
}
}
#[cfg(test)]
mod tests { verus! { fn hidden() { 0 + 2 } } }
'''
        ms = enumerate_sites("kernel.rs", source, {"exec", "spec"})
        self.assertEqual([m.find for m in ms if m.kind == "exec"], [">", "1", "-", "1u64"])
        self.assertEqual([m.find for m in ms if m.kind == "spec"],
                         ["<=", "2", "+", "1", "0", "==", ">", "0", "-", "1", "0"])
        for m in ms:
            self.assertEqual(source[m.offset:m.offset+len(m.find)], m.find)
            self.assertNotEqual(changed_source(source, m), source)
        self.assertEqual(ms[-1].replace, "0u64")
        self.assertEqual(len({m.id for m in ms}), len(ms))

    def test_joint_punctuation_and_module_names(self) -> None:
        source = """mod nested { verus! { spec fn foo(a: int, b: int) -> bool {
            a != b && (a < b || a >= b) ==> a * b / 2 == 0
        } } }"""
        found = enumerate_sites("lib.rs", source, {"spec"})
        self.assertEqual([m.find for m in found], ["!=", "&&", "<", "||", ">=", "*", "/", "2", "==", "0"])
        self.assertEqual({m.site_module for m in found}, {"nested"})
        self.assertFalse(enumerate_sites("lib.rs", source, {"exec"}))

    def test_nested_proof_clauses_types_and_literals(self) -> None:
        source = """verus! {
          fn f(x: u64) -> u64 {
            let item: Option<u64> = Some(1u64);
            let pair = (0u8, 2u8);
            let value = pair.0;
            assert forall|i: int| { i < 1 } implies { i <= 1 } by { assert(1 == 1); }
            while x > 0 invariant if x == 2 { x >= 1 } else { x <= 2 },
                decreases x - 1, { break; }
            x / 2u64
          }
        }"""
        sites = enumerate_sites("m.rs", source, {"exec"})
        self.assertEqual([m.find for m in sites], ["1u64", "0u8", "2u8", ">", "0", "/", "2u64"])
        self.assertTrue(all(m.site_function == "f" for m in sites))

    def test_unary_operators_after_keywords_are_not_binary_sites(self) -> None:
        source = """verus! {
          fn f(x: &u64, n: i64) -> (r: i64)
              requires *x <= 1, -n < 2,
              ensures *x == 0 || r == n,
          { if *x == 0 { n } else { -n } }
        }"""
        found = [m.find for m in enumerate_sites("m.rs", source, {"spec", "exec"})]
        self.assertEqual(found, ["<=", "1", "<", "2", "==", "0", "||", "==", "==", "0"])

    def test_exact_offsets_with_repeated_tokens(self) -> None:
        src = "verus! { fn f() -> u32 { 1 + 1 } }"
        first, _, second = enumerate_sites("lib.rs", src, {"exec"})
        self.assertIn("0 + 1", changed_source(src, first))
        self.assertIn("1 + 0", changed_source(src, second))
        with self.assertRaises(ValueError):
            changed_source(src.replace("1", "2"), first)


class RunnerTests(unittest.TestCase):
    def test_both_modes_compile_the_entire_mutant_and_restore_other_files(self) -> None:
        from unittest.mock import patch

        sources = {"lib.rs": GOOD_LIB.replace("pub mod smoke;", "pub mod smoke; pub mod caller;"),
                   "smoke.rs": GOOD_MOD, "caller.rs": GOOD_MOD}
        mutants = [Mutant(f, f, "x: u64", "x: u32", "changed signature", "list")
                   for f in ("smoke.rs", "caller.rs")]
        def verifier(binary, lib_rs, cwd, extra=None):
            self.assertEqual(lib_rs, Path("src/lib.rs"))
            self.assertEqual((cwd/lib_rs).read_text(), sources["lib.rs"])
            self.assertEqual(sum((cwd/"src"/f).read_text() != src for f,src in sources.items()), 1)
            self.assertFalse(any(a.startswith("--verify-") for a in extra or ()))
            return VerusRun("compile-error", 1, headline="caller type mismatch")
        with patch(__name__ + ".native_compiler", return_value=[]), patch(__name__ + ".run_verus", verifier):
            for mode in ("full", "fast"):
                results = run_mutations("verus", None, mutants, 1, mode, sources)
                self.assertEqual([r.verdict for r in results], ["invalid", "invalid"])
        self.assertIn("--no-cheating", VERUS_ARGS)

    def test_verifier_command_preserves_all_checks_on_every_path(self) -> None:
        from unittest.mock import patch
        output = json.dumps({"verification-results": {"success": True, "verified": 1, "errors": 0,
                                                       "is-verifying-entire-crate": True}})
        complete = subprocess.CompletedProcess([], 0, output, "")
        for extra in ([], ["--multiple-errors", "0", "--num-threads", "1"],
                      [*seed_args(7), "--rlimit", "2"], ["-V", "spinoff-all"]):
            with patch("subprocess.run", return_value=complete) as command:
                self.assertEqual(run_verus("verus", Path("src/lib.rs"), Path("."), extra).outcome, "verified")
            argv = command.call_args.args[0]
            self.assertEqual(argv.count("--no-cheating"), 1)
            self.assertFalse(set(argv) & {"--no-verify", "--no-lifetime", "--verify-module", "--verify-function"})

    def test_seed_cli(self) -> None:
        from contextlib import redirect_stderr
        from io import StringIO
        from unittest.mock import patch
        with patch.object(sys, "argv", ["pdd-check", "--seeds", "7..9", "--rlimit", "2", "--jobs", "3"]), \
                patch(__name__ + ".load_config"), patch(__name__ + ".run_gates", return_value=0) as gates:
            self.assertEqual(main(), 0)
            args = gates.call_args.args[1]
            self.assertEqual((list(args.seeds), args.rlimit, args.jobs), ([7, 8, 9], 2, 3))
        for args in (["--rlimit", "2"], ["--seeds", "4..2"], ["--seeds", "1", "--rlimit", "nan"], ["--jobs", "0"]):
            with patch.object(sys, "argv", ["pdd-check", *args]), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                main()
            self.assertEqual(error.exception.code, 2)

    def test_shards_are_disjoint_complete_and_stable(self) -> None:
        mutants = [Mutant(str(i), "a.rs", "0", "1", "change", "test") for i in range(18)]
        for count in (1, 4, 25):
            lanes = [partition_mutants(mutants, (i, count)) for i in range(1, count + 1)]
            self.assertCountEqual((m for lane in lanes for m in lane), mutants)
            self.assertLessEqual(max(map(len, lanes)) - min(map(len, lanes)), 1)
        for bad in ("0/1", "2/1", "0/0", "1.5/2"):
            with self.assertRaises(argparse.ArgumentTypeError):
                mutation_shard(bad)

    def test_compiler_maps_method_and_timeout_to_witness(self) -> None:
        m = Mutant("id", "m.rs", "0", "1", "edit", "test", "f")
        path = "m::T::f"
        run = VerusRun("verification-error", 1, errors=2, functions={path: False},
                       function_modules={path: "m"}, resource_limited=True, timeouts=("other",))
        self.assertEqual(judge(m, run).verdict, "killed")
        for timeout in ("f", None):
            run.timeouts = (timeout,)
            self.assertEqual(judge(m, run).verdict, "error")
        diag = {"message": "function body check: " + RLIMIT_MARK, "spans": [{
            "is_primary": True, "text": [{"text": "  pub proof fn other()", "highlight_start": 3,
                                          "highlight_end": 23}]}]}
        self.assertEqual(timeout_function(diag), "other")
        diag["spans"][0]["expansion"] = {"macro_decl_name": "example!"}
        self.assertIsNone(timeout_function(diag))

    def test_native_compile_error_cannot_kill(self) -> None:
        from unittest.mock import patch
        result = judge(Mutant("id", "a.rs", "0", "1", "edit", "test"), VerusRun("verification-error", 1, errors=1))
        native = subprocess.CompletedProcess([], 1, "", json.dumps({"level": "error", "message": "invalid types"}))
        with patch("subprocess.run", return_value=native):
            self.assertEqual(confirm_compiles(result, ["rustc"], Path(".")).verdict, "invalid")


class ReceiptTests(unittest.TestCase):
    def test_receipt_content(self) -> None:
        manifest = {"verus_version": "1", "z3_version": "4", "rustc_version": "1.100.0", "vstd_version": "v"}
        mutant = Mutant("m1", "smoke.rs", "a", "b", "w", "t.json", "lemma_id", "contract")
        killed = MutantResult(mutant, "killed", VerusRun("verification-error", 1, headline="error: postcondition not satisfied", seconds=0.45),
                              "witness `lemma_id`")
        report = Report(manifest=manifest, name="my-kernel", verus_version="1", z3="4",
                        verify=VerusRun("verified", 0, verified=7, total_ms=240, smt_ms=3),
                        seeds=[SeedResult(1, VerusRun("verified", 0, verified=7))],
                        static_files=2, mutations=[killed], intents=["docs/pdd/INTENT-smoke.md"], tcb_doc="docs/proofs/tcb-axioms.md")
        text = render_receipt(report)
        for needle in ("PDD receipt: `my-kernel`", "0 bypasses", "1/1 killed (1 with a witness, contract 1; rlimit-only 0)",
                       "| contract | `smoke.rs` | witness `lemma_id` | killed |", "7 verified", "`m1`",
                       "1/1 seeds verified", "INTENT-smoke.md", "tcb-axioms.md", "Z3 `4`"):
            self.assertIn(needle, text)
        report.violations = [Violation("AC-CHEAT", "smoke.rs", 3, "x")]
        self.assertIn("1 violation(s)", render_receipt(report))


def self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    skipped = len(result.skipped)
    target = ""
    if SELF_TEST_CONFIG and SELF_TEST_CONFIG.path:
        shown = SELF_TEST_CONFIG.path
        try:
            shown = shown.relative_to(Path.cwd().resolve())
        except ValueError:
            pass
        target = f"; project checks against {shown.as_posix()}"
    log(f"self-test: {'OK' if result.wasSuccessful() else 'FAILED'} ({result.testsRun} tests, {skipped} skipped{target})")
    return 0 if result.wasSuccessful() else 1


def main() -> int:
    global SELF_TEST_CONFIG
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true", help="run the built-in tests (no Verus needed)")
    ap.add_argument("--static-only", action="store_true", help="manifest lockstep + anti-cheat only (the default)")
    ap.add_argument("--verify", action="store_true", help="also run Verus and check its version")
    ap.add_argument("--seeds", type=seed_range, default=range(0), metavar="FIRST..LAST",
                    help="inclusive Z3 seed range (FIRST..=LAST means the same), or N for 1..N (implies --verify)")
    ap.add_argument("--rlimit", type=float, help="positive Verus resource limit for each seed")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="concurrent verifier processes")
    ap.add_argument("--verify-mode", choices=("fast", "full"), default="fast",
                    help="fast reuses per-worker scratch trees; full rebuilds each independently")
    ap.add_argument("--sweep", action="store_true", help="explore operator mutations in spec and exec regions")
    ap.add_argument("--kinds", default="spec,exec", help="comma-separated sweep regions (spec,exec)")
    ap.add_argument("--module", help="filter mutation/sweep sites; seed gate retains whole-crate coverage")
    ap.add_argument("--out", type=Path, help="write the Markdown sweep report")
    ap.add_argument("--mutation-shard", type=mutation_shard, default=(1, 1), metavar="INDEX/TOTAL",
                    help="run one disjoint lane of the validated mutant list (1-based)")
    ap.add_argument("--mutations", action="store_true", help="also run the mutation non-vacuity gate")
    ap.add_argument("--receipt", metavar="PATH", help="write the Markdown PDD receipt")
    ap.add_argument("--verus-bin", help=f"verus binary (default: ${VERUS_BIN_ENV}, then the pinned installer)")
    ap.add_argument("--root", type=Path, help="project root (default: the config's `root`, else the current directory)")
    ap.add_argument("--config", type=Path, help=f"kit config (default: {' or '.join(CONFIG_CANDIDATES)} under the root)")
    args = ap.parse_args()
    if args.mutation_shard != (1, 1) and not args.mutations:
        ap.error("--mutation-shard requires --mutations")
    if args.jobs < 1:
        ap.error("--jobs must be positive")
    if args.rlimit is not None and (not args.seeds or not math.isfinite(args.rlimit) or args.rlimit <= 0):
        ap.error("--rlimit requires --seeds and a finite positive limit")
    args.kinds = set(args.kinds.split(","))
    if not args.kinds <= {"spec", "exec"}:
        ap.error("--kinds accepts spec,exec")
    if args.out and not args.sweep:
        ap.error("--out requires --sweep")
    cwd = Path.cwd()
    if args.self_test:
        explicit = args.config or find_config(args.root or cwd)
        target = explicit or (BUNDLED_EXAMPLE_CONFIG if BUNDLED_EXAMPLE_CONFIG.is_file() else None)
        if target is not None:
            try:
                SELF_TEST_CONFIG = load_config(target, cwd, args.root if explicit else None)
            except ConfigError as exc:
                log(f"FAIL [config] {exc}")
                return 1
        return self_test()
    try:
        cfg = load_config(args.config, cwd, args.root)
    except ConfigError as exc:
        log(f"FAIL [config] {exc}")
        return 2
    try:
        return run_gates(cfg, args)
    except (ConfigError, LexError, OSError) as exc:
        log(f"FAIL {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
