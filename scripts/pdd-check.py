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
                        optionally repeated under Z3 seeds 1..N (`--seeds N`)
  4. mutation runner    every declarative mutant must be killed by a verification error. A mutant
                        is first judged in the scope it names (its `witness` function, else the
                        module of its file); only a whole-crate `--no-cheating` run can say that a
                        mutant without a witness survived. A solver that only ran out of resources
                        (rlimit) never counts as a kill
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
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
CONFIG_CANDIDATES = ("pdd-kit.json", "docs/pdd/pdd-kit.json")
# The kit's own reference example; `--self-test` checks it when no project config is found.
BUNDLED_EXAMPLE_CONFIG = SCRIPT_DIR.parent / "examples" / "quota-guard" / "docs" / "pdd" / "pdd-kit.json"
VERUS_BIN_ENV = "PDD_VERUS_BIN"
VERUS_ARGS = ["--edition=2024", "--crate-type=lib", "--no-cheating", "--output-json"]
# Verus refuses `--verify-*` together with `--no-cheating`. A scoped run can therefore only ever
# report a kill; the baseline and every "survived" verdict of a whole-crate run keep `--no-cheating`.
SCOPED_ARGS = ["--edition=2024", "--crate-type=lib", "--output-json"]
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
            toks.append(Tok("str", '""', line))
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
            toks.append(Tok("str", '""', start_line))
        elif c == "'" or (c == "b" and src.startswith("'", i + 1)):
            q = i if c == "'" else i + 1
            if src.startswith("\\", q + 1):
                end = src.find("'", q + 3)
                if end < 0:
                    raise LexError(f"unterminated char literal (line {line})")
                toks.append(Tok("char", "''", line))
                i = end + 1
            elif src.startswith("'", q + 2) and not src.startswith("'", q + 1):
                toks.append(Tok("char", "''", line))
                i = q + 3
            elif m := _IDENT.match(src, q + 1):
                toks.append(Tok("lifetime", "'" + m.group(), line))
                i = m.end()
            else:
                toks.append(Tok("punct", "'", line))
                i = q + 1
        elif src.startswith("r#", i) and _IDENT.match(src, i + 2):
            m = _IDENT.match(src, i + 2)
            assert m is not None
            toks.append(Tok("ident", "r#" + m.group(), line))
            i = m.end()
        elif m := _IDENT.match(src, i):
            toks.append(Tok("ident", m.group(), line))
            i = m.end()
        elif m := _NUM.match(src, i):
            toks.append(Tok("num", m.group(), line))
            i = m.end()
        elif src.startswith("::", i):
            toks.append(Tok("punct", "::", line))
            i += 2
        else:
            toks.append(Tok("punct", c, line))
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


def scan_sources(sources: dict[str, str]) -> list[Violation]:
    """Scans a crate given as {path relative to src/: source}. `lib.rs` is the crate root.
    Only files reached exclusively via `#[cfg(test)] mod x;` from `lib.rs` are skipped; orphan
    files or inline test submodules can never exempt a production module."""
    if "lib.rs" not in sources:
        return [Violation("AC-UNSAFE", "lib.rs", 1, "crate root lib.rs not found")]

    parsed: dict[str, tuple[list[Violation], list[tuple[tuple[str, ...], str]], list[tuple[tuple[str, ...], str]]]] = {}
    for rel, src in sorted(sources.items()):
        parsed[rel] = _scan_file_detail(rel, src, rel == "lib.rs")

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
                    if cand in sources:
                        queue.append(cand)
        for mod_prefix, name in test_mods:
            for cand in _mod_candidates(rel, mod_prefix, name):
                test_only.add(cand)

    test_only -= prod_paths
    test_queue = [p for p in sorted(test_only) if p in sources]
    seen_test = set(test_queue)
    while test_queue:
        rel = test_queue.pop(0)
        _, prod_mods, test_mods = parsed[rel]
        for mod_prefix, name in prod_mods + test_mods:
            for cand in _mod_candidates(rel, mod_prefix, name):
                if cand not in prod_paths and cand not in seen_test:
                    test_only.add(cand)
                    if cand in sources:
                        seen_test.add(cand)
                        test_queue.append(cand)

    violations: list[Violation] = []
    for rel in sorted(sources):
        if Path(rel).as_posix() in test_only:
            continue
        violations.extend(parsed[rel][0])
    return violations


def load_sources(src_dir: Path) -> dict[str, str]:
    return {p.relative_to(src_dir).as_posix(): p.read_text(encoding="utf-8") for p in sorted(src_dir.rglob("*.rs"))}


def check_anticheat(cfg: Config) -> list[Violation]:
    violations = scan_sources(load_sources(cfg.src_dir))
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


def parse_verus_json(stdout: str) -> dict | None:
    start = stdout.find("{")
    if start < 0:
        return None
    try:
        return json.JSONDecoder().raw_decode(stdout[start:])[0]
    except ValueError:
        return None


def classify_run(rc: int, data: dict | None, stderr: str, scoped: bool = False) -> VerusRun:
    """`verification-error` = Verus ran the SMT solver and found a failing obligation. Anything
    that stops earlier (syntax, resolution, types) is a `compile-error`, never a kill. A solver
    that only ran out of resources proved nothing either way (`resource-limit`). Only a `scoped`
    run may succeed without covering the entire crate."""
    found = [ln.strip() for ln in stderr.splitlines() if ln.startswith("error") and "aborting due to" not in ln]
    proved_false = [ln for ln in found if RLIMIT_MARK not in ln]
    headline = next(iter(proved_false or found), "")
    if data is None or "verification-results" not in data:
        return VerusRun("tool-error", rc, headline=headline or stderr.strip()[:200])
    vr = data["verification-results"]
    times = data.get("times-ms", {})
    run = VerusRun(
        "verified", rc, verified=int(vr.get("verified", 0)), errors=int(vr.get("errors", 0)),
        total_ms=int(times.get("total", 0)), smt_ms=int(times.get("smt", {}).get("total", 0)),
        headline=headline, entire_crate=vr.get("is-verifying-entire-crate") is True,
    )
    # A `--verify-*` run prints no `success` field. Its scope verified when Verus checked at least
    # one function, met no error of any kind and exited cleanly.
    scope_verified = (scoped and "success" not in vr and run.verified > 0
                      and vr.get("encountered-error") is False and vr.get("encountered-vir-error") is False)
    if (vr.get("success") is True or scope_verified) and run.errors == 0 and rc == 0:
        if not run.entire_crate and not scoped:
            run.outcome, run.headline = "tool-error", "Verus did not verify the entire crate"
        return run
    run.outcome = "verification-error" if run.errors > 0 else "compile-error"
    if run.errors > 0 and found and not proved_false:
        run.outcome = "resource-limit"
    return run


def run_verus(verus: str, lib_rs: Path, cwd: Path, extra: list[str] | None = None,
              scope: list[str] | None = None) -> VerusRun:
    """Whole crate under `--no-cheating`, or only `scope` (`--verify-*` flags) without it."""
    start = time.monotonic()
    base = VERUS_ARGS if scope is None else [*SCOPED_ARGS, *scope]
    try:
        proc = subprocess.run([verus, *base, *(extra or []), str(lib_rs)], cwd=cwd, capture_output=True,
                              text=True, encoding="utf-8", timeout=VERUS_TIMEOUT_S, check=False)
    except subprocess.TimeoutExpired:
        return VerusRun("tool-error", -1, headline=f"verus timed out after {VERUS_TIMEOUT_S}s",
                        seconds=time.monotonic() - start)
    run = classify_run(proc.returncode, parse_verus_json(proc.stdout), proc.stderr, scoped=scope is not None)
    run.seconds = time.monotonic() - start
    return run


def resolve_verus(cfg: Config, explicit: str | None) -> str:
    for candidate in (explicit, os.environ.get(VERUS_BIN_ENV)):
        if candidate:
            return candidate
    proc = subprocess.run(["bash", str(cfg.installer), "--toolchain", str(cfg.toolchain)], capture_output=True,
                          text=True, encoding="utf-8", check=False)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"pdd-check: could not resolve a verus binary (set {VERUS_BIN_ENV} or --verus-bin)")
    return proc.stdout.strip().splitlines()[-1]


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
    witness: str = ""  # function whose proof must fail; empty = judge the module of `file`
    kind: str = ""  # exec | contract | overclaim (optional; contract and overclaim need a witness)


IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def module_path(file: str) -> str | None:
    """Module that a source file under src/ defines. `None` for the crate root."""
    parts = list(Path(file).with_suffix("").parts)
    if parts and parts[-1] == "mod":
        parts.pop()
    if not parts or parts in (["lib"], ["main"]):
        return None
    return "::".join(parts)


def mutant_scope(mutant: Mutant) -> tuple[str, list[str]] | None:
    """Label and Verus flags of the narrowest scope in which the mutant is judged first."""
    module = module_path(mutant.file)
    if module is None:
        return None
    if mutant.witness:
        return f"witness `{mutant.witness}`", ["--verify-only-module", module, "--verify-function", mutant.witness]
    return f"module `{module}`", ["--verify-module", module]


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


def load_mutants(cfg: Config) -> tuple[list[Mutant], list[str]]:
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


def run_mutant(verus: str, cfg: Config, mutant: Mutant) -> MutantResult:
    """A verification error in any scope is a kill. A declared witness is a claim: when that
    function still verifies, the mutant survived. Without a witness, a module that still
    verifies proves nothing, so the whole crate decides under `--no-cheating`."""
    with tempfile.TemporaryDirectory(prefix="pdd-mutant-") as tmp:
        work = Path(tmp)
        shutil.copytree(cfg.src_dir, work / "src")
        target = work / "src" / mutant.file
        target.write_text(target.read_text(encoding="utf-8").replace(mutant.find, mutant.replace, 1), encoding="utf-8")
        lib_rs = work / "src" / "lib.rs"
        scope = mutant_scope(mutant)
        if scope is not None:
            label, flags = scope
            run = run_verus(verus, lib_rs, work, scope=flags)
            if run.outcome == "verification-error" or mutant.witness:
                if run.outcome == "verified":
                    run.headline = f"{label} still verifies"
                return MutantResult(mutant, verdict_for(run), run, label)
        run = run_verus(verus, lib_rs, work)
    return MutantResult(mutant, verdict_for(run), run)


def run_mutations(verus: str, cfg: Config, mutants: list[Mutant]) -> list[MutantResult]:
    workers = max(1, min(len(mutants), os.cpu_count() or 1))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda m: run_mutant(verus, cfg, m), mutants))


# --------------------------------------------------------------------------------------------
# Z3 seed stability
# --------------------------------------------------------------------------------------------


def seed_args(seed: int) -> list[str]:
    return ["--smt-option", f"smt.random_seed={seed}"]


@dataclasses.dataclass
class SeedResult:
    seed: int
    run: VerusRun


def run_seeds(verus: str, cfg: Config, count: int) -> list[SeedResult]:
    """Whole crate under `--no-cheating` once per Z3 seed 1..=count. A proof that only holds for
    a lucky seed is brittle and will break on an unrelated change."""
    lib_rs = cfg.lib_rs.relative_to(cfg.root)
    workers = max(1, min(count, os.cpu_count() or 1))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        runs = list(pool.map(lambda s: run_verus(verus, lib_rs, cfg.root, seed_args(s)), range(1, count + 1)))
    return [SeedResult(s, r) for s, r in zip(range(1, count + 1), runs)]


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
    static_files: int = 0
    violations: list[Violation] = dataclasses.field(default_factory=list)
    mutations: list[MutantResult] | None = None
    intents: list[str] = dataclasses.field(default_factory=list)
    tcb_doc: str = ""


def mutation_summary(results: list[MutantResult]) -> str:
    killed = sum(1 for x in results if x.verdict == "killed")
    witnessed = sum(1 for x in results if x.mutant.witness)
    rlimit = sum(1 for x in results if x.run.outcome == "resource-limit")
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
    if r.verify is None:
        lines.append("| Verification | not run (no `--verify`) |")
    else:
        v = r.verify
        status = "PASS" if v.outcome == "verified" else f"**FAIL** ({v.outcome})"
        lines.append(f"| Verification | {status}: {v.verified} verified, {v.errors} errors, "
                     f"SMT {v.smt_ms} ms / total {v.total_ms} ms |")
    if r.seeds is not None:
        passed = sum(1 for s in r.seeds if s.run.outcome == "verified")
        failed = [str(s.seed) for s in r.seeds if s.run.outcome != "verified"]
        lines.append(f"| Z3 seed stability | {passed}/{len(r.seeds)} seeds verified"
                     f"{' (failed: ' + ', '.join(failed) + ')' if failed else ''} |")
    bypass = len(r.violations)
    lines.append(f"| Anti-cheat (static) | {'**' + str(bypass) + ' violation(s)**' if bypass else '0 bypasses'} "
                 f"({r.static_files} files) |")
    if r.mutations is None:
        lines.append("| Mutation non-vacuity | not run (no `--mutations`) |")
    else:
        lines.append(f"| Mutation non-vacuity | {mutation_summary(r.mutations)} |")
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
    manifest = json.loads(cfg.toolchain.read_text(encoding="utf-8"))
    report = Report(manifest=manifest, name=cfg.name, tcb_doc=cfg.tcb_doc)
    failed = False
    log(f"kernel crate {cfg.name} ({cfg.crate_dir.relative_to(cfg.root).as_posix() or '.'} under {cfg.root})")

    errors = check_lockstep((cfg.crate_dir / "Cargo.toml").read_text(encoding="utf-8"),
                            cfg.lockfile.read_text(encoding="utf-8"), manifest)
    for e in errors:
        log(f"FAIL [lockstep] {e}")
    failed |= bool(errors)
    log(f"[1/5] manifest lockstep: {'FAIL' if errors else 'OK'} (vstd =={manifest['vstd_version']})")

    report.violations = check_anticheat(cfg)
    report.static_files = len(load_sources(cfg.src_dir))
    for v in report.violations:
        log(f"FAIL {v}")
    failed |= bool(report.violations)
    log(f"[2/5] static anti-cheat: {'FAIL' if report.violations else 'OK'} "
        f"({report.static_files} files, {len(report.violations)} violations)")

    verus = None
    if args.verify or args.mutations or args.seeds:
        verus = resolve_verus(cfg, args.verus_bin)
        version = parse_verus_version(subprocess.run([verus, "--version"], capture_output=True, text=True,
                                                     check=False).stdout)
        report.verus_version = version
        report.z3 = z3_version(verus, manifest["z3_version"])
        if version != manifest["verus_version"]:
            log(f"FAIL [lockstep] verus --version is {version}, toolchain manifest says {manifest['verus_version']}")
            failed = True

    if (args.verify or args.seeds) and verus:
        run = run_verus(verus, cfg.lib_rs.relative_to(cfg.root), cfg.root, ["--time"])
        report.verify = run
        ok = run.outcome == "verified" and run.errors == 0 and run.verified >= cfg.min_verified
        if run.outcome != "verified":
            log(f"FAIL [verify] {run.outcome}: {run.headline}")
        elif run.verified < cfg.min_verified:
            log(f"FAIL [verify] only {run.verified} items verified, expected at least {cfg.min_verified}")
        failed |= not ok
        log(f"[3/5] verification: {'OK' if ok else 'FAIL'} ({run.verified} verified, {run.errors} errors, "
            f"SMT {run.smt_ms} ms, total {run.total_ms} ms)")
        if args.seeds:
            report.seeds = run_seeds(verus, cfg, args.seeds)
            for s in report.seeds:
                if s.run.outcome != "verified" or s.run.verified != run.verified:
                    log(f"FAIL [seeds] seed {s.seed}: {s.run.outcome}, {s.run.verified} verified: {s.run.headline}")
            sok = seeds_ok(report.seeds, run.verified)
            failed |= not sok
            passed = sum(1 for s in report.seeds if s.run.outcome == "verified" and s.run.verified == run.verified)
            log(f"      Z3 seed stability: {passed}/{args.seeds} seeds verified {run.verified} items "
                f"({'OK' if sok else 'FAIL'})")
    else:
        log("[3/5] verification: skipped (use --verify)")

    if args.mutations and verus:
        mutants, merrs = load_mutants(cfg)
        for e in merrs:
            log(f"FAIL [mutants] {e}")
        failed |= bool(merrs)
        baseline = run_verus(verus, cfg.lib_rs.relative_to(cfg.root), cfg.root)
        if baseline.outcome != "verified":
            log(f"FAIL [mutants] the unmutated crate does not verify ({baseline.outcome}): {baseline.headline}")
            failed = True
        elif mutants and not merrs:
            start = time.monotonic()
            results = run_mutations(verus, cfg, mutants)
            report.mutations = results
            for x in results:
                note = "" if x.verdict == "killed" else f"  <-- {x.verdict.upper()}: {x.run.headline}"
                log(f"      {x.mutant.id}: {x.verdict} ({x.scope}, {x.run.seconds:.2f}s){note}")
            killed = sum(1 for x in results if x.verdict == "killed")
            failed |= killed != len(results)
            log(f"[4/5] mutation non-vacuity: {mutation_summary(results)} in {time.monotonic() - start:.1f}s "
                f"({'OK' if killed == len(results) else 'FAIL'})")
        else:
            log("[4/5] mutation non-vacuity: FAIL (no valid mutants)")
    else:
        log("[4/5] mutation non-vacuity: skipped (use --mutations)")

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

    def test_scope_is_the_witness_else_the_module_else_the_crate(self) -> None:
        self.assertEqual([module_path(f) for f in ("smoke.rs", "a/b.rs", "a/mod.rs", "lib.rs", "main.rs")],
                         ["smoke", "a::b", "a", None, None])
        plain = Mutant("m1", "a/b.rs", "x", "y", "w", "t.json")
        self.assertEqual(mutant_scope(plain), ("module `a::b`", ["--verify-module", "a::b"]))
        witnessed = dataclasses.replace(plain, witness="lemma")
        self.assertEqual(mutant_scope(witnessed),
                         ("witness `lemma`", ["--verify-only-module", "a::b", "--verify-function", "lemma"]))
        self.assertIsNone(mutant_scope(dataclasses.replace(plain, file="lib.rs")))
        self.assertNotIn("--no-cheating", SCOPED_ARGS)
        self.assertIn("--no-cheating", VERUS_ARGS)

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

    def test_verification_error_kills(self) -> None:
        run = classify_run(1, self.ok_json(errors=1), "error: postcondition not satisfied\n")
        self.assertEqual((run.outcome, verdict_for(run)), ("verification-error", "killed"))
        self.assertEqual(run.headline, "error: postcondition not satisfied")

    def test_resource_limit_alone_is_not_a_kill(self) -> None:
        rlimit = "error: function body check: resource limit (rlimit) exceeded; consider rerunning\n"
        tail = "error: aborting due to 1 previous error\n"
        run = classify_run(1, self.ok_json(errors=1), rlimit + tail)
        self.assertEqual((run.outcome, verdict_for(run)), ("resource-limit", "error"))
        self.assertIn("rlimit", run.headline)
        mixed = classify_run(1, self.ok_json(errors=2), rlimit + "error: assertion failed\n" + tail)
        self.assertEqual((mixed.outcome, verdict_for(mixed), mixed.headline), ("verification-error", "killed", "error: assertion failed"))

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

    def test_scoped_run_reports_a_kill_or_an_unbroken_scope(self) -> None:
        data = self.ok_json()
        data["verification-results"]["is-verifying-entire-crate"] = False
        self.assertEqual(verdict_for(classify_run(0, data, "", scoped=True)), "survived")
        # Verus 0.2026.11.29 prints no `success` field for a `--verify-*` run.
        scoped = {"verification-results": {"encountered-error": False, "encountered-vir-error": False,
                                           "verified": 1, "errors": 0, "is-verifying-entire-crate": False}}
        self.assertEqual(verdict_for(classify_run(0, scoped, "", scoped=True)), "survived")
        self.assertEqual(classify_run(0, scoped, "").outcome, "compile-error")
        scoped["verification-results"]["encountered-error"] = True
        self.assertEqual(verdict_for(classify_run(0, scoped, "", scoped=True)), "invalid")
        scoped["verification-results"].update({"encountered-error": False, "verified": 0})
        self.assertEqual(verdict_for(classify_run(0, scoped, "", scoped=True)), "invalid")
        data = self.ok_json(errors=1)
        data["verification-results"]["is-verifying-entire-crate"] = False
        self.assertEqual(verdict_for(classify_run(1, data, "error: assertion failed\n", scoped=True)), "killed")
        data["verification-results"].update(success=False, errors=0)
        ambiguous = "error: more than one match found for --verify-function lemma\n"
        self.assertEqual(verdict_for(classify_run(1, data, ambiguous, scoped=True)), "invalid")

    def test_nonzero_exit_without_errors_is_not_verified(self) -> None:
        self.assertNotEqual(classify_run(1, self.ok_json(), "").outcome, "verified")

    def test_json_after_noise(self) -> None:
        self.assertEqual(parse_verus_json('warning: x\n{"a": 1}\n'), {"a": 1})
        self.assertIsNone(parse_verus_json("no json here"))

    def test_witness_that_still_verifies_is_survived_not_rechecked(self) -> None:
        """A declared witness is a claim: when it still verifies, the verdict is `survived` even if
        some other function of the crate would fail (no silent fallback to the whole crate)."""
        calls: list[list[str] | None] = []
        scoped_ok = VerusRun("verified", 0, verified=1, entire_crate=False)
        crate_fail = VerusRun("verification-error", 1, errors=1, headline="error: elsewhere")

        def fake_run_verus(verus, lib_rs, cwd, extra=None, scope=None):  # noqa: ANN001
            calls.append(scope)
            return dataclasses.replace(scoped_ok if scope is not None else crate_fail)

        with tempfile.TemporaryDirectory(prefix="pdd-selftest-") as tmp:
            src = Path(tmp) / "k" / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text("pub mod m;\n", encoding="utf-8")
            (src / "m.rs").write_text("fn lemma() { x + 1 }\n", encoding="utf-8")
            cfg = parse_config({"crate_dir": "k", "lockfile": "L", "mutants_dir": "m", "intent_glob": "*",
                                "tcb_doc": "t", "min_verified": 1}, None, Path(tmp))
            original = globals()["run_verus"]
            globals()["run_verus"] = fake_run_verus
            try:
                witnessed = run_mutant("verus", cfg, Mutant("w", "m.rs", "x + 1", "x", "w", "t.json", "lemma"))
                plain = run_mutant("verus", cfg, Mutant("p", "m.rs", "x + 1", "x", "w", "t.json"))
            finally:
                globals()["run_verus"] = original
        self.assertEqual((witnessed.verdict, witnessed.scope), ("survived", "witness `lemma`"))
        self.assertEqual((plain.verdict, plain.scope), ("killed", "crate"))
        self.assertEqual(calls[0], ["--verify-only-module", "m", "--verify-function", "lemma"])
        self.assertEqual(calls[1:], [["--verify-module", "m"], None])

    def test_seed_stability(self) -> None:
        self.assertEqual(seed_args(7), ["--smt-option", "smt.random_seed=7"])
        ok = [SeedResult(s, VerusRun("verified", 0, verified=12)) for s in (1, 2)]
        self.assertTrue(seeds_ok(ok, 12))
        self.assertFalse(seeds_ok(ok, 13))
        self.assertFalse(seeds_ok([], 12))
        flaky = ok + [SeedResult(3, VerusRun("resource-limit", 1, verified=11, errors=1))]
        self.assertFalse(seeds_ok(flaky, 12))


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
    ap.add_argument("--seeds", type=int, default=0, metavar="N",
                    help="also re-verify the whole crate under Z3 seeds 1..N (implies --verify)")
    ap.add_argument("--mutations", action="store_true", help="also run the mutation non-vacuity gate")
    ap.add_argument("--receipt", metavar="PATH", help="write the Markdown PDD receipt")
    ap.add_argument("--verus-bin", help=f"verus binary (default: ${VERUS_BIN_ENV}, then the pinned installer)")
    ap.add_argument("--root", type=Path, help="project root (default: the config's `root`, else the current directory)")
    ap.add_argument("--config", type=Path, help=f"kit config (default: {' or '.join(CONFIG_CANDIDATES)} under the root)")
    args = ap.parse_args()
    if args.seeds < 0:
        ap.error("--seeds must be >= 0")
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
    return run_gates(cfg, args)


if __name__ == "__main__":
    sys.exit(main())
