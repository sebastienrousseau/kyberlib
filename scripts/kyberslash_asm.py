#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""KyberSlash check on the compiled code, not the source.

KyberSlash (Bernstein et al., TCHES 2025(2)) recovers ML-KEM keys from the
timing of divisions by q on secret data. scripts/kyberslash-guard.sh keeps
`/ KYBER_Q` out of the source, but the attack is about what the compiler
emits: `x / 3329` is a multiplication at opt-level 3 and a hardware divide
at opt-level z, in Rust as in C. This script emits kyberlib's release
assembly for every installed target and opt-level 3, s and z, finds every
division instruction or division library call, attributes code the
machine outliner moved out (OUTLINED_FUNCTION_*) to its callers, and fails
unless each division sits in a function of PUBLIC_DIVISIONS, whose
operands are public. Uninstalled targets are skipped and reported.

    python3 scripts/kyberslash_asm.py [--target T ...] [--opt-level O ...]
"""

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "target/kyberslash-asm"

# (target, extra cargo arguments). The bare-metal targets build no_std.
TARGETS = {
    "x86_64-unknown-linux-gnu": [],
    "aarch64-unknown-linux-gnu": [],
    "thumbv7em-none-eabihf": ["--no-default-features"],  # Cortex-M4, the paper's target
    "riscv32imac-unknown-none-elf": ["--no-default-features"],
    "wasm32-unknown-unknown": ["--no-default-features"],
}
OPT_LEVELS = ("3", "s", "z")

# Functions allowed to divide, and why their operands are public.
PUBLIC_DIVISIONS = {
    "gen_matrix": "`buflen % 3` and buffer sizes while sampling the public matrix from rho",
    "gen_matrix_generic": "as gen_matrix, per parameter set",
    "coefficients_reduced": "`len / 3` over the length of a public encapsulation key",
    "shake256": "output length / rate: lengths are public",
    "shake128": "output length / rate: lengths are public",
}

DIVISION = re.compile(
    r"^\s*(?P<op>i?div[bwlq]?|[us]div|divu?w?|remu?w?|i(?:32|64)\.(?:div|rem)_[su])\s"
    r"|\b(?:bl|b|call|jal|jmp|tail)\s+"
    r"(?P<call>_*(?:aeabi_[iu]?l?div(?:mod)?|u?div[sdt]i3|u?mod[sdt]i3|udivmod[sd]i4))\b"
)
LABEL = re.compile(r"^([A-Za-z_$][\w.$]*):")


def installed(target: str) -> bool:
    sysroot = subprocess.run(
        ["rustc", "--print", "sysroot"], capture_output=True, text=True, check=True
    ).stdout.strip()
    return (Path(sysroot) / "lib/rustlib" / target).is_dir()


def emit_asm(target: str, opt: str) -> str:
    """Release assembly of the kyberlib library for `target` at `opt`."""
    tdir = OUT / f"{target}-{opt}"
    shutil.rmtree(tdir, ignore_errors=True)
    cmd = ["cargo", "rustc", "--locked", "--release", "--target-dir", str(tdir)]
    cmd += ["-p", "kyberlib", "--lib", "--target", target, *TARGETS[target]]
    cmd += ["--", "--emit=asm", "-C", f"opt-level={opt}"]
    subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True)
    return next(tdir.rglob("kyberlib*.s")).read_text(encoding="utf-8", errors="replace")


def functions(asm: str) -> dict[str, list[str]]:
    """Map each label that starts a symbol to its lines."""
    out: dict[str, list[str]] = {}
    cur = None
    for line in asm.splitlines():
        m = LABEL.match(line)
        if m and not m.group(1).startswith(".L"):
            cur = m.group(1)
            out[cur] = []
        elif cur:
            out[cur].append(line)
    return out


def owners(
    name: str, funcs: dict[str, list[str]], seen: frozenset = frozenset()
) -> set[str]:
    """The real functions behind `name`: itself, or the callers of an outlined helper."""
    if not name.startswith("OUTLINED_FUNCTION"):
        return {name}
    call = re.compile(
        r"^\s*(?:bl|b|call|jal|jalr|j|jmp|tail|blx?)\s+" + re.escape(name) + r"\b"
    )
    found: set[str] = set()
    for fn, lines in funcs.items():
        if fn not in seen and fn != name and any(call.search(ln) for ln in lines):
            found |= owners(fn, funcs, seen | {name})
    return found


def demangle(symbol: str) -> str:
    """The last path segment of a demangled Rust symbol, without generics."""
    full = subprocess.run(
        ["c++filt"], input=symbol, capture_output=True, text=True, check=True
    ).stdout
    path = re.sub(r"<.*", "", re.sub(r"\[[0-9a-f]+\]", "", full.strip()))
    return path.rstrip(":").split("::")[-1]


def scan(asm: str) -> list[tuple[str, str]]:
    """(owning function, instruction) for every division in `asm`."""
    funcs = functions(asm)
    sites = []
    for fn, lines in funcs.items():
        for line in lines:
            m = DIVISION.search(line)
            if m:
                op = m.group("op") or m.group("call")
                sites += [(demangle(o), op) for o in owners(fn, funcs)]
    return sites


def check(target: str, opt: str) -> list[str]:
    sites = scan(emit_asm(target, opt))
    bad = sorted(
        {
            f"{target} opt-level={opt}: {op} in {fn}"
            for fn, op in sites
            if fn not in PUBLIC_DIVISIONS
        }
    )
    fns = sorted({fn for fn, _ in sites})
    print(
        f"kyberslash-asm: {target} opt-level={opt}: {len(sites)} division(s) in {fns or 'no function'}"
    )
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--target", action="append", choices=sorted(TARGETS))
    ap.add_argument("--opt-level", action="append", choices=OPT_LEVELS)
    args = ap.parse_args()
    bad, skipped = [], []
    for target in args.target or TARGETS:
        if not installed(target):
            skipped.append(target)
            continue
        for opt in args.opt_level or OPT_LEVELS:
            bad += check(target, opt)
    if skipped:
        print(f"kyberslash-asm: SKIPPED (target not installed): {', '.join(skipped)}")
    for b in bad:
        print(f"ERROR: secret-path division: {b}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
