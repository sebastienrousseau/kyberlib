#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Generate the white paper's facts from the repository itself.

Every number the white paper (paper/src/papers/kyberlib-whitepaper.tex)
states about kyberlib comes from here, read from the source tree or
computed and checked on the spot. Nothing is typed by hand, so the paper
cannot drift from the code: `make check-paper` (part of `make ci`) fails
when paper/src/papers/generated/facts.tex is stale.

The script also verifies what it reports and stops on a mismatch:
sizes derived from FIPS 203 must equal the constants in paramsets.rs,
the NTT table must be the Montgomery-form powers of zeta = 17, and the
reduction constants must have the properties the paper states.

Usage:
  paper_facts.py            write the facts file
  paper_facts.py --check    fail if the committed facts file is stale
"""

import glob
import json
import math
import re
import subprocess
import sys
from collections import Counter
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import failure_probability as fp

OUT = ROOT / "paper/src/papers/generated/facts.tex"
Q, N = 3329, 256
CATEGORY = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5}



def sources_unchanged(recorded: dict[str, str]) -> bool:
    """Whether every path paper_bench.py recorded has the same git
    object id at HEAD."""
    for path, oid in recorded.items():
        now = subprocess.run(
            ["git", "rev-parse", f"HEAD:{path}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        if now != oid:
            return False
    return True

def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def fail(msg: str) -> None:
    raise SystemExit(f"paper-facts: ERROR: {msg}")


def centred(x: int) -> int:
    return ((x + Q // 2) % Q) - Q // 2


def bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


def workspace() -> dict:
    cargo = read("Cargo.toml")
    version = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.MULTILINE).group(1)
    msrv = re.search(r'^rust-version\s*=\s*"([^"]+)"', cargo, re.MULTILINE).group(1)
    crates = []
    for path in sorted(glob.glob(str(ROOT / "crates/*/Cargo.toml"))):
        text = Path(path).read_text(encoding="utf-8")
        name = re.search(r'^name\s*=\s*"([^"]+)"', text, re.MULTILINE).group(1)
        if name in ("xtask", "atty"):  # build tooling and a compatibility shim
            continue
        desc = re.search(r'^description\s*=\s*"([^"]+)"', text, re.MULTILINE)
        publish = re.search(r"^publish\s*=\s*false", text, re.MULTILINE) is None
        crates.append((name, desc.group(1) if desc else "", publish))
    lock = read("Cargo.lock").count("[[package]]")
    return {"version": version, "msrv": msrv, "crates": crates, "lock": lock}


def paramsets() -> dict:
    """Parameter sets from paramsets.rs, with FIPS 203 sizes checked."""
    text = read("crates/kyberlib/src/paramsets.rs")
    sets = fp.code_params()
    for k in sets:
        if sets[k] != fp.PARAMS[k][:5]:
            fail(f"paramsets.rs differs from FIPS 203 for {k}")
    out = {}
    for name, (k, eta1, eta2, du, dv) in sets.items():
        size = name.rsplit("-", 1)[1]
        sizes = {
            "ek": 384 * k + 32,
            "dk": 768 * k + 96,
            "ct": 32 * (du * k + dv),
        }
        block = re.search(
            rf"impl MlKemParams for crate::MlKem{size} \{{(.*?)\n\}}", text, re.DOTALL
        ).group(1)
        for key, const in (
            ("ek", "PUBLIC_KEY_BYTES"),
            ("dk", "SECRET_KEY_BYTES"),
            ("ct", "CIPHERTEXT_BYTES"),
        ):
            m = re.search(rf"const {const}: usize = ([^;]+);", block)
            if m and m.group(1).strip().isdigit() and int(m.group(1)) != sizes[key]:
                fail(f"{const} for {name} is {m.group(1)}, FIPS 203 gives {sizes[key]}")
        out[name] = dict(k=k, eta1=eta1, eta2=eta2, du=du, dv=dv, **sizes)
    return out


def failure_rates(sets: dict) -> dict:
    rates = {}
    for name, p in sets.items():
        r = fp.log2_failures(p["k"], p["eta1"], p["eta2"], p["du"], p["dv"])
        rates[name] = (r, fp.PARAMS[name][5])
    return rates


def acvp_pinned() -> int:
    """Check the ACVP JSON files against tests/acvp/SHA256SUMS."""
    import hashlib

    folder = ROOT / "crates/kyberlib/tests/acvp"
    sums = (folder / "SHA256SUMS").read_text().split("\n")
    pinned = [line.split() for line in sums if line.strip()]
    for digest, name in pinned:
        if hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest:
            fail(f"{name} does not match tests/acvp/SHA256SUMS")
    if len(pinned) != len(list(folder.glob("*.json"))):
        fail("an ACVP JSON file is missing from tests/acvp/SHA256SUMS")
    return len(pinned)


def decode_facts() -> tuple:
    """Where Compress_1 gives 1, and the noise each message bit survives."""
    ones = [x for x in range(Q) if fp.decodes(x) == 1]
    lo, hi = ones[0], ones[-1]
    if ones != list(range(lo, hi + 1)) or (lo, hi) != (833, 2496):
        fail(f"Compress_1 is 1 on {lo}..{hi}, the paper says 833..2496")
    half = (Q + 1) // 2
    ok0 = [t for t in range(-1664, 1665) if fp.decodes(t) == 0]
    ok1 = [t for t in range(-1664, 1665) if fp.decodes(half + t) == 1]
    if (ok0[0], ok0[-1], ok1[0], ok1[-1]) != (-832, 832, -832, 831):
        fail("the decoding intervals differ from [-832, 832] and [-832, 831]")
    return lo, hi


def ntt_product() -> list:
    """Coefficients, low first, of the product of X^2 - 17^(2 br7(i) + 1) mod q."""
    poly = [1]
    for i in range(128):
        gamma = pow(17, 2 * bitrev7(i) + 1, Q)
        shifted = [0, 0] + poly
        poly = [(s - gamma * c) % Q for s, c in zip(shifted, poly + [0, 0])]
    return poly


def ntt_facts() -> dict:
    text = read("crates/kyberlib/src/reference/ntt.rs")
    body = re.search(r"const ZETAS: \[i16; 128\] = \[(.*?)\];", text, re.DOTALL).group(
        1
    )
    zetas = [int(x) for x in re.findall(r"-?\d+", body)]
    expected = [centred(pow(17, bitrev7(i), Q) * 2**16 % Q) for i in range(128)]
    if zetas != expected:
        fail("ZETAS is not the centred Montgomery form of 17^bitrev7(i)")
    if ntt_product() != [1] + [0] * 255 + [1]:
        fail("the 128 factors X^2 - 17^(2 br7(i) + 1) do not multiply to X^256 + 1")
    order = next(e for e in range(1, 257) if pow(17, e, Q) == 1)
    if order != 256 or pow(17, 128, Q) != Q - 1:
        fail("17 is not a primitive 256th root of unity mod q")
    return {"order": order, "zeta1": zetas[1], "count": len(zetas)}


def reduction_facts() -> dict:
    text = read("crates/kyberlib/src/reference/reduce.rs")
    qinv = int(re.search(r"const QINV: i32 = (-?\d+);", text).group(1))
    if (Q * qinv) % 2**16 != 1:
        fail("QINV is not q^-1 mod 2^16")
    v = (1 << 26) // Q + 1
    lo = hi = 0
    for a in range(-(1 << 15), 1 << 15):
        r = a - ((v * a + (1 << 25)) >> 26) * Q
        if (r - a) % Q:
            fail("Barrett reduction is not congruent mod q")
        lo, hi = min(lo, r), max(hi, r)
    return {"qinv": qinv, "mont": 2**16 % Q, "v": v, "lo": lo, "hi": hi}


def compress_error(d: int) -> int:
    """Largest |x - Decompress_d(Compress_d(x))| mod+- q over Z_q."""
    worst = 0
    for x in range(Q):
        y = ((x << d) * 2 + Q) // (2 * Q) % (1 << d)
        z = (y * Q + (1 << (d - 1))) >> d
        worst = max(worst, abs(centred(z - x)))
    return worst


def cbd_variance(eta: int) -> Fraction:
    total = Fraction(0)
    for a in range(1 << eta):
        for b in range(1 << eta):
            x = a.bit_count() - b.bit_count()
            total += Fraction(x * x, 1 << (2 * eta))
    return total


def invalid_ek_lengths() -> tuple[int, int]:
    """Invalid encapsulationKeyCheck keys, and how many have the wrong length."""
    vec = ROOT / "crates/kyberlib/tests/acvp"
    prompt = json.loads((vec / "encapDecap-prompt.json").read_text(encoding="utf-8"))
    answer = json.loads((vec / "encapDecap-expected.json").read_text(encoding="utf-8"))
    verdict = {
        (g["tgId"], c["tcId"]): c.get("testPassed")
        for g in answer["testGroups"]
        for c in g["tests"]
    }
    invalid = wrong = 0
    for group in prompt["testGroups"]:
        if group.get("function") != "encapsulationKeyCheck":
            continue
        k = fp.PARAMS[group["parameterSet"]][0]
        for case in group["tests"]:
            if verdict[(group["tgId"], case["tcId"])] is False:
                invalid += 1
                wrong += len(case["ek"]) // 2 != 384 * k + 32
    return invalid, wrong


def acvp() -> dict:
    counts = Counter()
    for f in glob.glob(str(ROOT / "crates/kyberlib/tests/acvp/*-prompt.json")):
        data = json.loads(Path(f).read_text(encoding="utf-8"))
        for group in data["testGroups"]:
            kind = group.get("function") or "keyGen"
            counts[kind] += len(group["tests"])
    harness = read("crates/kyberlib/tests/test_acvp.rs") + read(
        "crates/kyberlib/tests/test_acvp_key_checks.rs"
    )
    run = [k for k in counts if k == "keyGen" or re.search(rf'"{k}"', harness)]
    invalid, wrong_length = invalid_ek_lengths()
    return {
        "invalid_ek": invalid,
        "invalid_ek_wrong_length": wrong_length,
        "counts": counts,
        "run": sum(counts[k] for k in run),
        "total": sum(counts.values()),
        "unrun": sorted(k for k in counts if k not in run),
    }


def axiom_group(name: str) -> str:
    """The README group an axiom of axioms.txt belongs to."""
    if "CoreFmtDebug" in name or name.startswith("core.fmt."):
        return "Formatting: `Debug` impls, kept opaque"
    if "Zeroize" in name or name.startswith("zeroize."):
        return "Zeroization"
    if "CoreCmpPartialEq" in name or "CoreHashHash" in name:
        return "Slice equality, `Hash` for isize"
    return "RNG error path: `NonZero`, `rand_core::Error`"


STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def theorem_axioms(theorems: list) -> int:
    """Check proofs/lean/theorem-axioms.txt (CI's #print axioms output).

    Every theorem must be listed and depend only on Lean's standard axioms
    and its own native_decide axioms, never on an axiom of the model.
    Returns the number of native_decide axioms.
    """
    text = read("proofs/lean/theorem-axioms.txt")
    blocks = re.findall(
        r"'KyberlibProofs\.\w+\.(\w+)' depends on axioms: \[([^\]]*)\]", text
    )
    if sorted(name for name, _ in blocks) != sorted(theorems):
        fail("theorem-axioms.txt does not list exactly the theorems of KyberlibProofs")
    native = 0
    for name, deps in blocks:
        for axiom in (d.strip() for d in deps.split(",")):
            if f".{name}._native.native_decide.ax_" in axiom:
                native += 1
            elif axiom not in STANDARD_AXIOMS:
                fail(f"{name} depends on {axiom}, outside the allowed axioms")
    return native


def lean_facts() -> dict:
    theorems = []
    for f in sorted(glob.glob(str(ROOT / "proofs/lean/KyberlibProofs/*.lean"))):
        text = Path(f).read_text(encoding="utf-8")
        theorems += re.findall(r"^theorem (\w+)", text, re.MULTILINE)
    axioms = [
        a
        for a in read("proofs/lean/axioms.txt").splitlines()
        if a and not a.startswith("#")
    ]
    groups = Counter(axiom_group(a) for a in axioms)
    readme = read("proofs/lean/README.md")
    table = readme.split("## Trusted boundary", 1)[1].split("\n## ", 1)[0]
    stated = {
        g: int(n)
        for g, n in re.findall(r"^\| ([^|]+?) \| (\d+) \|", table, re.MULTILINE)
    }
    if stated != dict(groups):
        fail(f"proofs/lean/README.md axiom table {stated} != axioms.txt {dict(groups)}")
    toolchain = dict(
        re.findall(r"^([A-Z_]+)=(.+)$", read("proofs/lean/toolchain.env"), re.MULTILINE)
    )
    native = theorem_axioms([t for t in theorems if not t.endswith("_spec")])
    return {
        "native": native,
        "theorems": [t for t in theorems if not t.endswith("_spec")],
        "axioms": len(axioms),
        "groups": groups,
        "aeneas": toolchain["AENEAS_RELEASE"],
        "lean": toolchain["LEAN_TOOLCHAIN"].split(":")[-1],
    }


def bench_facts() -> dict:
    """The committed benchmark record (scripts/paper_bench.py)."""
    data = json.loads(read("paper/data/bench.json"))
    if data["dirty"]:
        raise SystemExit("paper-facts: bench.json was measured on a modified tree")
    ops = ("keygen", "encaps", "decaps")
    lines = []
    for s, impls in data["us"].items():
        for i, (name, m) in enumerate(impls.items()):
            cells = " & ".join(f"{m[op]['median']:.1f}" for op in ops)
            lines.append(f"{s if i == 0 else ''} & \\texttt{{{name}}} & {cells} \\\\")
        ours, theirs = impls["kyberlib"], impls["ml-kem"]
        ratio = " & ".join(
            f"{ours[op]['median'] / theirs[op]['median']:.1f}$\\times$" for op in ops
        )
        lines.append(f" & ratio & {ratio} \\\\ \\addlinespace")
    simd = ", ".join(data["cpu_simd"]).upper() or "none"
    same = (
        "Both crates' sources, the manifests, the lock file and the"
        " benchmark harness are identical at that commit and at the"
        " commit this PDF was built from."
        if sources_unchanged(data["sources"])
        else "The benchmarked sources (crates, manifests, lock file or"
        " harness) changed after that commit, so these timings may not"
        " reflect the code this PDF describes."
    )
    ci_pct = math.ceil(
        max(
            max(m["median"] - m["ci95"][0], m["ci95"][1] - m["median"])
            / m["median"]
            * 100
            for impls in data["us"].values()
            for ops in impls.values()
            for m in ops.values()
        )
    )
    ratios = [
        data["us"][s]["kyberlib"][op]["median"] / data["us"][s]["ml-kem"][op]["median"]
        for s in data["us"]
        for op in ops
    ]
    return {
        "ratio_min": f"{min(ratios):.1f}",
        "ratio_max": f"{max(ratios):.1f}",
        "src_same": same,
        "ci_pct": str(ci_pct),
        "pinned": tex_escape(data.get("pinned_cpu", "not pinned")),
        "rows": "\n".join(lines).removesuffix(" \\addlinespace"),
        "simd": simd,
        **data,
    }


def build_info() -> str:
    """The commit the PDF is built from; written at build time, not committed."""
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    dirty = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=no"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    # REUSE-IgnoreStart
    return (
        "% SPDX-FileCopyrightText: 2026 Sebastien Rousseau\n"
        "% SPDX-License-Identifier: Apache-2.0 OR MIT\n"
        "% GENERATED at build time by scripts/paper_facts.py --build-info.\n"
        + macro("Commit", commit + (" (modified)" if dirty else ""))
    )
    # REUSE-IgnoreEnd


def tex_escape(s: str) -> str:
    for a, b in (
        ("\\", r"\textbackslash{}"),
        ("&", r"\&"),
        ("%", r"\%"),
        ("#", r"\#"),
        ("_", r"\_"),
        ("$", r"\$"),
        ("—", "--"),
    ):
        s = s.replace(a, b)
    return s


def macro(name: str, value) -> str:
    return f"\\newcommand{{\\kl{name}}}{{{value}}}\n"


def param_rows(sets: dict) -> str:
    rows = []
    for name, p in sets.items():
        rows.append(
            f"{name} & {CATEGORY[name]} & {p['k']} & {p['eta1']} & {p['eta2']}"
            f" & {p['du']} & {p['dv']} & {p['ek']} & {p['dk']} & {p['ct']} \\\\"
        )
    return "\n".join(rows)


def failure_rows(rates: dict) -> str:
    events = ("strict", "bit0", "bit1", "fair", "conservative")
    return "\n".join(
        f"{n} & " + " & ".join(f"${r[e]:.3f}$" for e in events) + f" & ${fips}$ \\\\"
        for n, (r, fips) in rates.items()
    )


def crate_rows(crates: list) -> str:
    return "\n".join(
        f"\\texttt{{{tex_escape(n)}}} & {'crates.io' if pub else 'not yet published'}"
        f" & {tex_escape(d)} \\\\"
        for n, d, pub in sorted(crates, key=lambda c: (c[0] != "kyberlib", c[0]))
    )


def render() -> str:
    ws, sets, bench = workspace(), paramsets(), bench_facts()
    rates, ntt, red, vecs, lean = (
        failure_rates(sets),
        ntt_facts(),
        reduction_facts(),
        acvp(),
        lean_facts(),
    )
    decode = decode_facts()
    pinned = acvp_pinned()
    err = {d: compress_error(d) for d in (1, 4, 5, 10, 11)}
    for d, e in err.items():
        if e != round(Fraction(Q, 2 ** (d + 1))):
            fail(f"Compress_{d} error bound {e} differs from round(q/2^(d+1))")
    # REUSE-IgnoreStart
    out = [
        "% SPDX-FileCopyrightText: 2026 Sebastien Rousseau\n",
        "% SPDX-License-Identifier: Apache-2.0 OR MIT\n",
        "% GENERATED by scripts/paper_facts.py from the repository. Do not edit;\n",
        "% run `make paper-facts`. `make check-paper` fails when this is stale.\n",
    ]
    # REUSE-IgnoreEnd
    out += [
        macro("Version", ws["version"]),
        macro("Msrv", ws["msrv"]),
        macro("LockPackages", ws["lock"]),
        macro("ParamRows", param_rows(sets)),
        macro("FailureRows", failure_rows(rates)),
        macro("DecodeOneLo", str(decode[0])),
        macro("AcvpPinnedFiles", str(pinned)),
        macro("DecodeOneHi", str(decode[1])),
        macro("CrateRows", crate_rows(ws["crates"])),
        macro("ZetaOrder", ntt["order"]),
        macro("ZetaCount", ntt["count"]),
        macro("ZetaOne", ntt["zeta1"]),
        macro("Qinv", red["qinv"]),
        macro("MontR", red["mont"]),
        macro("BarrettV", red["v"]),
        macro("BarrettLo", red["lo"]),
        macro("BarrettHi", red["hi"]),
    ]
    for d, e in err.items():
        out.append(macro(f"CompressErr{'ABCDEFGHIJKL'[d]}", e))
    for eta in (2, 3):
        out.append(macro(f"CbdVar{'ABCD'[eta]}", cbd_variance(eta)))
    c = vecs["counts"]
    out += [
        macro("AcvpTotal", vecs["total"]),
        macro("AcvpRun", vecs["run"]),
        macro("AcvpKeyGen", c["keyGen"]),
        macro("AcvpEncap", c["encapsulation"]),
        macro("AcvpDecap", c["decapsulation"]),
        macro("AcvpUnrun", vecs["total"] - vecs["run"]),
        macro("AcvpInvalidEk", vecs["invalid_ek"]),
        macro("AcvpInvalidEkWrongLength", vecs["invalid_ek_wrong_length"]),
        macro(
            "AcvpUnrunNames",
            ", ".join(f"\\texttt{{{n}}}" for n in vecs["unrun"]) or "none",
        ),
        macro("LeanTheorems", len(lean["theorems"])),
        macro(
            "LeanTheoremList",
            ", ".join(f"\\texttt{{{tex_escape(t)}}}" for t in lean["theorems"]),
        ),
        macro("LeanAxioms", lean["axioms"]),
        macro("LeanNativeAxioms", lean["native"]),
        macro("AeneasRelease", tex_escape(lean["aeneas"])),
        macro("LeanVersion", lean["lean"]),
        macro("BenchRows", bench["rows"]),
        macro("BenchCpu", tex_escape(bench["cpu"])),
        macro("BenchRustc", tex_escape(bench["rustc"])),
        macro("BenchOs", tex_escape(bench["os"])),
        macro("BenchDate", bench["date"]),
        macro("BenchCommit", bench["commit"]),
        macro("BenchSrcSame", bench["src_same"]),
        macro("BenchCiPct", bench["ci_pct"]),
        macro("BenchRatioMin", bench["ratio_min"]),
        macro("BenchRatioMax", bench["ratio_max"]),
        macro("BenchPinned", bench["pinned"]),
        macro("BenchSimd", bench["simd"]),
        macro("BenchMlKem", bench["ml_kem"]),
    ]
    return "".join(out)


def main(argv: list[str]) -> int:
    if argv == ["--build-info"]:
        info = OUT.parent / "build-info.tex"
        info.write_text(build_info(), encoding="utf-8")
        print(f"paper-facts: wrote {info.relative_to(ROOT)}")
        return 0
    text = render()
    if argv == ["--check"]:
        if not OUT.is_file() or OUT.read_text(encoding="utf-8") != text:
            print(
                "paper-facts: STALE: run `make paper-facts` and commit "
                f"{OUT.relative_to(ROOT)}",
                file=sys.stderr,
            )
            return 1
        print("paper-facts: OK (facts match the repository)")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(f"paper-facts: wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
