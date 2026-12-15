#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Recompute the ML-KEM decryption failure probability (plan item P3.10).

FIPS 203 lists a decryption failure rate per parameter set (2^-138.8,
2^-164.8, 2^-174.8). This script recomputes those numbers from the
parameters alone, with the method of the CRYSTALS-Kyber submission's
failure script: the exact distribution of one coefficient of the
decryption noise

    e^T r - s^T (e1 + du_err) + e2 + dv_err

is built by direct convolution (no FFT, which would drown the tail in
rounding error), treating every term, rounding errors included, as an
independent draw. That independence is a modelling assumption: in K-PKE
the rounding errors are functions of the ciphertext. The failure rate is
then bounded by 256 times the probability that one coefficient decodes
wrongly (a union bound over the coefficients, as in the submission).

FIPS 203 decodes a 1 (embedded as 1665) wrongly from T = +832 and a 0 from
T = +833, so the events differ by one integer. Reported, as log2 of 256 p:
strict |T| >= 833 (the submission's |T| > q/4), bit 0, bit 1, their mean,
and the conservative |T| >= 832. The conservative tail rounds to the
FIPS 203 values at one decimal (2^-138.775, 2^-164.812, 2^-174.761),
which explains them; see also Stehle's reconciliation of FIPS 203 Table 1.
Probabilities below 2^-300 are dropped as the distributions grow, as in
the submission script.

The parameters are read from crates/kyberlib/src/paramsets.rs, so a
change to the code's k, eta1, eta2, du or dv is a change to the numbers
checked here.

Usage: failure_probability.py [--check]
  --check  exit 1 unless the code's parameters are FIPS 203's and, for every
           parameter set, the conservative tail rounds to the FIPS 203 value
"""

import argparse
import math
import re
import sys
from math import comb
from pathlib import Path

Q = 3329
N = 256
CUTOFF = 2.0**-300

# name: (k, eta1, eta2, du, dv, FIPS 203 log2 failure rate)
PARAMS = {
    "ML-KEM-512": (2, 3, 2, 10, 4, -138.8),
    "ML-KEM-768": (3, 2, 2, 10, 4, -164.8),
    "ML-KEM-1024": (4, 2, 2, 11, 5, -174.8),
}


PARAMSETS = Path(__file__).resolve().parent.parent / "crates/kyberlib/src/paramsets.rs"


def code_params():
    """{name: (k, eta1, eta2, du, dv)} as the crate's MlKemParams impls set them."""
    text = PARAMSETS.read_text(encoding="utf-8")
    eta2 = int(re.search(r"const ETA2: usize = (\d+);", text).group(1))
    found = {}
    for size, body in re.findall(
        r"impl MlKemParams for crate::MlKem(\d+) \{(.*?)\n\}", text, re.DOTALL
    ):
        consts = dict(re.findall(r"const (\w+): usize = (\d+);", body))
        found[f"ML-KEM-{size}"] = tuple(
            int(consts.get(c, eta2)) for c in ("K", "ETA1", "ETA2", "DU", "DV")
        )
    return found


def cbd(eta):
    """Centred binomial distribution CBD_eta as {value: probability}."""
    total = 2 ** (2 * eta)
    return {x: comb(2 * eta, x + eta) / total for x in range(-eta, eta + 1)}


def centre(x):
    """Representative of x mod q in (-q/2, q/2]."""
    x %= Q
    return x - Q if x > Q // 2 else x


def rounding_error(d):
    """Error Decompress_d(Compress_d(x)) - x for x uniform in Z_q."""
    law = {}
    for x in range(Q):
        y = ((x << d) + Q // 2) // Q % (1 << d)
        z = (y * Q + (1 << (d - 1))) >> d
        err = centre(z - x)
        law[err] = law.get(err, 0.0) + 1.0 / Q
    return law


def product(a, b):
    """Law of X * Y for independent X ~ a, Y ~ b."""
    law = {}
    for x, px in a.items():
        for y, py in b.items():
            law[x * y] = law.get(x * y, 0.0) + px * py
    return law


def convolve(a, b):
    """Law of X + Y for independent X ~ a, Y ~ b, tails below CUTOFF dropped."""
    a_lo, a_hi = min(a), max(a)
    b_lo, b_hi = min(b), max(b)
    av = [a.get(i, 0.0) for i in range(a_lo, a_hi + 1)]
    bv = [b.get(i, 0.0) for i in range(b_lo, b_hi + 1)]
    out = [0.0] * (len(av) + len(bv) - 1)
    for i, pa in enumerate(av):
        if pa:
            for j, pb in enumerate(bv):
                out[i + j] += pa * pb
    lo = a_lo + b_lo
    return {lo + i: p for i, p in enumerate(out) if p >= CUTOFF}


def power(law, times):
    """Law of the sum of `times` independent draws, by repeated squaring."""
    result = {0: 1.0}
    base = law
    while times:
        if times & 1:
            result = convolve(result, base)
        times >>= 1
        if times:
            base = convolve(base, base)
    return result


def noise_law(k, eta1, eta2, du, dv):
    """Law of one coefficient of the decryption noise."""
    e_times_r = product(cbd(eta1), cbd(eta1))
    s_times_u = product(cbd(eta1), convolve(cbd(eta2), rounding_error(du)))
    vector_part = convolve(power(e_times_r, k * N), power(s_times_u, k * N))
    return convolve(vector_part, convolve(cbd(eta2), rounding_error(dv)))


def decodes(x):
    """Compress_1(x): the message bit FIPS 203 decodes from x mod q."""
    return ((2 * (x % Q) + Q // 2) // Q) % 2


def log2_failures(k, eta1, eta2, du, dv):
    """log2 of 256 * P(event) for each failure event of one coefficient.

    strict: |T| >= 833 (the submission's |T| > q/4); bit0, bit1: the FIPS
    203 decoder gets a 0 (embedded as 0) or a 1 (embedded as 1665) wrong,
    which happens from T = +833 and T = +832 respectively; fair: the mean
    of the two bits; conservative: |T| >= 832, both endpoints counted.
    """
    law = noise_law(k, eta1, eta2, du, dv)
    half = (Q + 1) // 2
    p = {
        "strict": sum(p for x, p in law.items() if abs(x) >= 833),
        "bit0": sum(p for x, p in law.items() if decodes(x) != 0),
        "bit1": sum(p for x, p in law.items() if decodes(half + x) != 1),
        "conservative": sum(p for x, p in law.items() if abs(x) >= 832),
    }
    p["fair"] = (p["bit0"] + p["bit1"]) / 2
    return {name: math.log2(N * v) for name, v in p.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    failed = []
    code = code_params()
    for name, expected in PARAMS.items():
        if code.get(name) != expected[:5]:
            print(
                f"ERROR: {name} in paramsets.rs is {code.get(name)}, FIPS 203 says {expected[:5]}",
                file=sys.stderr,
            )
            failed.append(name)
    for name, (k, eta1, eta2, du, dv, fips) in PARAMS.items():
        r = log2_failures(k, eta1, eta2, du, dv)
        cells = ", ".join(f"{event} 2^{v:.3f}" for event, v in r.items())
        print(f"{name}: {cells} (FIPS 203: 2^{fips})")
        if round(r["conservative"], 1) != fips:
            failed.append(name)
    if args.check and failed:
        print(
            f"ERROR: |T| >= 832 does not round to the FIPS 203 value: {', '.join(failed)}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
