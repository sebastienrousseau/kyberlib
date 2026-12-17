#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Build an arXiv source bundle of the white paper and compile it.

arXiv compiles TeX itself, with pdfLaTeX (or XeLaTeX), not the LuaLaTeX
that `make paper` uses for a tagged PDF/UA-2 file. This script writes
paper/build/arxiv/ with:

- kyberlib-whitepaper.tex: the paper with its preamble swapped for
  inclusio's pub-arxiv class (Computer Modern, arXiv-safe packages) and
  no PDF tagging, fontspec or unicode-math;
- generated/: the facts and build metadata, already generated, so arXiv
  runs no script;
- the inclusio class and style files it needs;

then compiles it twice with pdflatex from that directory alone, and packs
kyberlib-whitepaper-arxiv.tar.gz. Run `make paper` first (for the facts
and build metadata).

Usage: paper_arxiv.py [INCLUSIO_DIR]
"""

import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "paper/src/papers"
OUT = ROOT / "paper/build/arxiv"
DOC = "kyberlib-whitepaper"
PREAMBLE = r"""\documentclass{pub-arxiv}
\usepackage{amsmath,amsthm}
\usepackage{tabularx}
\usepackage[utf8]{inputenc}
\usepackage{textcomp}
"""


def arxiv_source(text: str) -> str:
    """Replace everything before the facts with the pdfLaTeX preamble."""
    start = text.index(r"\DocumentMetadata")
    end = text.index(r"\input{generated/facts.tex}")
    return text[:start] + PREAMBLE + text[end:]


def copy_inputs(inclusio: Path) -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "generated").mkdir(parents=True)
    for tex in (SRC / "generated").glob("*.tex"):
        shutil.copy(tex, OUT / "generated" / tex.name)
    if not (OUT / "generated/build-info.tex").exists():
        sys.exit("paper-arxiv: run `make paper` first (no build-info.tex)")
    for name in ("pub-arxiv.cls", "pub-base.cls"):
        shutil.copy(inclusio / "core/cls" / name, OUT / name)
    for sty in (inclusio / "core/sty").glob("*.sty"):
        shutil.copy(sty, OUT / sty.name)
    source = arxiv_source((SRC / f"{DOC}.tex").read_text())
    (OUT / f"{DOC}.tex").write_text(source)


def compile_twice() -> None:
    for _ in range(2):
        subprocess.run(
            ["pdflatex", "-interaction=nonstopmode", "-halt-on-error", f"{DOC}.tex"],
            cwd=OUT,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    log = (OUT / f"{DOC}.log").read_text(errors="replace")
    for bad in ("Overfull", "undefined", "Missing character"):
        if bad in log:
            sys.exit(f"paper-arxiv: '{bad}' in the pdfLaTeX log")


def pack() -> Path:
    archive = OUT.parent / f"{DOC}-arxiv.tar.gz"
    keep = {".tex", ".cls", ".sty"}
    with tarfile.open(archive, "w:gz") as tar:
        for path in sorted(OUT.rglob("*")):
            if path.is_file() and path.suffix in keep:
                tar.add(path, arcname=str(path.relative_to(OUT)))
    return archive


def main() -> int:
    default = Path.home() / "team-rousseau/public/python/inclusio"
    inclusio = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    copy_inputs(inclusio)
    compile_twice()
    print(f"paper-arxiv: {OUT / f'{DOC}.pdf'} and {pack()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
