# kyberlib developer Makefile.
#
# Targets mirror the noyalib convention (see CONTRIBUTING.md). All targets
# operate on the full workspace unless otherwise noted.

CARGO        ?= cargo
RUSTFLAGS    ?=
RUSTDOCFLAGS ?= -D warnings -D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links -D rustdoc::invalid_codeblock_attributes -D rustdoc::invalid_html_tags -D rustdoc::bare_urls

# ----------------------------------------------------------------- defaults
.DEFAULT_GOAL := check
.PHONY: help check build test clippy fmt fmt-check doc \
        deny vet machete msrv no-std vendor coverage \
        fuzz fuzz-smoke acvp examples bench bench-compare miri \
        check-docs check-lock check-complexity check-commits check-bench-gate check-failure-rate check-paper paper-facts paper paper-arxiv paper-bench ct-asm-check ct-valgrind kyberslash-asm \
        sbom cbom clean ci

help: ## Show this help.
	@grep -hE '^[a-zA-Z_.-]+:.*?## ' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

# ------------------------------------------------------------------- build
check: ## cargo check across the workspace (default features).
	$(CARGO) check --workspace

build: ## cargo build across the workspace (default features).
	$(CARGO) build --workspace

# --------------------------------------------------------------- testing
test: ## cargo test as CI runs it: the workspace, then each crate's feature sets.
	$(CARGO) test --workspace
	$(CARGO) test -p kyberlib --features hazmat
	$(CARGO) test -p kyberlib --features kem-traits
	$(CARGO) test -p kyberlib-hybrid --all-features
	$(CARGO) test -p kyberlib-pkcs8 --all-features

test-no-std: ## Build the safe core with no default features.
	$(CARGO) check -p kyberlib --lib --no-default-features

# --------------------------------------------------------------- quality
clippy: ## clippy -D warnings as CI runs it (the fips feature needs AWS-LC, so CI runs it separately).
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) clippy -p kyberlib --all-targets --features hazmat -- -D warnings
	$(CARGO) clippy -p kyberlib --all-targets --features kem-traits -- -D warnings
	$(CARGO) clippy -p kyberlib-hybrid --all-targets --all-features -- -D warnings
	$(CARGO) clippy -p kyberlib-pkcs8 --all-targets --all-features -- -D warnings

fmt: ## Apply rustfmt across the workspace.
	$(CARGO) fmt --all

fmt-check: ## Verify rustfmt across the workspace (no writes).
	$(CARGO) fmt --all -- --check

doc: ## Strict rustdoc build.
	RUSTDOCFLAGS="$(RUSTDOCFLAGS)" $(CARGO) doc --no-deps --workspace

# --------------------------------------------------------------- supply chain
deny: ## cargo deny check (advisories, bans, licenses, sources).
	$(CARGO) deny --all-features check

vet: ## cargo vet --locked, as CI runs it (audited deps; requires `cargo install cargo-vet`).
	$(CARGO) vet --locked

machete: ## cargo machete (unused dep detection).
	$(CARGO) machete

# --------------------------------------------------------------- MSRV / no_std
msrv: ## Verify the declared MSRV (Rust 1.89) builds across feature combos.
	$(CARGO) +1.89.0 check --workspace --all-features
	$(CARGO) +1.89.0 check -p kyberlib --no-default-features

no-std: ## Verify no_std builds for the safe core.
	$(CARGO) check -p kyberlib --lib --no-default-features

# --------------------------------------------------------------- packaging
vendor: ## Air-gapped build simulation: cargo vendor + offline build.
	$(CARGO) vendor --versioned-dirs vendor > /tmp/cargo-vendor.toml.fragment
	@echo "Append /tmp/cargo-vendor.toml.fragment to .cargo/config.toml to use."

# --------------------------------------------------------------- coverage
coverage: ## Run llvm-cov (nightly) and emit lcov.
	NOYALIB_COVERAGE=1 $(CARGO) +nightly llvm-cov --workspace --all-features --lcov --output-path lcov.info

# --------------------------------------------------------------- fuzz
# Requires nightly + cargo-fuzz: `cargo install cargo-fuzz`.
FUZZ_TARGET ?= fuzz_decap

fuzz-smoke: ## 10-second smoke fuzz against $(FUZZ_TARGET) (default: fuzz_decap).
	cd fuzz && cargo +nightly fuzz run $(FUZZ_TARGET) -- -runs=0 -max_total_time=10

fuzz: ## Run cargo fuzz against TARGET (default fuzz_decap, set RUNS for cap).
	cd fuzz && cargo +nightly fuzz run $(FUZZ_TARGET) $(if $(RUNS),-- -runs=$(RUNS),)

fuzz-list: ## List available fuzz targets.
	cd fuzz && cargo +nightly fuzz list

# --------------------------------------------------------------- miri
# Requires nightly + miri: `rustup +nightly component add miri`.
miri: ## Run the focused Miri subset.
	bash scripts/miri.sh

miri-full: ## Run the full Miri suite (slow — many minutes).
	bash scripts/miri.sh full

# --------------------------------------------------------------- dudect (constant-time analysis)
dudect: ## Run statistical constant-time analysis on decapsulate (scaffolded — phase 2b gate).
	bash scripts/dudect.sh

# --------------------------------------------------------------- KyberSlash regression guard (ADR 0003)
kyberslash-guard: ## Fail if any non-annotated `/ KYBER_Q` / `% KYBER_Q` appears in src (ADR 0003).
	bash scripts/test-kyberslash-guard.sh
	bash scripts/kyberslash-guard.sh

kyberslash-asm: ## Fail if the compiled library divides on secret data (every installed target, opt-level 3/s/z).
	python3 scripts/kyberslash_asm.py

non-exhaustive-guard: ## Fail if a public struct or enum lacks #[non_exhaustive] (#157).
	bash scripts/non-exhaustive-guard.sh

reuse: ## REUSE 3.3 licence and copyright check (requires `reuse`).
	reuse lint

demo: ## Render .github/demo.gif from .github/demo.tape (requires `vhs`).
	vhs .github/demo.tape

check-docs: ## Verify README structure, PR template sync, and version carriers.
	python3 scripts/check_docs.py

check-commits: ## Check commit messages on this branch against AGENTS.md section 4 (subject <= 50 chars).
	python3 scripts/check_commits.py "$$(git merge-base origin/main HEAD)..HEAD"

check-bench-gate: ## Test the release benchmark gate (scripts/bench_regression.py) on fake criterion output.
	python3 scripts/test_bench_regression.py

check-failure-rate: ## Recompute the decryption failure rate from paramsets.rs and check it against FIPS 203.
	python3 scripts/failure_probability.py --check

paper-facts: ## Regenerate the white paper's facts from the repository.
	python3 scripts/paper_facts.py

paper-bench: ## Time kyberlib against RustCrypto ml-kem for the white paper (machine-specific; commit the result).
	python3 scripts/paper_bench.py

check-paper: ## Fail if the white paper's generated facts are stale.
	python3 scripts/paper_facts.py --check

INCLUSIO_DIR ?= $(HOME)/team-rousseau/public/python/inclusio
INCLUSIO_PY  ?= $(shell [ -x "$(INCLUSIO_DIR)/.venv/bin/python" ] && echo "$(INCLUSIO_DIR)/.venv/bin/python" || echo python3)
paper: paper-facts ## Build the white paper PDF with inclusio (needs TeX Live).
	python3 scripts/paper_facts.py --build-info
	cd "$(INCLUSIO_DIR)" && "$(INCLUSIO_PY)" -m inclusio.cli.build --content-dir "$(CURDIR)/paper" \
	  build --mode camera-ready --doc kyberlib-whitepaper --force

paper-arxiv: paper ## Build and compile the arXiv source bundle with pdfLaTeX.
	python3 scripts/paper_arxiv.py "$(INCLUSIO_DIR)"

check-lock: ## Verify Cargo.lock third-party package count against baseline.
	python3 scripts/check_lock.py

check-complexity: ## Verify Rust LOC, cyclomatic, cognitive and Halstead limits against the baselines.
	python3 scripts/check_complexity.py
	python3 scripts/check_complexity_metrics.py

ct-asm-check: ## Emit release assembly and verify CT functions have no secret branches.
	bash scripts/ct-asm-check.sh

ct-valgrind: ## Run the Valgrind constant-time check at every opt level (needs valgrind + musl target).
	bash scripts/ct-valgrind.sh

# --------------------------------------------------------------- ACVP (phase 2)
acvp: ## Run NIST ACVP ML-KEM-512/768/1024 vectors (240 cases). Reports pass / fail per group.
	RUSTFLAGS='--cfg KYBER_SECURITY_PARAMETERat' \
	  $(CARGO) test -p kyberlib --test test_acvp --test test_acvp_key_checks -- --nocapture

acvp-refresh: ## Re-download NIST ACVP vectors and verify SHA-256.
	bash scripts/acvp-refresh.sh

# --------------------------------------------------------------- examples / bench
examples: ## Run all examples once each.
	$(CARGO) build --examples --workspace
	$(CARGO) run --example kem
	$(CARGO) run --example uake
	$(CARGO) run --example ake

bench: ## Run criterion benchmarks (sequential).
	$(CARGO) bench --workspace

BENCH_BASELINE ?= v0.0.27
BENCH_STAMP ?= target/bench-compare.stamp
bench-compare: ## Compare criterion api benches with a saved baseline (BENCH_BASELINE); fail on a >5% slowdown.
	@mkdir -p target
	@touch $(BENCH_STAMP)
	$(CARGO) bench --locked -p kyberlib --features benchmarking --bench api -- --baseline-lenient $(BENCH_BASELINE) --noplot
	python3 scripts/bench_regression.py --since $(BENCH_STAMP)

# --------------------------------------------------------------- SBOM / CBOM (phase 4)
sbom: ## Generate a CycloneDX 1.5 SBOM (requires `cargo install cargo-cyclonedx`).
	$(CARGO) cyclonedx --spec-version 1.5 --override-filename sbom

cbom: ## Generate and validate a CycloneDX 1.6 CBOM with cryptoProperties (requires cargo-cyclonedx + jq + python3).
	bash scripts/cbom.sh

check-cbom: ## Run CBOM validator regression tests and validate target/cbom.cdx.json.
	python3 scripts/test_check_cbom.py
	python3 scripts/check_cbom.py target/cbom.cdx.json

# --------------------------------------------------------------- hygiene
clean: ## cargo clean.
	$(CARGO) clean

# --------------------------------------------------------------- CI parity
ci: fmt-check clippy doc test deny machete kyberslash-guard non-exhaustive-guard reuse check-docs check-lock check-complexity check-commits check-bench-gate check-failure-rate check-paper ct-asm-check ## Run the local CI superset.
