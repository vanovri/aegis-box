# AegisBox Master Verification & Build Makefile
SHELL := /bin/bash

CARGO ?= cargo
NPM ?= npm
DOCKER_IMAGE ?= aegis-verify

TELEMETRY_SCRIPT := scripts/emit_telemetry_summary.mjs
TELEMETRY_OUT    := studio/public/telemetry/summary.json
TELEMETRY_LOGDIR := .telemetry-logs
PERF_REPORT      := docs/benchmarks/sandbox_perf.md
REDTEAM_REPORT   := docs/security/redteam_report.md
AEGIS_WASM_PATH  ?=

.PHONY: all check test redteam bench wasm-studio verify-all telemetry-summary verify-live docker-verify clean

all: verify-all

check:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	@if grep -rnE 'todo!\(|unimplemented!\(|#\[ignore\]' crates/; then \
		echo "ERROR: Forbidden stub/ignore macro detected in crates/"; \
		exit 1; \
	fi

test:
	$(CARGO) test --workspace --release

redteam:
	$(CARGO) run --release -p aegis-adversary --bin aegis-redteam -- --output-md docs/security/redteam_report.md --output-json docs/security/redteam_report.json

bench:
	$(CARGO) run --release -p aegis-bench --bin aegis-bench -- --iterations 100 --output-md docs/benchmarks/sandbox_perf.md --output-json docs/benchmarks/sandbox_perf.json

wasm-studio:
	$(CARGO) build --release -p aegis-wasm --target wasm32-unknown-unknown
	wasm-bindgen --target web --out-dir studio/src/wasm $${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/aegis_wasm.wasm
	cd studio && $(NPM) install --no-audit --no-fund && $(NPM) run test:run && $(NPM) run build

verify-all: check test redteam bench wasm-studio
	@echo "================================================================"
	@echo " AegisBox M01-M09 Full Verification Gate: 100% GREEN            "
	@echo "================================================================"

telemetry-summary:
	@echo "==> Emitting AegisBox VERIFIED_LIVE telemetry summary (camelCase, /1024 KB)..."
	@node $(TELEMETRY_SCRIPT) \
		--report $(PERF_REPORT) \
		--redteam $(REDTEAM_REPORT) \
		--out $(TELEMETRY_OUT) \
		$(if $(AEGIS_WASM_PATH),--wasm $(AEGIS_WASM_PATH),) \
		--strict

verify-live: verify-all telemetry-summary
	@echo "==> Verifying summary.json parity (--verify --strict)..."
	@node $(TELEMETRY_SCRIPT) \
		--report $(PERF_REPORT) \
		--redteam $(REDTEAM_REPORT) \
		--out $(TELEMETRY_OUT) \
		$(if $(AEGIS_WASM_PATH),--wasm $(AEGIS_WASM_PATH),) \
		--verify --strict
	@echo "==> Running negative strict contract test (--report Cargo.toml --strict)..."
	@mkdir -p $(TELEMETRY_LOGDIR)
	@rm -f $(TELEMETRY_LOGDIR)/negative-summary.json
	@if node $(TELEMETRY_SCRIPT) \
		--report Cargo.toml \
		--redteam $(REDTEAM_REPORT) \
		--out $(TELEMETRY_LOGDIR)/negative-summary.json \
		$(if $(AEGIS_WASM_PATH),--wasm $(AEGIS_WASM_PATH),) \
		--strict > $(TELEMETRY_LOGDIR)/negative-test.log 2>&1; then \
		echo "ERROR: Negative strict test unexpectedly exited 0"; \
		exit 1; \
	fi
	@if [ -e "$(TELEMETRY_LOGDIR)/negative-summary.json" ]; then \
		echo "ERROR: Negative strict test created output file"; \
		exit 1; \
	fi
	@echo "==> Negative strict test PASSED (EXIT 1, no output file created)."
	@echo "==> AegisBox VERIFIED_LIVE gate PASSED."

docker-verify:
	docker build -f Dockerfile.linux-verify -t $(DOCKER_IMAGE) .
	docker run --rm --privileged --cgroupns=host $(DOCKER_IMAGE) make verify-all

clean:
	$(CARGO) clean
	rm -rf studio/dist studio/src/wasm
