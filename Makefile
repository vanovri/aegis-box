# AegisBox Master Verification & Build Makefile
SHELL := /bin/bash

CARGO ?= cargo
NPM ?= npm
DOCKER_IMAGE ?= aegis-verify

.PHONY: all check test redteam bench wasm-studio verify-all docker-verify clean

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

docker-verify:
	docker build -f Dockerfile.linux-verify -t $(DOCKER_IMAGE) .
	docker run --rm --privileged $(DOCKER_IMAGE) make verify-all

clean:
	$(CARGO) clean
	rm -rf studio/dist studio/src/wasm
