.PHONY: check fmt test lint run

check:
	./scripts/check.sh

fmt:
	cargo fmt --all

test:
	cargo test --workspace

lint:
	cargo clippy --workspace --all-targets -- -D warnings

run:
	cargo run -p mendicant-agent
