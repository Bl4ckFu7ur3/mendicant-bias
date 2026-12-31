.PHONY: check check-all check-service check-workspace fmt test lint run

# The workspace checks. Deliberately without the service: `services/intelligence-api` is not
# a workspace member, and this target must stay runnable without a database.
check: check-workspace

check-workspace:
	./scripts/check.sh

# The service checks. Needs a database - the script refuses instead of skipping.
check-service:
	./scripts/check_service.sh

# Everything. This is the target to use when claiming "all checks pass".
check-all: check-workspace check-service

fmt:
	cargo fmt --all
	cd services/intelligence-api && cargo fmt --all

test:
	cargo test --workspace
	cd services/intelligence-api && cargo test

lint:
	cargo clippy --workspace --all-targets -- -D warnings
	cd services/intelligence-api && cargo clippy --all-targets -- -D warnings

run:
	cargo run -p mendicant-agent
