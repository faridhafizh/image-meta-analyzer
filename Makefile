.PHONY: fmt lint test check

fmt: ## verify formatting (no diff)
	cargo fmt --check

lint: ## clippy on every target and feature combination
	cargo clippy --no-default-features --all-targets -- -D warnings
	cargo clippy --features tui --all-targets -- -D warnings
	cargo clippy --features gui --all-targets -- -D warnings
	cargo clippy --features ai --all-targets -- -D warnings
	cargo clippy --features update --all-targets -- -D warnings

test: ## run the test suite for every feature combination
	cargo test --no-default-features
	cargo test --features tui
	cargo test --features gui
	cargo test --features ai
	cargo test --features update

check: fmt lint test ## run all quality gates
