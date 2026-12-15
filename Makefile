# PCARA Development Makefile

.PHONY: help start stop test logs clean build db-shell status \
	rust-build rust-test rust-fmt rust-clippy rust-doctor scan-demo \
	rust-bridges-demo rust-workspace-demo

# Default target
help:
	@echo "PCARA development commands"
	@echo "=========================="
	@echo "v1 compatibility stack:"
	@echo "  start       - Start the Docker development environment"
	@echo "  stop        - Stop all services"
	@echo "  test        - Run the v1 setup smoke test"
	@echo "  logs        - Show all service logs"
	@echo "  clean       - Stop and remove all containers/volumes"
	@echo "  build       - Build all Docker services"
	@echo "  db-shell    - Connect to PostgreSQL"
	@echo "  api-logs    - Show API Gateway logs"
	@echo "  status      - Show service status"
	@echo "Phase 1 Rust engine:"
	@echo "  rust-build  - Build the Cargo workspace"
	@echo "  rust-test   - Run workspace tests and golden fixtures"
	@echo "  rust-fmt    - Check formatting"
	@echo "  rust-clippy - Run clippy with warnings denied"
	@echo "  rust-doctor - Check local engine readiness"
	@echo "  scan-demo   - Scan fixtures/python-basic into target/demo-scan"
	@echo "  rust-bridges-demo   - Scan fixtures/http-openapi and validate bridges"
	@echo "  rust-workspace-demo - Store/verify a scan in target/demo-workspace"

# Start development environment
start:
	@echo "Starting PCARA development environment..."
	@docker-compose -f docker-compose.dev.yml --profile legacy up -d --build
	@echo "Services started. Access frontend at http://localhost:3001"

# Stop all services
stop:
	@echo "Stopping PCARA services..."
	@docker-compose -f docker-compose.dev.yml --profile legacy down

# Run v1 tests
test:
	@echo "Running PCARA setup tests..."
	@sleep 5
	@python3 test-setup.py

# Show logs for all services
logs:
	@docker-compose -f docker-compose.dev.yml --profile legacy logs -f

# Show API Gateway logs specifically
api-logs:
	@docker-compose -f docker-compose.dev.yml --profile legacy logs -f api-gateway

# Clean everything (remove containers and volumes)
clean:
	@echo "Cleaning up PCARA environment..."
	@docker-compose -f docker-compose.dev.yml --profile legacy down -v
	@docker system prune -f

# Build all services
build:
	@echo "Building PCARA services..."
	@docker-compose -f docker-compose.dev.yml --profile legacy build

# Connect to database shell
db-shell:
	@docker-compose -f docker-compose.dev.yml --profile legacy exec postgres psql -U pcara_user -d pcara_dev

# Check service status
status:
	@echo "PCARA service status:"
	@echo "====================="
	@docker-compose -f docker-compose.dev.yml --profile legacy ps

# Phase 1 Rust engine
rust-build:
	cargo build --workspace --locked

rust-test:
	cargo test --workspace --locked

rust-fmt:
	cargo fmt --all -- --check

rust-clippy:
	cargo clippy --workspace --all-targets --locked -- -D warnings

rust-doctor:
	cargo run --quiet --locked -p pcara-cli -- doctor

scan-demo:
	cargo run --quiet --locked -p pcara-cli -- scan fixtures/python-basic \
		--output target/demo-scan --allow-partial --force

rust-bridges-demo:
	cargo run --quiet --locked -p pcara-cli -- scan fixtures/http-openapi \
		--output target/demo-http-scan --force
	cargo run --quiet --locked -p pcara-cli -- validate target/demo-http-scan

rust-workspace-demo:
	rm -rf target/demo-workspace target/demo-workspace-out
	cargo run --quiet --locked -p pcara-cli -- scan fixtures/http-openapi \
		--output target/demo-workspace-out --workspace target/demo-workspace --force
	cargo run --quiet --locked -p pcara-cli -- workspace verify target/demo-workspace
