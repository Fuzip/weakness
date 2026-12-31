.DEFAULT_GOAL = help

## —— Weakness 📁 ————————————————————————————————————————————————————————————————
.PHONY: help test test-go test-frontend run clean-data testenv-up testenv-down

help: ## Outputs this help screen
	@grep -E '(^[a-zA-Z0-9\./_-]+:.*?##.*$$)|(^##)' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}{printf "\033[32m%-30s\033[0m %s\n", $$1, $$2}' | sed -e 's/\[32m##/[33m/'

## —— Builds 📦 —————————————————————————————————————————————————————————————
.PHONY: build build_frontend build_frontend_dev run

build: ## Builds the React frontend into web/dist (embedded in the binary), then the Go binary.
build: build_frontend
	@go build -o bin/weakness .

build_frontend: ## Frontend sources live in frontend/ and are built into web/dist.
	@cd frontend && npm ci && npm run build

build_frontend_dev: ## Vite dev server with hot reload on :5173, proxying /api to a `weakness serve` on :8080.
	@cd frontend && npm run dev

run: ## Runs the server on :8080, serving the React frontend and the API.
run: build
	@./bin/weakness serve

## —— Docker 🐳 —————————————————————————————————————————————————————————————
.PHONY: docker_build docker_run

docker_build: ## Builds the Docker image with the Go binary and the React frontend embedded.
	@docker build -t weakness .

docker_run: ## Runs the Docker image with the Go binary and the React frontend embedded.
	@docker run --rm \
       --name weakness \
       -p 127.0.0.1:8080:8080 \
       -e WEAKNESS_PASSWORD \
       -v weakness-data:/data \
       weakness

## —— Tests 🧪 ———————————————————————————————————————————————————————————————
.PHONY: test test-go test-frontend testenv-up testenv-down

test: ## Runs Go and frontend tests.
test: test-go test-frontend

test-go: ## Runs Go tests and vetting.
	@go vet ./...
	@go test ./...

test-frontend: ## Runs frontend tests and type checking.
	@cd frontend && npm ci && npm run typecheck && npm test

testenv-up: ## Two local TLS Docker daemons with deliberately outdated apps (see scripts/testenv.sh).
	@./scripts/testenv.sh up

testenv-down: ## Shuts down both local TLS Docker daemons (see scripts/testenv.sh).
	@./scripts/testenv.sh down

clean-data: ## Removes everything under data/: database, SBOMs, HTTP cache, Trivy cache.
	@if [ -d data ]; then find data -mindepth 1 -delete; fi
	@echo "data/ cleaned"
