.PHONY: test build web run worker
test:
	go test -race ./...
build:
	go build -trimpath -o bin/easm ./cmd/easm
web:
	cd web && npm ci && npm run build
run:
	go run ./cmd/easm -mode server
worker:
	go run ./cmd/easm -mode worker
