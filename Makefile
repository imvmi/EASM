.PHONY: test build web run worker release clean
test:
	go test -race ./...
build: web
	CGO_ENABLED=0 go build -trimpath -o bin/easm ./cmd/easm
web:
	cd web && npm ci && npm run build
run:
	go run ./cmd/easm serve
worker:
	go run ./cmd/easm -mode worker
release: web
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o bin/easm-linux-amd64 ./cmd/easm
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o bin/easm-linux-arm64 ./cmd/easm
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o bin/easm-darwin-arm64 ./cmd/easm
clean:
	rm -rf bin
