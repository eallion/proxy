.PHONY: web-build build test dev-go dev-web

web-build:
	cd web && pnpm install && pnpm build

build: web-build
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/hub-proxy ./cmd/proxy

test:
	go test -v ./...

dev-go:
	go run ./cmd/proxy -config config.yaml

dev-web:
	cd web && pnpm dev
