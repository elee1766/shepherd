BINARY := shepherd
IMPORT_BINARY := shepherd-import
MODULE := github.com/elee1766/shepherd
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build build-import build-alpine build-import-alpine openapi web-build test test-short vet check clean

all: web-build build build-import

openapi:
	go run ./cmd/shepherd openapi -o openapi.json
	cd web && corepack yarn openapi-typescript ../openapi.json -o src/schema.d.ts

web-build:
	@if [ -f web/package.json ]; then \
		(cd web && corepack yarn build) && touch web/dist/.gitkeep; \
	fi

build:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/shepherd

build-import:
	go build -ldflags "$(LDFLAGS)" -o bin/$(IMPORT_BINARY) ./cmd/shepherd-import

build-alpine: web-build
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-amd64 ./cmd/shepherd

build-import-alpine:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(IMPORT_BINARY)-linux-amd64 ./cmd/shepherd-import

test:
	go test -race -count=1 ./...

test-short:
	go test -race -short ./...

vet:
	go vet ./...

check: vet test

clean:
	rm -rf bin/ dist/ web/dist/*
	@touch web/dist/.gitkeep
