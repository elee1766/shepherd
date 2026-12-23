BINARY := shepherd
MODULE := github.com/elee1766/shepherd
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build build-alpine web-build test test-short vet check clean

all: web-build build

web-build:
	@if [ -f web/package.json ]; then \
		npm --prefix web run build && touch web/dist/.gitkeep; \
	fi

build:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/shepherd

build-alpine: web-build
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-amd64 ./cmd/shepherd

test:
	go test -race -count=1 ./...

test-short:
	go test -race -short ./...

vet:
	go vet ./...

check: vet test

clean:
	rm -rf bin/ dist/ web/dist/
