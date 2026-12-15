GO ?= go
BIN ?= bin/preflight

.PHONY: all build test race vet fmt check run clean

all: check build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o $(BIN) .

test:
	$(GO) test -count=1 ./...

race:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l .

check: vet test

run: build
	ADDR=127.0.0.1:8090 BASE_URL=http://127.0.0.1:8090 ./$(BIN)

clean:
	rm -rf bin
