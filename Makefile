GO ?= go
NPM ?= npm

.PHONY: gate fmt vet build test ts

gate: fmt vet build test ts

fmt:
	@test -z "$$(gofmt -l cmd internal pkg config examples)" || \
		(echo "gofmt needed:"; gofmt -l cmd internal pkg config examples; exit 1)

vet:
	$(GO) vet ./...

build:
	$(GO) build ./...

test:
	$(GO) test -race ./...

ts:
	cd clients/ts && $(NPM) ci && $(NPM) run typecheck && $(NPM) test
