PREFIX ?= /usr
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin
export GO111MODULE := on

all: generate-version-and-build

MAKEFLAGS += --no-print-directory

generate-version-and-build:
	@export GIT_CEILING_DIRECTORIES="$(realpath $(CURDIR)/..)" && \
	tag="$$(git describe --dirty 2>/dev/null)" && \
	ver="$$(printf 'package main\n\nconst Version = "%s"\n' "$$tag")" && \
	[ "$$(cat version.go 2>/dev/null)" != "$$ver" ] && \
	echo "$$ver" > version.go && \
	git update-index --assume-unchanged version.go || true
	@$(MAKE) wolfguard-go

wolfguard-go: $(wildcard *.go) $(wildcard */*.go)
	go build -v -o "$@"

install: wolfguard-go
	@install -v -d "$(DESTDIR)$(BINDIR)" && install -v -m 0755 "$<" "$(DESTDIR)$(BINDIR)/wolfguard-go"

# Both configurations, because the stockinterop build is a shipping artifact
# and the tag is the only thing that compiles it. device/backend_stockinterop.go
# and device/stocksuite_wolf_test.go are both behind //go:build stockinterop, so
# a plain `go test ./...` never builds the registration that artifact ships nor
# the test that asserts its primitives are wolfCrypt's rather than Go's. A build
# break or a mis-wired Register() there used to pass `make test` green
# (WOLFGUARD-AGILITY-ru33.63).
test: test-default test-stockinterop

test-default:
	go test ./...

test-stockinterop:
	go test -tags stockinterop ./...

clean:
	rm -f wolfguard-go

.PHONY: all clean test test-default test-stockinterop install generate-version-and-build
