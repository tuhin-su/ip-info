PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
BIN_NAME ?= trace

.PHONY: all build debug test check clean install uninstall

all: build

build:
	cargo build --release

debug:
	cargo build

test:
	cargo test

check:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test

clean:
	cargo clean

install: build
	mkdir -p $(BINDIR)
	install -m 755 target/release/ip-info $(BINDIR)/$(BIN_NAME)

uninstall:
	rm -f $(BINDIR)/$(BIN_NAME)
