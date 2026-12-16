.PHONY: all build clean

BINARY := bin/sec-audit

all: build

build:
	mkdir -p bin
	go build -o $(BINARY) ./cmd/sec-audit

clean:
	rm -f $(BINARY)
