VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
TARGETS := darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 linux/arm
DOCS    := LICENSE README.md THIRD_PARTY_NOTICES.md

.PHONY: build test vet all dist formula notices clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o pingocchio .

test:
	go test ./...

vet:
	go vet ./...

# Cross-compile every supported platform into dist/bin.
all: vet
	@mkdir -p dist/bin
	@for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		echo "building $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch GOARM=7 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/bin/pingocchio-$$os-$$arch . || exit 1; \
	done

# Release archives and their checksums: dist/pingocchio_<version>_<os>_<arch>.tar.gz
dist: test all
	@v=$(VERSION); v=$${v#v}; cd dist && rm -f *.tar.gz checksums.txt && for t in $(TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; name=pingocchio_$${v}_$${os}_$${arch}; \
		mkdir -p $$name && cp bin/pingocchio-$$os-$$arch $$name/pingocchio && (cd .. && cp $(DOCS) dist/$$name/) && \
		tar -czf $$name.tar.gz $$name && rm -rf $$name || exit 1; \
	done && (sha256sum *.tar.gz 2>/dev/null || shasum -a 256 *.tar.gz) > checksums.txt && ls -l *.tar.gz checksums.txt

# Homebrew formula for the archives in dist/, written to dist/pingocchio.rb.
formula:
	sh packaging/formula.sh $(VERSION)

notices:
	python3 packaging/notices.py

clean:
	rm -rf dist pingocchio
