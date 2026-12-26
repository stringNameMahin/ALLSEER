# ALLSEER: Adaptive Language-guided Low-level System Execution Enforcement Runtime
#
# Layout note: eBPF-dependent code is guarded by `//go:build linux && ebpf`.
# The default targets build and vet everything EXCEPT that code, so the design
# and interface layers stay buildable on any OS. Use the `ebpf-*` targets on a
# Linux host with clang + libbpf to work on the collector implementation.

SHELL       := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

# --- Toolchain ---------------------------------------------------------------
GO        ?= go
CLANG     ?= clang
GOBIN     ?= $(shell $(GO) env GOPATH)/bin

# --- Build metadata ----------------------------------------------------------
MODULE    := github.com/stringNameMahin/ALLSEER
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT    ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE      ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X '$(MODULE)/internal/buildinfo.Version=$(VERSION)' \
	-X '$(MODULE)/internal/buildinfo.Commit=$(COMMIT)' \
	-X '$(MODULE)/internal/buildinfo.Date=$(DATE)'

# --- Paths -------------------------------------------------------------------
BIN_DIR   := bin
BPF_DIR   := bpf
CMDS      := allseerd allseerctl allseer-shim

# eBPF compilation. CO-RE requires BTF; ARCH maps to the __TARGET_ARCH_* define.
ARCH      := $(shell uname -m 2>/dev/null | sed 's/x86_64/x86/; s/aarch64/arm64/')
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I$(BPF_DIR)/include -Wall -Werror

# libbpfgo binds to libbpf through cgo, but its own cgo directives ask only for
# -lelf -lz: libbpf itself has to come from the caller. Everything built or
# tested with `-tags ebpf` therefore needs this, and gets an undefined-reference
# link failure without it. pkg-config is the source of truth so a libbpf
# installed somewhere other than /usr/lib still resolves; the literal is a
# fallback for a host with the library but no .pc file.
#
# Not exported: only the ebpf commands pass it, so default targets never link
# against a libbpf the host may not have.
CGO_LDFLAGS ?= $(shell pkg-config --libs libbpf 2>/dev/null || echo -lbpf)

##@ General

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS=":.*##"; printf "\nALLSEER development targets\n\nUsage: make \033[36m<target>\033[0m\n"} \
		/^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2 } \
		/^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) }' $(MAKEFILE_LIST)
	@echo ""

##@ Build

.PHONY: build
build: $(addprefix build-,$(CMDS)) ## Build all binaries (no eBPF)

.PHONY: build-%
build-%: ## Build a single binary, e.g. make build-allseerd
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$* ./cmd/$*

.PHONY: build-ebpf
build-ebpf: bpf ## Build binaries with the eBPF collector linked in (Linux only)
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=1 CGO_LDFLAGS="$(CGO_LDFLAGS)" $(GO) build -trimpath -tags "ebpf" \
		-ldflags "$(LDFLAGS)" -o $(BIN_DIR)/allseerd ./cmd/allseerd
	CGO_ENABLED=1 CGO_LDFLAGS="$(CGO_LDFLAGS)" $(GO) build -tags "ebpf" ./...

.PHONY: bpf
bpf: ## Compile eBPF C sources to CO-RE objects (needs clang + bpftool)
	@command -v $(CLANG) >/dev/null || { echo "clang not found"; exit 1; }
	@test -f $(BPF_DIR)/include/vmlinux.h || $(MAKE) vmlinux
	@for src in $(BPF_DIR)/*.bpf.c; do \
		[ -e "$$src" ] || { echo "no eBPF sources yet, skipping"; exit 0; }; \
		echo "  CC  $$src"; \
		$(CLANG) $(BPF_CFLAGS) -c "$$src" -o "$${src%.c}.o"; \
	done

.PHONY: vmlinux
vmlinux: ## Generate bpf/include/vmlinux.h from the running kernel's BTF
	@mkdir -p $(BPF_DIR)/include
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $(BPF_DIR)/include/vmlinux.h

.PHONY: clean
clean: ## Remove build artifacts
	rm -rf $(BIN_DIR) $(BPF_DIR)/*.o coverage.out coverage.html

##@ Install

# Installed layout. The daemon's built-in defaults expect these paths, and the
# installed allseerd.yaml is written with whatever they are set to. DESTDIR
# stages an install for packaging. The state directory is fixed because the
# systemd unit's StateDirectory names it.
PREFIX     ?= /usr
BINDIR     ?= $(PREFIX)/bin
LIBDIR     ?= $(PREFIX)/lib/allseer
DOCDIR     ?= $(PREFIX)/share/doc/allseer
SYSCONFDIR ?= /etc/allseer
UNITDIR    ?= $(PREFIX)/lib/systemd/system
STATEDIR   := /var/lib/allseer

INSTALL_FILES := $(BIN_DIR)/allseerd-ebpf $(BIN_DIR)/allseer-shim $(BIN_DIR)/allseerctl $(BPF_DIR)/allseer.bpf.o
SUBST := sed -e 's|@BINDIR@|$(BINDIR)|g' -e 's|@LIBDIR@|$(LIBDIR)|g' \
	-e 's|@DOCDIR@|$(DOCDIR)|g' -e 's|@SYSCONFDIR@|$(SYSCONFDIR)|g'

.PHONY: release
release: ## Build what make install installs: the ebpf daemon, shim, CLI and BPF object
	./scripts/ci/tools.sh libbpf bpf-headers bpftool
	$(MAKE) build-allseer-shim build-allseerctl
	CPATH="$(BPF_HDR_DIR)/include" $(MAKE) bpf
	$(EBPF_ENV) $(GO) build -trimpath -tags ebpf -ldflags "$(LDFLAGS)" \
		-o $(BIN_DIR)/allseerd-ebpf ./cmd/allseerd

# Copies only. Building here would run the Go toolchain as root and leave
# root-owned files in the build tree and the module cache.
.PHONY: install
install: ## Install the release build (run make release first; DESTDIR and PREFIX honoured)
	@for f in $(INSTALL_FILES); do test -f "$$f" || \
		{ echo "missing $$f: run make release first, as your own user"; exit 1; }; done
	install -D -m 0755 $(BIN_DIR)/allseerd-ebpf $(DESTDIR)$(BINDIR)/allseerd
	install -D -m 0755 $(BIN_DIR)/allseer-shim $(DESTDIR)$(BINDIR)/allseer-shim
	install -D -m 0755 $(BIN_DIR)/allseerctl $(DESTDIR)$(BINDIR)/allseerctl
	install -D -m 0644 $(BPF_DIR)/allseer.bpf.o $(DESTDIR)$(LIBDIR)/allseer.bpf.o
	install -D -m 0644 configs/allseerd.example.yaml $(DESTDIR)$(DOCDIR)/allseerd.example.yaml
	install -m 0644 LICENSE $(DESTDIR)$(DOCDIR)/LICENSE
	install -m 0644 $(BPF_DIR)/LICENSE $(DESTDIR)$(DOCDIR)/LICENSE.bpf
	install -m 0644 THIRD_PARTY_LICENSES $(DESTDIR)$(DOCDIR)/THIRD_PARTY_LICENSES
	install -d -m 0755 $(DESTDIR)$(SYSCONFDIR) $(DESTDIR)$(SYSCONFDIR)/profiles $(DESTDIR)$(UNITDIR)
	install -d -m 0700 $(DESTDIR)$(STATEDIR)
	$(SUBST) deploy/systemd/allseerd.service.in > $(DESTDIR)$(UNITDIR)/allseerd.service
	chmod 0644 $(DESTDIR)$(UNITDIR)/allseerd.service
	@# Configuration an operator may have edited is never overwritten. The
	@# generated file goes through a temporary file, not the build tree, which
	@# this target must not write to when it runs as root.
	@cfg=$$(mktemp); trap 'rm -f "$$cfg"' EXIT; $(SUBST) deploy/allseerd.yaml.in > "$$cfg"; \
	for pair in $$cfg:allseerd.yaml configs/rules.default.yaml:rules.yaml \
		configs/sensitivity.default.yaml:sensitivity.yaml \
		$(foreach p,$(wildcard configs/profiles/*.yaml),$(p):profiles/$(notdir $(p))); do \
		src=$${pair%%:*}; dst=$(DESTDIR)$(SYSCONFDIR)/$${pair##*:}; \
		if [ -e "$$dst" ]; then echo "kept $$dst"; \
		else install -m 0644 "$$src" "$$dst"; echo "installed $$dst"; fi; done
	@echo ""
	@echo "Installed. With systemd: systemctl daemon-reload && systemctl enable --now allseerd"

.PHONY: uninstall
uninstall: ## Remove what make install installed, except configuration and the audit log
	rm -f $(DESTDIR)$(BINDIR)/allseerd $(DESTDIR)$(BINDIR)/allseer-shim $(DESTDIR)$(BINDIR)/allseerctl
	rm -f $(DESTDIR)$(LIBDIR)/allseer.bpf.o $(DESTDIR)$(UNITDIR)/allseerd.service
	rm -f $(addprefix $(DESTDIR)$(DOCDIR)/,allseerd.example.yaml LICENSE LICENSE.bpf THIRD_PARTY_LICENSES)
	-rmdir $(DESTDIR)$(LIBDIR) $(DESTDIR)$(DOCDIR) 2>/dev/null
	@echo "kept $(DESTDIR)$(SYSCONFDIR) and $(DESTDIR)$(STATEDIR) (configuration and audit log)"

.PHONY: install-check
install-check: ## Install into a scratch DESTDIR and check the layout, the config and the unit
	rm -rf $(CI_OUT)/install-root
	$(MAKE) install DESTDIR=$(CURDIR)/$(CI_OUT)/install-root
	./scripts/ci/check-install.sh $(CURDIR)/$(CI_OUT)/install-root $(BINDIR) $(LIBDIR) $(SYSCONFDIR) $(UNITDIR)
	./scripts/ci/check-emails.sh $(CURDIR)/$(CI_OUT)/install-root

# A Debian package of the release build. The version is derived from the
# commit until the project tags releases. The maintainer is a fixed
# placeholder: nothing about whoever builds the package goes into it.
DEB_VERSION ?= 0.0.0~git$(shell date -u +%Y%m%d).$(COMMIT)
DEB_ARCH    ?= $(shell dpkg --print-architecture 2>/dev/null || echo unknown)
MAINTAINER  ?= ALLSEER Maintainers <<placeholder>@gmail.com>
DEB_ROOT    := $(BIN_DIR)/deb-root
DEB_FILE     = $(BIN_DIR)/allseer_$(DEB_VERSION)_$(DEB_ARCH).deb

.PHONY: deb
deb: ## Build a .deb from the release build (run make release first; needs dpkg-deb)
	rm -rf $(DEB_ROOT)
	$(MAKE) install DESTDIR=$(CURDIR)/$(DEB_ROOT) PREFIX=/usr
	install -d $(DEB_ROOT)/DEBIAN
	sed -e 's|@VERSION@|$(DEB_VERSION)|' -e 's|@ARCH@|$(DEB_ARCH)|' -e 's|@MAINTAINER@|$(MAINTAINER)|' \
		-e "s|@LIBC@|$$(./scripts/ci/libc-version.sh $(DEB_ROOT)/usr/bin/*)|" \
		deploy/debian/control.in > $(DEB_ROOT)/DEBIAN/control
	install -m 0644 deploy/debian/conffiles $(DEB_ROOT)/DEBIAN/conffiles
	install -m 0644 deploy/debian/copyright $(DEB_ROOT)/usr/share/doc/allseer/copyright
	install -m 0755 deploy/debian/postinst deploy/debian/prerm deploy/debian/postrm $(DEB_ROOT)/DEBIAN/
	dpkg-deb --root-owner-group --build $(DEB_ROOT) $(DEB_FILE)
	./scripts/ci/check-deb.sh $(DEB_FILE)
	./scripts/ci/check-emails.sh $(DEB_ROOT)

# The same release build as an .rpm, from the same staged install. The version
# keeps the deb's ~git suffix, which rpm also sorts before a release.
RPM_ARCH ?= $(shell uname -m)
RPM_ROOT := $(BIN_DIR)/rpm-root
RPM_TOP  := $(BIN_DIR)/rpmbuild
RPM_FILE  = $(BIN_DIR)/allseer-$(DEB_VERSION)-1.$(RPM_ARCH).rpm

.PHONY: rpm
rpm: ## Build an .rpm from the release build (run make release first; needs rpmbuild, rpm2cpio, cpio)
	rm -rf $(RPM_ROOT) $(RPM_TOP)
	$(MAKE) install DESTDIR=$(CURDIR)/$(RPM_ROOT) PREFIX=/usr
	install -d $(RPM_TOP)
	sed -e 's|@VERSION@|$(DEB_VERSION)|' -e 's|@MAINTAINER@|$(MAINTAINER)|' -e 's|@STAGE@|$(CURDIR)/$(RPM_ROOT)|' \
		deploy/rpm/allseer.spec.in > $(RPM_TOP)/allseer.spec
	rpmbuild -bb --quiet --target $(RPM_ARCH) --define "_topdir $(CURDIR)/$(RPM_TOP)" \
		--define "_rpmdir $(CURDIR)/$(BIN_DIR)" \
		--define "_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
		$(RPM_TOP)/allseer.spec
	./scripts/ci/check-rpm.sh $(RPM_FILE)
	./scripts/ci/check-emails.sh $(RPM_ROOT)

##@ Quality

.PHONY: check
check: fmt-check vet lint schema-check test ## Run every check the CI pipeline runs

.PHONY: fmt
fmt: ## Format all Go source
	$(GO) fmt ./...

.PHONY: fmt-check
fmt-check: ## Fail if any file is not gofmt-clean
	@out=$$(gofmt -l . 2>/dev/null); \
	if [ -n "$$out" ]; then echo "not gofmt-clean:"; echo "$$out"; exit 1; fi
	@echo "gofmt: clean"

.PHONY: vet
vet: ## Run go vet
	$(GO) vet ./...

.PHONY: lint
lint: ## Run golangci-lint. Required: a gate that skips itself is not a gate
	@command -v golangci-lint >/dev/null || { \
		echo "golangci-lint not found, and lint is part of check."; \
		echo "Install it with the same toolchain this module targets:"; \
		echo "  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.5.0"; \
		echo "A released binary built with an older Go refuses to run here."; \
		exit 1; }
	golangci-lint run ./...

.PHONY: test
test: ## Run unit tests
	$(GO) test -race -count=1 ./...

# Not part of `check`. `check` is what CI runs and what has to pass on a
# developer laptop of any OS; this needs clang, libbpf and a kernel, and the
# tests that matter most in it need root as well. Keeping them apart is the same
# split the build tag makes: the portable layer must stay testable everywhere.
.PHONY: test-ebpf
test-ebpf: bpf ## Vet and test the eBPF-tagged code (Linux + libbpf; loading needs root)
	CGO_ENABLED=1 CGO_LDFLAGS="$(CGO_LDFLAGS)" $(GO) vet -tags "ebpf" ./...
	CGO_ENABLED=1 CGO_LDFLAGS="$(CGO_LDFLAGS)" $(GO) test -tags "ebpf" -count=1 ./...
	@echo ""
	@echo "Tests that load BPF skip unless run as root. For the full run:"
	@echo "  sudo -E env PATH=\$$PATH CGO_LDFLAGS=\"$(CGO_LDFLAGS)\" \\"
	@echo "    $(GO) test -tags ebpf -count=1 ./internal/telemetry/"

# The shipped binaries end to end: allseerd as root with the real object,
# allseer-shim launching agents as nobody. Needs root, BTF and cgroup v2.
.PHONY: test-e2e
test-e2e: bpf ## Run the end-to-end suite as root against freshly built binaries
	@mkdir -p $(BIN_DIR)/e2e
	CGO_ENABLED=1 CGO_LDFLAGS="$(CGO_LDFLAGS)" $(GO) build -tags ebpf -o $(BIN_DIR)/e2e/allseerd ./cmd/allseerd
	$(GO) build -o $(BIN_DIR)/e2e/allseer-shim ./cmd/allseer-shim
	$(GO) build -o $(BIN_DIR)/e2e/allseerctl ./cmd/allseerctl
	$(GO) test -c -o $(BIN_DIR)/e2e/e2e.test ./test/e2e
	cd test/e2e && sudo env ALLSEER_E2E_BIN=$(CURDIR)/$(BIN_DIR)/e2e \
		ALLSEER_E2E_OBJECT=$(CURDIR)/$(BPF_DIR)/allseer.bpf.o $(CURDIR)/$(BIN_DIR)/e2e/e2e.test -test.v -test.count=1

.PHONY: golden
golden: ## Regenerate the committed golden decision streams, then review the diff
	@echo "Regenerating test/testdata/golden/ from the real pipeline..."
	$(GO) test ./test/golden/ -run 'TestGolden$$' -update -count=1 -v
	@echo ""
	@echo "Golden streams rewritten. Review the diff before committing:"
	@echo "  git diff -- test/testdata/golden/"
	@echo "A change here is a change in what the system concludes about a session."

.PHONY: cover
cover: ## Run tests and open an HTML coverage report
	$(GO) test -race -count=1 -coverprofile=coverage.out ./...
	$(GO) tool cover -html=coverage.out -o coverage.html
	@echo "wrote coverage.html"

.PHONY: tidy
tidy: ## Tidy and verify go.mod / go.sum
	$(GO) mod tidy
	$(GO) mod verify

##@ Codegen

# The Go view of the kernel/user ABI is derived from bpf/include/allseer_event.h
# rather than written down twice. The header's own preamble states why: a
# mismatch between the two sides "does not produce a clean error; it produces
# plausible garbage that flows straight into governance decisions".
#
# Note that `make test` already enforces staleness, through
# TestGeneratedFileIsNotStale in internal/telemetry/abi. That is the stronger
# check of the two, because it runs anywhere `go test` runs — including hosts
# with no make at all. These targets exist so the check is also invocable by
# name, which is what the milestone issue asks for.

ABI_HEADER := $(BPF_DIR)/include/allseer_event.h
ABI_OUT    := internal/telemetry/abi/layout_gen.go

.PHONY: gen
gen: ## Regenerate the Go ABI from bpf/include/allseer_event.h
	$(GO) generate ./internal/telemetry/abi/
	@echo ""
	@echo "Review the diff before committing:"
	@echo "  git diff -- $(ABI_OUT)"
	@echo "A change here is a change in how kernel bytes are read."

.PHONY: gen-check
gen-check: ## Fail if the generated ABI is stale relative to the header
	$(GO) run ./internal/telemetry/abigen/cmd/abigen \
		-header $(ABI_HEADER) -out $(ABI_OUT) -package abi -check

##@ Benchmarks

# Deliberately absent from `check`. It needs root, a compiled object, a cgroup v2
# hierarchy and several hours, and it is a measurement rather than a gate: a
# result belongs in STATUS.md, not in a pipeline that has to pass before a merge.
.PHONY: bench-overhead
bench-overhead: ## Measure probe overhead against a cold build (root, hours; M5 W3)
	@echo "This needs root and takes hours. For the full acceptance run:"
	@echo "  sudo -E env PATH=\"\$$PATH\" GOMODCACHE=\"$$($(GO) env GOMODCACHE)\" \\"
	@echo "    CGO_LDFLAGS=\"$(CGO_LDFLAGS)\" \\"
	@echo "    bash scripts/bench-overhead.sh"
	@echo ""
	@echo "To check the harness without waiting (NOT acceptance-grade):"
	@echo "  ... bash scripts/bench-overhead.sh --quick"

.PHONY: bench-report
bench-report: ## Re-analyse a recorded session: make bench-report RUNS=bench/<id>.jsonl
	@test -n "$(RUNS)" || { echo "set RUNS=<session>.jsonl"; exit 2; }
	$(GO) run ./internal/telemetry/benchstat/cmd/benchstat -runs "$(RUNS)"

##@ Schemas

.PHONY: schema-check
schema-check: ## Validate example documents against the JSON schemas
	./scripts/validate-schemas.sh

##@ Meta

.PHONY: todo
todo: ## List every outstanding TODO in the tree
	@grep -rn "TODO" --include="*.go" --include="*.c" --include="*.h" --include="*.yaml" \
		cmd internal pkg bpf configs api || echo "no TODOs"

.PHONY: version
version: ## Print build metadata
	@echo "version=$(VERSION) commit=$(COMMIT) date=$(DATE)"

##@ CI

# One target per job in .github/workflows/ci.yml; `make ci` runs them all in
# pipeline order. Pinned tools install into bin/tools, outputs go to bin/ci.
include scripts/ci/versions.env

TOOLS_DIR   := $(CURDIR)/$(BIN_DIR)/tools
LIBBPF_DIR  := $(TOOLS_DIR)/libbpf
BPF_HDR_DIR := $(TOOLS_DIR)/libbpf-bpf
CI_OUT      := $(BIN_DIR)/ci
export PATH := $(TOOLS_DIR):$(PATH)

# cgo settings for the ebpf tag, against the pinned libbpf.
EBPF_ENV := CGO_ENABLED=1 CGO_CFLAGS="-I$(LIBBPF_DIR)/include" \
	CGO_LDFLAGS="$(LIBBPF_DIR)/lib/libbpf.a -lelf -lz"

# Default-tag builds need no libbpf. This keeps a CGO_LDFLAGS inherited from the
# caller's environment out of the CI jobs, so they link the same on any host.
# The ebpf commands set their own CGO_LDFLAGS through EBPF_ENV.
tools ci-lint ci-static ci-build ci-unit fuzz ci-integration ci-security release: CGO_LDFLAGS :=

.PHONY: tools
tools: ## Install every pinned CI tool into bin/tools
	./scripts/ci/tools.sh

.PHONY: ci
ci: ## Run the whole CI pipeline locally (integration uses sudo)
	$(MAKE) ci-lint
	$(MAKE) ci-static
	$(MAKE) ci-build
	$(MAKE) ci-unit
	$(MAKE) ci-integration
	$(MAKE) ci-security

.PHONY: ci-lint
ci-lint: ## CI job: gofmt, golangci-lint (both tag sets), go.mod tidiness, actionlint, shellcheck
	./scripts/ci/tools.sh golangci-lint actionlint shellcheck libbpf
	$(MAKE) fmt-check lint lint-ebpf
	$(GO) mod tidy -diff
	actionlint
	shellcheck -x scripts/*.sh scripts/ci/*.sh deploy/debian/postinst deploy/debian/prerm deploy/debian/postrm

# The ebpf-tagged files were vetted but never linted, so every linter the
# default build runs stopped at the build tag. Scoped to the packages that have
# tagged files, because golangci-lint with a tag set still has to typecheck
# what it loads.
.PHONY: lint-ebpf
lint-ebpf: ## Run golangci-lint over the ebpf-tagged code
	@command -v golangci-lint >/dev/null || { echo "golangci-lint not found; see make lint"; exit 1; }
	$(EBPF_ENV) golangci-lint run --build-tags ebpf ./internal/telemetry/... ./cmd/allseerd/...

.PHONY: ci-static
ci-static: ## CI job: go vet for both tag sets, ABI staleness, schema examples
	./scripts/ci/tools.sh libbpf check-jsonschema
	$(GO) vet ./...
	$(EBPF_ENV) $(GO) vet -tags ebpf ./...
	$(MAKE) gen-check
	@command -v check-jsonschema >/dev/null || { echo "check-jsonschema missing"; exit 1; }
	$(MAKE) schema-check

.PHONY: ci-build
ci-build: ## CI job: binaries, BPF object, ebpf daemon, integration test binary
	./scripts/ci/tools.sh libbpf bpf-headers bpftool
	$(MAKE) build
	CPATH="$(BPF_HDR_DIR)/include" $(MAKE) bpf
	@mkdir -p $(CI_OUT)
	$(EBPF_ENV) $(GO) build -trimpath -tags ebpf -ldflags "$(LDFLAGS)" \
		-o $(BIN_DIR)/allseerd-ebpf ./cmd/allseerd
	$(EBPF_ENV) $(GO) build -tags ebpf ./...
	@# No debug data in the test programs: it is compressed, and a few bytes of
	@# it look like an email address in about one build in five.
	$(EBPF_ENV) $(GO) test -c -ldflags "-s -w" -tags ebpf -cover -covermode=atomic \
		-coverpkg=./internal/telemetry/... -o $(CI_OUT)/telemetry-ebpf.test ./internal/telemetry
	$(GO) test -c -ldflags "-s -w" -o $(CI_OUT)/containment.test ./internal/containment
	$(GO) test -c -ldflags "-s -w" -o $(CI_OUT)/e2e.test ./test/e2e
	@# The workflow uploads these, and refuses to when one holds an address.
	./scripts/ci/check-emails.sh $(BIN_DIR)/allseerd $(BIN_DIR)/allseerctl $(BIN_DIR)/allseer-shim \
		$(BIN_DIR)/allseerd-ebpf $(CI_OUT)/telemetry-ebpf.test $(CI_OUT)/containment.test $(CI_OUT)/e2e.test
	$(MAKE) install-check
	$(MAKE) deb
	@# CI always builds the .rpm; a host without rpmbuild says so instead.
	@if command -v rpmbuild >/dev/null || [ -n "$${CI:-}" ]; then $(MAKE) rpm; \
	else echo "rpmbuild not found: the .rpm was not built here (CI builds it)"; fi

.PHONY: ci-unit
ci-unit: ## CI job: unit tests with race detector and coverage
	@mkdir -p $(CI_OUT)
	@status=0; \
	$(GO) test -race -count=1 -covermode=atomic -coverprofile=$(CI_OUT)/coverage.out \
		-json ./... > $(CI_OUT)/unit.json || status=$$?; \
	$(GO) tool cover -func=$(CI_OUT)/coverage.out > $(CI_OUT)/coverage.txt || true; \
	$(GO) tool cover -html=$(CI_OUT)/coverage.out -o $(CI_OUT)/coverage.html || true; \
	./scripts/ci/test-summary.sh "Unit tests" $(CI_OUT)/unit.json $(CI_OUT)/coverage.txt \
		> $(CI_OUT)/unit.md; \
	cat $(CI_OUT)/unit.md; \
	if [ -n "$${GITHUB_STEP_SUMMARY:-}" ]; then cat $(CI_OUT)/unit.md >> "$$GITHUB_STEP_SUMMARY"; fi; \
	if [ -n "$${GITHUB_ACTIONS:-}" ]; then ./scripts/ci/annotate-failures.sh "Unit tests" $(CI_OUT)/unit.json; fi; \
	exit $$status

# A count, because Go can report its own time limit as a failure when it ends.
# An input to the envelope target is a whole envelope, so it gets a tenth.
FUZZCOUNT ?= 1000000
.PHONY: fuzz
fuzz: ## Feed each fuzz target FUZZCOUNT new inputs
	@/usr/bin/env grep -rn --include='*_test.go' '^func Fuzz' internal pkg | sed 's|/[^/]*:[0-9]*:func | |; s|(.*||' | \
	while read -r dir target; do \
		n=$(FUZZCOUNT); if [ "$$dir" = internal/envelope ]; then n=$$((n / 10)); fi; echo "$$dir $$target $$n"; \
		$(GO) test -run '^$$' -fuzz "^$$target\$$" -fuzztime "$${n}x" -fuzzminimizetime 10x "./$$dir" || exit 1; \
	done

# Runs the binary ci-build compiled, as root, from the package directory so the
# tests find ../../bpf/allseer.bpf.o. Building as the user keeps the Go caches
# free of root-owned files.
.PHONY: ci-integration
ci-integration: ## CI job: ebpf telemetry, containment and end-to-end tests as root (run ci-build first)
	@for f in telemetry-ebpf.test containment.test e2e.test; do test -x $(CI_OUT)/$$f || \
		{ echo "missing $(CI_OUT)/$$f: run make ci-build"; exit 1; }; done
	@test -f $(BPF_DIR)/allseer.bpf.o && test -x $(BIN_DIR)/allseerd-ebpf || \
		{ echo "missing the BPF object or allseerd-ebpf: run make ci-build"; exit 1; }
	@mkdir -p $(BIN_DIR)/e2e
	cp $(BIN_DIR)/allseerd-ebpf $(BIN_DIR)/e2e/allseerd
	cp $(BIN_DIR)/allseer-shim $(BIN_DIR)/allseerctl $(BIN_DIR)/e2e/
	@status=0; sudo=; [ "$$(id -u)" = 0 ] || sudo=sudo; \
	( cd internal/telemetry && $$sudo ../../$(CI_OUT)/telemetry-ebpf.test -test.v=test2json \
		-test.count=1 -test.coverprofile=../../$(CI_OUT)/integration-coverage.out 2>&1 ) \
		| $(GO) tool test2json -t -p $(MODULE)/internal/telemetry > $(CI_OUT)/integration.json \
		|| status=$$?; \
	( cd internal/containment && $$sudo ../../$(CI_OUT)/containment.test -test.v=test2json -test.count=1 2>&1 ) \
		| $(GO) tool test2json -t -p $(MODULE)/internal/containment >> $(CI_OUT)/integration.json \
		|| status=$$?; \
	( cd test/e2e && $$sudo env ALLSEER_E2E_BIN=$(CURDIR)/$(BIN_DIR)/e2e \
		ALLSEER_E2E_OBJECT=$(CURDIR)/$(BPF_DIR)/allseer.bpf.o \
		../../$(CI_OUT)/e2e.test -test.v=test2json -test.count=1 2>&1 ) \
		| $(GO) tool test2json -t -p $(MODULE)/test/e2e >> $(CI_OUT)/integration.json \
		|| status=$$?; \
	$$sudo chown "$$(id -u):$$(id -g)" $(CI_OUT)/integration-coverage.out 2>/dev/null || true; \
	$(GO) tool cover -func=$(CI_OUT)/integration-coverage.out > $(CI_OUT)/integration-coverage.txt || true; \
	./scripts/ci/test-summary.sh "Integration tests ($$(uname -m), kernel $$(uname -r))" \
		$(CI_OUT)/integration.json $(CI_OUT)/integration-coverage.txt > $(CI_OUT)/integration.md; \
	cat $(CI_OUT)/integration.md; \
	if [ -n "$${GITHUB_STEP_SUMMARY:-}" ]; then cat $(CI_OUT)/integration.md >> "$$GITHUB_STEP_SUMMARY"; fi; \
	if [ -n "$${GITHUB_ACTIONS:-}" ]; then ./scripts/ci/annotate-failures.sh \
		"Integration tests ($$(uname -m), kernel $$(uname -r))" $(CI_OUT)/integration.json; fi; \
	./scripts/ci/require-ran.sh $(CI_OUT)/integration.json $(REQUIRED_INTEGRATION_TESTS) || status=1; \
	exit $$status

# Tests whose skip would make the integration job meaningless: loading probes
# on a real kernel, cgroup containment, and the governed paths end to end. Each
# skips itself without root, kernel BTF or the BPF object, and a skipped test
# exits 0, so the job has to check they ran rather than trust its exit status.
REQUIRED_INTEGRATION_TESTS := \
	TestRuntimeExecExitAndOpenShareOneRingBuffer \
	TestRuntimeFreezeThawKill \
	TestRuntimeUnprivilegedProcessCannotEscape \
	TestMonitorRecordsDeparturesAndPropagatesExitCode \
	TestNoUnobservedLaunchWindow \
	TestEnforceKillsAfterCredentialRead \
	TestInteractiveApproveResumesAndDenyKills \
	TestAgentCannotEscapeItsCgroup \
	TestAgentCannotObtainAWeakerNestedSession \
	TestDaemonSelfTestProvesTheOpenProbe \
	TestRuntimeConnectIsReportedOnceWithBothAttached \
	TestCredentialReadThenEgressIsFlagged \
	TestInteractiveDefaultPromptsOnARawTerminal \
	TestEnforceLetsWarnThrough \
	TestRuntimeOneDaemonPerBase \
	TestLeftoversAreFrozenAfterADaemonCrash \
	TestRuntimeLinkatIsReportedByTheKernelsNames \
	TestHardlinksAreObservedByTheirSource \
	TestShimNoticesItsSessionWasLostToARestart \
	TestLongPathsInTheWorkspaceDoNotStopTheAgent \
	TestRuntimeARefusedFamilyIsLeftOut \
	TestRuntimeARefusedFloorFailsTheLoad \
	TestDaemonGovernsWithoutAFamilyTheKernelRefuses \
	TestRuntimeARefusedCoreKindFailsTheStart \
	TestDaemonRefusesWhenTheKernelRefusesACoreKind \
	TestEnforceReportsTheConnectionsItAllowsUnmatched \
	TestReadingItsOwnProcFilesIsNotCredentialAccess

.PHONY: ci-security
ci-security: ## CI job: gitleaks over git history, govulncheck, go mod verify
	./scripts/ci/tools.sh gitleaks govulncheck libbpf
	gitleaks git --no-banner --redact --exit-code 1 .
	govulncheck ./...
	$(EBPF_ENV) govulncheck -tags ebpf ./...
	$(GO) mod verify
