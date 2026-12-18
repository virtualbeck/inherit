GO      ?= go
PKG     := github.com/virtualbeck/inherit
BIN     := inherit

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(VERSION) \
	-X $(PKG)/internal/version.Commit=$(COMMIT) \
	-X $(PKG)/internal/version.Date=$(DATE)

PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

.PHONY: all build dev dist test integration vet fmt lint coverage schema cfntypes ccdraft ccplan demo

all: vet test build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(BIN) ./cmd/inherit
	@echo "built bin/$(BIN)  ($(VERSION))"

dev:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(BIN)-linux-amd64 ./cmd/inherit

# one archive per platform (the binary is ~90 MB raw, mostly AWS SDK service
# clients, and ~4x smaller compressed): .tar.gz, or .zip for windows. Each
# holds the binary plus LICENSE and README.md.
dist:
	@rm -rf dist && mkdir -p dist
	@$(foreach p,$(PLATFORMS), \
		os=$(word 1,$(subst /, ,$(p))); arch=$(word 2,$(subst /, ,$(p))); \
		name=$(BIN)_$(VERSION)_$${os}_$${arch}; stage=dist/$${name}; \
		exe=$(BIN)$(if $(filter windows,$(word 1,$(subst /, ,$(p)))),.exe,); \
		echo "-> $${name}"; \
		mkdir -p $${stage} && cp LICENSE README.md $${stage}/ && \
		CGO_ENABLED=0 GOOS=$${os} GOARCH=$${arch} $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $${stage}/$${exe} ./cmd/inherit || exit 1; \
		if [ $${os} = windows ]; then (cd $${stage} && zip -q -9 ../$${name}.zip *); \
		else tar -C $${stage} -czf dist/$${name}.tar.gz .; fi; \
		rm -rf $${stage}; \
	)
	@cd dist && sha256sum inherit_* > SHA256SUMS

test:
	$(GO) test ./...

# real tofu/terraform init + validate (+ the fast-import safety gate) against
# generated projects; needs tofu or terraform on PATH and network access for
# the provider download. No AWS credentials.
integration:
	INHERIT_INTEGRATION=1 $(GO) test ./internal/emit/ ./internal/cli/

vet:
	$(GO) vet ./...

fmt:
	gofmt -l .

lint:
	golangci-lint run ./...

# regenerates docs/COVERAGE.md from the hydrator registry
coverage:
	$(GO) run ./tfschema/cmd/coverage -md > docs/COVERAGE.md

# re-bundles the latest hashicorp/aws 6.x provider schema (needs tofu/terraform)
schema:
	$(GO) run ./tfschema/cmd/genschema

# re-lists the CloudFormation types Cloud Control can describe (needs AWS credentials)
cfntypes:
	$(GO) run ./internal/describe/gencfntypes

# drafts allowlist entries from a scan's Cloud Control descriptions (offline)
#   make ccdraft INV=inherit-<account>/inventory.json [CFN=AWS::X::Y]
ccdraft:
	$(GO) run ./internal/describe/ccdraft -inventory $(INV) $(if $(CFN),-cfn $(CFN))

# gate for the Cloud Control allowlist: read-only plan of Cloud Control-built config (needs AWS credentials)
#   make ccplan INV=inherit-<account>/inventory.json
ccplan: build
	$(GO) run ./internal/describe/ccplan -inventory $(INV) -inherit bin/$(BIN)

VHS_IMAGE    ?= ghcr.io/charmbracelet/vhs:v0.12.1
ALPINE_IMAGE ?= alpine:3.22
DEMO_RUN     := docker run --rm -e HOME=/tmp -v "$(CURDIR)":/vhs -w /vhs
DEMO_USER    := $(shell id -u):$(shell id -g)

# renders demo/demo.tape (simulated account) to docs/ and site/, then
# shrinks the GIF ~70%: drop duplicate frames, remap onto the theme's
# 16 colors (demo/palette.gif), gifsicle -O3
demo:
	$(DEMO_RUN) -u $(DEMO_USER) $(VHS_IMAGE) demo/demo.tape
	$(DEMO_RUN) -u $(DEMO_USER) --entrypoint ffmpeg $(VHS_IMAGE) -y -v error -i docs/demo.gif \
		-filter_complex "mpdecimate=hi=64:lo=64:frac=0,split[a][b];[a]palettegen=reserve_transparent=0[p];[b][p]paletteuse=dither=none" \
		-fps_mode vfr demo/dedup.gif
	$(DEMO_RUN) --network host $(ALPINE_IMAGE) sh -c 'apk add -q --no-cache gifsicle && \
		gifsicle --use-colormap demo/palette.gif -O3 demo/dedup.gif -o docs/demo.gif && \
		chown $(DEMO_USER) docs/demo.gif && rm demo/dedup.gif'
	@ls -l docs/demo.gif site/demo.mp4 site/demo.webm
