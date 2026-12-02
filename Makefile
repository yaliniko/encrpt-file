GO_IMAGE ?= golang:1.26.11-bookworm
DOCKER_RUN = docker run -u $$(id -u):$$(id -g) -e GOPATH=/tmp/go -e GOCACHE=/tmp/gocache \
	-v $(CURDIR):/src -w /src $(GO_IMAGE)

.PHONY: test build tidy fmt

test:
	docker build --target test --progress=plain .

build:
	docker build --target export --output type=local,dest=dist/ .

tidy:
	$(DOCKER_RUN) go mod tidy

fmt:
	$(DOCKER_RUN) gofmt -l -w .
