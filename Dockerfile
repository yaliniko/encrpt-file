# syntax=docker/dockerfile:1
ARG GO_IMAGE=golang:1.26.11-bookworm

FROM ${GO_IMAGE} AS base
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download
COPY . .

FROM base AS test
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go vet ./... && go test ./...

FROM base AS build
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -trimpath -o /out/agj.exe ./cmd/agj

FROM scratch AS export
COPY --from=build /out/agj.exe /agj.exe
