ARG GO_IMAGE
ARG RUNTIME_IMAGE
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS="-mod=readonly -buildvcs=false"
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd ./cmd
COPY api ./api
COPY internal ./internal
COPY migrations ./migrations
ARG VERSION=0.0.0-dev
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X wafcore/internal/buildinfo.Version=${VERSION}" -o /out/ ./cmd/... && mkdir -p /state

FROM ${RUNTIME_IMAGE} AS setup
COPY --from=build /out/setup /app/setup
ENTRYPOINT ["/app/setup"]

FROM ${RUNTIME_IMAGE} AS shop
COPY --from=build /out/shop /app/shop
ENTRYPOINT ["/app/shop"]
CMD ["serve"]

FROM ${RUNTIME_IMAGE} AS control
COPY --from=build /out/control /app/control
COPY --from=build --chown=65532:65532 --chmod=0700 /state /var/lib/waf-control
ENTRYPOINT ["/app/control"]
CMD ["serve"]

FROM ${RUNTIME_IMAGE} AS agent
COPY --from=build /out/agent /app/agent
COPY --from=build --chown=65532:65532 --chmod=0700 /state /var/lib/waf-agent
ENTRYPOINT ["/app/agent"]
CMD ["serve"]

FROM ${RUNTIME_IMAGE} AS adapter
COPY --from=build /out/adapter /app/adapter
ENTRYPOINT ["/app/adapter"]
CMD ["serve"]

FROM ${RUNTIME_IMAGE} AS worker
COPY --from=build /out/worker /app/worker
COPY --from=build --chown=65532:65532 --chmod=0700 /state /var/lib/waf-worker/vault
ENTRYPOINT ["/app/worker"]
