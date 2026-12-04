# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/cccp-server ./cmd/cccp-server \
    && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/cccp-server /cccp-server
# The vulnerability database lives here (about 1 GB); mount a volume so it survives upgrades.
COPY --from=build --chown=65532:65532 /out/data /var/lib/cccp
ENV CCCP_LISTEN=:8080 CCCP_DATA_DIR=/var/lib/cccp
EXPOSE 8080
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/cccp-server", "healthcheck"]
ENTRYPOINT ["/cccp-server"]
