# Build stage
FROM golang:1.23-alpine AS builder
WORKDIR /build
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o sbom-diff .

# Runtime stage
FROM gcr.io/distroless/static:nonroot
COPY --from=builder /build/sbom-diff /sbom-diff
ENTRYPOINT ["/sbom-diff"]
