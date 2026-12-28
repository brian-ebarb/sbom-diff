.PHONY: build test vet fmt

build:
	go build -o sbom-diff .

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .
