# Example Ex1 (T-97): the Go application of clients/go/examples/ex1 as an image for deploy/ex1.
# Built from the clients/go directory: `docker build -f examples/ex1/Dockerfile clients/go` (the compose file does it).
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
WORKDIR /src
# The client module has no dependencies outside the standard library: no go.sum, nothing to download.
COPY . .
RUN ["env", "CGO_ENABLED=0", "go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/ex1", "./examples/ex1"]

FROM gcr.io/distroless/base-debian13:nonroot@sha256:90ec1ffea069bc956aefca8e868eaf22db7126950e25fc63913c07a5c518ec75
COPY --from=builder /ex1 /ex1
USER nonroot
ENTRYPOINT ["/ex1"]
