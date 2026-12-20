# The mcpguard image: one static binary, nothing else.
#
# The binary is built outside the image, by CI or on the host:
#   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/mcpguard-linux-arm64 ./cmd/mcpguard
# FROM scratch, so building the image pulls no base image.
FROM scratch
# Links the ghcr.io package to the repository, so it inherits the repository's access.
LABEL org.opencontainers.image.source=https://github.com/mindthread-tech/mcpguard
ARG TARGETARCH
COPY dist/mcpguard-linux-${TARGETARCH} /mcpguard
ENTRYPOINT ["/mcpguard"]
