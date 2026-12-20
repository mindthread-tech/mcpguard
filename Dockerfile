# The mcpguard image: one static binary, nothing else.
#
# The binary is built outside the image, by CI or on the host:
#   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/mcpguard-linux-arm64 ./cmd/mcpguard
# FROM scratch, so building the image pulls no base image.
FROM scratch
ARG TARGETARCH
COPY dist/mcpguard-linux-${TARGETARCH} /mcpguard
ENTRYPOINT ["/mcpguard"]
