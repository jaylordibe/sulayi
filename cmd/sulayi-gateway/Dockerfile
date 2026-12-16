# The gateway image (ADR-0030): one static binary and nothing else, no shell,
# no package manager, run as nobody. `make gateway-image` and the
# gateway-image workflow build the binary for each architecture with
# CGO_ENABLED=0 and copy it next to this file; the image pulls no base, because
# it has none, and runs nothing while it is built.
FROM scratch
ARG TARGETARCH
COPY sulayi-gateway-${TARGETARCH} /sulayi-gateway
USER 65534:65534
ENTRYPOINT ["/sulayi-gateway"]
