package gateway

// Image is the gateway image this build runs, pinned by digest or by local
// image id. A release pins the image the gateway-image workflow published
// for it, here, so that `go install` of a tagged version carries it. A
// development build may override it with `make gateway-image build`, which
// links the local image id. Empty means this build has no gateway, and
// target-facing engines are unavailable.
var Image = "ghcr.io/jaylordibe/sulayi-gateway@sha256:2dc9c12923f86627782ae1bc3be424d776783eafa0313ea316d63f06c675c83f"
