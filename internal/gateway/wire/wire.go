// Package wire is the framing the gateway and the Sulayi process speak over the
// gateway container's standard input and output (ADR-0030).
//
// Each TCP connection an engine opens to the gateway is a stream. A frame is a
// stream id, a length and that many bytes of the stream; a frame of length zero
// closes the stream. Stream 0 is the control stream: the gateway sends Ready on
// it once it is listening, and announces each stream on it before the stream's
// first byte, so the other side opens a stream only when told to.
//
// The framing carries bytes and nothing else. Parsing HTTP, terminating TLS and
// deciding what may be sent all happen in the Sulayi process, so the gateway
// image holds no policy, no key and no credential.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	// MaxPayload bounds one frame. A reader refuses a larger length rather
	// than allocate it.
	MaxPayload = 32 << 10
	// Control is the stream id of the control stream.
	Control uint32 = 0
	// Ready is what the gateway sends on the control stream once it listens.
	Ready = "ready"
	// ProxyAddr is where the gateway listens inside its network namespace.
	ProxyAddr = "127.0.0.1:8080"
	// MaxStreams bounds the connections open at once; a connection beyond it
	// is closed at once by the gateway.
	MaxStreams = 64
)

const headerLen = 8

// ErrFrameTooLarge reports a length above MaxPayload.
var ErrFrameTooLarge = errors.New("wire: frame larger than the protocol allows")

// Frame is one frame.
type Frame struct {
	Stream  uint32
	Payload []byte
}

// openPrefix starts a control frame announcing a stream.
const openPrefix = "open:"

// OpenFrame is the control payload announcing stream id.
func OpenFrame(id uint32) []byte {
	b := append([]byte(openPrefix), 0, 0, 0, 0)
	binary.BigEndian.PutUint32(b[len(openPrefix):], id)
	return b
}

// Opens reports the stream a control payload announces.
func Opens(p []byte) (uint32, bool) {
	if len(p) != len(openPrefix)+4 || string(p[:len(openPrefix)]) != openPrefix {
		return 0, false
	}
	id := binary.BigEndian.Uint32(p[len(openPrefix):])
	return id, id != Control
}

// Closes reports a frame that closes its stream.
func (f Frame) Closes() bool { return len(f.Payload) == 0 }

// Read reads one frame.
func Read(r io.Reader) (Frame, error) {
	var h [headerLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(h[4:])
	if n > MaxPayload {
		return Frame{}, fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, n)
	}
	f := Frame{Stream: binary.BigEndian.Uint32(h[:4])}
	if n > 0 {
		f.Payload = make([]byte, n)
		if _, err := io.ReadFull(r, f.Payload); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return Frame{}, err
		}
	}
	return f, nil
}

// Writer writes whole frames from any number of goroutines.
type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

// NewWriter returns a Writer on w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Write sends p on stream, split into frames of at most MaxPayload. An empty p
// closes the stream.
func (w *Writer) Write(stream uint32, p []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		n := len(p)
		if n > MaxPayload {
			n = MaxPayload
		}
		var h [headerLen]byte
		binary.BigEndian.PutUint32(h[:4], stream)
		binary.BigEndian.PutUint32(h[4:], uint32(n))
		// One write per frame, so a frame is never interleaved with another
		// goroutine's even on a writer that does not buffer.
		buf := make([]byte, 0, headerLen+n)
		buf = append(append(buf, h[:]...), p[:n]...)
		if _, err := w.w.Write(buf); err != nil {
			return err
		}
		p = p[n:]
		if len(p) == 0 {
			return nil
		}
	}
}

// Close closes stream.
func (w *Writer) Close(stream uint32) error { return w.Write(stream, nil) }

// Report is what the gateway's probe finds in the network namespace it runs
// in. In an isolated namespace every field but ProxyReachable is empty or
// false.
type Report struct {
	// Interfaces lists the interfaces that are up, other than loopback.
	Interfaces []string `json:"interfaces"`
	// Reached lists the direct addresses a connection reached.
	Reached []string `json:"reached"`
	// Resolved reports that a DNS lookup succeeded.
	Resolved bool `json:"resolved"`
	// ProxyReachable reports that the gateway's proxy address answered.
	ProxyReachable bool `json:"proxyReachable"`
}
