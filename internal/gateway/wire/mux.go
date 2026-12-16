package wire

import (
	"bufio"
	"errors"
	"io"
	"net"
	"sync"
)

// streamQueue bounds the frames waiting to be written to one stream's
// connection. A full queue holds up delivery to every stream, which is the
// back-pressure a reader that stops reading gets.
const streamQueue = 64

// Mux connects streams on the wire to local connections. Both ends use it: the
// gateway for the TCP connections engines open, Sulayi for the in-memory
// connections its proxy serves.
type Mux struct {
	out *Writer

	mu      sync.Mutex
	streams map[uint32]*stream
}

type stream struct {
	conn  net.Conn
	queue chan []byte
	// done is closed when the stream ends. Delivery and the writer wait on
	// it as well as on the queue, and neither holds a lock while waiting, so
	// a stream that ends while its queue is full releases everyone at once.
	done chan struct{}
	once sync.Once
}

// NewMux returns a Mux writing frames to out.
func NewMux(out *Writer) *Mux { return &Mux{out: out, streams: map[uint32]*stream{}} }

// Open reports how many streams are attached.
func (m *Mux) Open() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams)
}

// Attach connects stream id to c: what c reads is sent as frames, and frames
// delivered for id are written to c. When either side ends, the stream is
// closed on both.
func (m *Mux) Attach(id uint32, c net.Conn) {
	s := &stream{conn: c, queue: make(chan []byte, streamQueue), done: make(chan struct{})}
	m.mu.Lock()
	m.streams[id] = s
	m.mu.Unlock()

	go func() {
		for {
			select {
			case b := <-s.queue:
				if _, err := c.Write(b); err != nil {
					m.end(id, true)
					return
				}
			case <-s.done:
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, MaxPayload)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				if werr := m.out.Write(id, buf[:n]); werr != nil {
					m.end(id, false)
					return
				}
			}
			if err != nil {
				m.end(id, true)
				return
			}
		}
	}()
}

// Deliver routes a frame to its stream. It reports false for a stream that is
// not attached, which the caller may then attach or ignore. A full queue makes
// it wait, which is the back-pressure; a stream that ends meanwhile releases it.
func (m *Mux) Deliver(f Frame) bool {
	m.mu.Lock()
	s := m.streams[f.Stream]
	m.mu.Unlock()
	if s == nil {
		return false
	}
	if f.Closes() {
		m.end(f.Stream, false)
		return true
	}
	select {
	case s.queue <- f.Payload:
	case <-s.done:
	}
	return true
}

// end detaches a stream once: it releases anything waiting on the stream,
// closes its connection so a blocked write returns, and tells the other side
// when tell is set.
func (m *Mux) end(id uint32, tell bool) {
	m.mu.Lock()
	s := m.streams[id]
	delete(m.streams, id)
	m.mu.Unlock()
	if s == nil {
		return
	}
	s.once.Do(func() { close(s.done) })
	_ = s.conn.Close()
	if tell {
		_ = m.out.Close(id)
	}
}

// CloseAll ends every stream without telling the other side, for when the
// wire itself is gone.
func (m *Mux) CloseAll() {
	m.mu.Lock()
	ids := make([]uint32, 0, len(m.streams))
	for id := range m.streams {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.end(id, false)
	}
}

// Serve is the gateway: it announces Ready, relays every connection ln accepts
// as a stream over out, delivers what arrives on in, and returns when in
// closes, which is how Sulayi stops it.
func Serve(ln net.Listener, in io.Reader, out io.Writer) error {
	defer func() { _ = ln.Close() }()
	w := NewWriter(out)
	if err := w.Write(Control, []byte(Ready)); err != nil {
		return err
	}
	mux := NewMux(w)
	go func() {
		var next uint32
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if mux.Open() >= MaxStreams {
				_ = c.Close()
				continue
			}
			next++
			// Announced before Attach starts reading, so the announcement
			// precedes the stream's first byte on the wire.
			if err := w.Write(Control, OpenFrame(next)); err != nil {
				_ = c.Close()
				return
			}
			mux.Attach(next, c)
		}
	}()
	r := bufio.NewReaderSize(in, 64<<10)
	for {
		f, err := Read(r)
		if err != nil {
			mux.CloseAll()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		// Streams are opened only by an engine connecting; a frame for any
		// other stream is dropped.
		mux.Deliver(f)
	}
}
