package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestFramesRoundTripAndLargeWritesAreSplit(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	big := bytes.Repeat([]byte("x"), MaxPayload*2+5)
	if err := w.Write(7, big); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(7); err != nil {
		t.Fatal(err)
	}
	var got []byte
	frames := 0
	for {
		f, err := Read(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if f.Stream != 7 {
			t.Fatalf("stream %d", f.Stream)
		}
		if f.Closes() {
			break
		}
		frames++
		got = append(got, f.Payload...)
	}
	if frames != 3 || !bytes.Equal(got, big) {
		t.Errorf("%d frames, %d bytes", frames, len(got))
	}
}

// A length the protocol does not allow is refused before anything is
// allocated for it.
func TestAnOversizedFrameIsRefused(t *testing.T) {
	var h [8]byte
	binary.BigEndian.PutUint32(h[:4], 1)
	binary.BigEndian.PutUint32(h[4:], 1<<31)
	if _, err := Read(bytes.NewReader(h[:])); !errors.Is(err, ErrFrameTooLarge) {
		t.Errorf("got %v", err)
	}
}

// A stream whose connection dies while its queue is full releases the
// delivery waiting on it. Before the fix, delivery held the stream's lock
// while it waited and the writer needed it to end the stream, and the whole
// gateway stalled for the rest of the run.
func TestAStreamThatEndsWithAFullQueueReleasesDelivery(t *testing.T) {
	for i := 0; i < 20; i++ {
		var out bytes.Buffer
		m := NewMux(NewWriter(&lockedBuffer{b: &out}))
		local, remote := net.Pipe()
		m.Attach(1, local)
		done := make(chan struct{})
		go func() {
			for j := 0; j < streamQueue+3; j++ {
				m.Deliver(Frame{Stream: 1, Payload: []byte("x")})
			}
			close(done)
		}()
		time.Sleep(20 * time.Millisecond)
		_ = remote.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("run %d: delivery is stuck behind a stream that ended", i)
		}
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  *bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
