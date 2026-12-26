//go:build linux

package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// countingHandler answers Status and counts the calls that reach it.
type countingHandler struct{ calls atomic.Int64 }

func (h *countingHandler) Call(context.Context, Peer, string, json.RawMessage) (any, error) {
	h.calls.Add(1)
	return StatusResponse{Version: "test", ProtocolVersion: ProtocolVersion}, nil
}

// Stream refuses the decisions before it opens, and the approvals after.
func (h *countingHandler) Stream(_ context.Context, _ Peer, method string, _ json.RawMessage, open func() error, send func(any) error) error {
	if err := send("too early"); err == nil {
		return Errorf(ErrCodeInternal, "an item was sent before the stream was open")
	}
	if method == MethodStreamApprovals {
		if err := open(); err != nil {
			return err
		}
	}
	return Errorf(ErrCodePermissionDenied, "streams are refused here")
}

func serveWith(t *testing.T, s *SocketServer) {
	t.Helper()
	s.Path = filepath.Join(t.TempDir(), "d.sock")
	s.Mode = 0o600
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = s.Serve(ctx) }()
	t.Cleanup(func() { cancel(); _ = s.Shutdown(context.Background()) })
}

// Idle connections from one user hold no more than their share; a refused
// caller is told why, and a slot frees when a connection closes.
func TestConnectionsArePerUserBounded(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root connections are not counted")
	}
	h := &countingHandler{}
	s := &SocketServer{Handler: h, MaxConnsPerUID: 2}
	serveWith(t, s)

	var idle []net.Conn
	for range 2 {
		c, err := net.Dial("unix", s.Path)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	defer func() {
		for _, c := range idle {
			_ = c.Close()
		}
	}()
	waitUntil(t, "both idle connections admitted", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.open == 2
	})

	c := &SocketClient{Path: s.Path}
	_, err := c.Status(context.Background())
	var e *Error
	if !errors.As(err, &e) || e.Code != ErrCodeBusy {
		t.Fatalf("a third connection = %v, want busy", err)
	}
	if s.Refused() != 1 {
		t.Fatalf("refused = %d, want 1", s.Refused())
	}
	_ = idle[0].Close()
	idle = idle[1:]
	waitUntil(t, "a slot to free", func() bool {
		_, err := c.Status(context.Background())
		return err == nil
	})
}

// The daemon can refuse and close a connection before the request is sent. The
// caller still gets the reason, not the broken pipe.
func TestRefusalIsReadAfterABrokenSend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, answer := range []bool{true, false} {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		server, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if answer {
			if err := writeJSON(server, response{Error: Errorf(ErrCodeBusy, "full")}); err != nil {
				t.Fatal(err)
			}
		}
		_ = server.Close()
		line, err := exchange(conn, newReader(conn), "status", nil)
		_ = conn.Close()
		if answer && (err != nil || !strings.Contains(string(line), "full")) {
			t.Fatalf("answer = %q, %v, want the refusal", line, err)
		}
		if !answer && !errors.Is(err, syscall.EPIPE) {
			t.Fatalf("no answer: err = %v, want the broken send", err)
		}
	}
}

// Root is never refused a slot, so the operator can always reach the daemon.
func TestRootIsNotCounted(t *testing.T) {
	s := &SocketServer{MaxConns: 1, MaxConnsPerUID: 1}
	if !s.admit(Peer{UID: 1000}) {
		t.Fatal("the first user connection was refused")
	}
	if s.admit(Peer{UID: 1001}) {
		t.Fatal("a second user connection passed a global limit of 1")
	}
	for range 10 {
		if !s.admit(Peer{UID: 0}) {
			t.Fatal("root was refused")
		}
	}
	s.release(Peer{UID: 0})
	s.release(Peer{UID: 1000})
	if !s.admit(Peer{UID: 1001}) {
		t.Fatal("a released slot was not reused")
	}
}

// A request past the size limit is not handed to the handler.
func TestOversizedRequestIsNotServed(t *testing.T) {
	h := &countingHandler{}
	s := &SocketServer{Handler: h}
	serveWith(t, s)

	c, err := net.Dial("unix", s.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	big := `{"protocol":"1","method":"Status","params":{"pad":"` + strings.Repeat("a", maxRequest) + `"}}` + "\n"
	go func() { _, _ = c.Write([]byte(big)) }()
	line, err := readLine(newReader(c))
	if err == nil {
		t.Fatalf("an oversized request was answered: %s", line)
	}
	if n := h.calls.Load(); n != 0 {
		t.Fatalf("the handler saw %d oversized requests", n)
	}
}

// A refused stream reaches the client as its error, not as an empty feed.
func TestRefusedStreamReturnsItsError(t *testing.T) {
	s := &SocketServer{Handler: &countingHandler{}}
	serveWith(t, s)
	c := &SocketClient{Path: s.Path}
	_, err := c.StreamDecisions(context.Background(), "")
	var e *Error
	if !errors.As(err, &e) || e.Code != ErrCodePermissionDenied {
		t.Fatalf("refused stream = %v, want permission_denied", err)
	}
	// Refused once it is open, it is a feed that ends.
	ch, err := c.StreamApprovals(context.Background())
	if err != nil {
		t.Fatalf("a stream that opened = %v", err)
	}
	if item, more := <-ch; more {
		t.Fatalf("a refused stream delivered %+v", item)
	}
}

// failingListener fails every Accept, as a listener out of descriptors does.
type failingListener struct {
	mu      sync.Mutex
	accepts int
	closed  chan struct{}
	once    sync.Once
}

func (l *failingListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	l.mu.Lock()
	l.accepts++
	l.mu.Unlock()
	return nil, errors.New("accept: too many open files")
}
func (l *failingListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *failingListener) Addr() net.Addr { return &net.UnixAddr{Name: "fake", Net: "unix"} }

// A failing Accept is retried with a growing pause, not in a tight loop.
func TestAcceptFailuresBackOff(t *testing.T) {
	l := &failingListener{closed: make(chan struct{})}
	s := &SocketServer{Path: filepath.Join(t.TempDir(), "unused.sock"), Handler: &countingHandler{}}
	s.ln = l
	s.conns = map[net.Conn]context.CancelFunc{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx); close(done) }()
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done
	l.mu.Lock()
	n := l.accepts
	l.mu.Unlock()
	// 5, 10, 20, 40, 80 and 160 ms fit in 300 ms: about seven attempts.
	if n > 12 {
		t.Fatalf("%d accepts in 300ms: failures are retried without a pause", n)
	}
	if n < 2 {
		t.Fatalf("%d accepts in 300ms: failures are not retried", n)
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
