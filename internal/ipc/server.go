package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"
)

// Peer is the caller as the kernel reports it, never as the request claims.
type Peer struct {
	PID int32  `json:"pid"`
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
}

// Root reports whether the peer is uid 0.
func (p Peer) Root() bool { return p.UID == 0 }

// Handler serves requests.
type Handler interface {
	// Call answers one request.
	Call(ctx context.Context, peer Peer, method string, params json.RawMessage) (any, error)
	// Stream sends items until ctx ends or it returns. ctx ends when the client
	// disconnects.
	Stream(ctx context.Context, peer Peer, method string, params json.RawMessage, send func(any) error) error
}

// Connection limits. Any local user can connect, so without them one user
// could hold every slot, or the daemon's memory, with idle connections.
const (
	DefaultMaxConns       = 256
	DefaultMaxConnsPerUID = 32
	firstLineTimeout      = 5 * time.Second
	maxAcceptBackoff      = time.Second
)

// StreamChecker is implemented by a Handler that can refuse a stream before
// it is acknowledged. The refusal then reaches the client as an error, not as
// a feed that opens and closes with nothing in it.
type StreamChecker interface {
	CheckStream(ctx context.Context, peer Peer, method string, params json.RawMessage) error
}

// SocketServer serves Handler on a Unix socket.
type SocketServer struct {
	Path    string
	Mode    os.FileMode
	Handler Handler

	// Logger takes what goes wrong inside a request. Nil means the default.
	Logger *slog.Logger

	// MaxConns bounds the open connections of callers other than root, and
	// MaxConnsPerUID those of one user. Zero means the defaults. Root is not
	// counted, so the operator can always reach the daemon.
	MaxConns       int
	MaxConnsPerUID int

	mu      sync.Mutex
	ln      net.Listener
	conns   map[net.Conn]context.CancelFunc
	wg      sync.WaitGroup
	closed  bool
	open    int
	byUID   map[uint32]int
	refused uint64
}

// Refused returns how many connections were turned away at a limit.
func (s *SocketServer) Refused() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refused
}

// admit takes a connection slot for peer, or reports that none is free.
func (s *SocketServer) admit(peer Peer) bool {
	if peer.Root() {
		return true
	}
	total, per := s.MaxConns, s.MaxConnsPerUID
	if total <= 0 {
		total = DefaultMaxConns
	}
	if per <= 0 {
		per = DefaultMaxConnsPerUID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open >= total || s.byUID[peer.UID] >= per {
		s.refused++
		return false
	}
	if s.byUID == nil {
		s.byUID = make(map[uint32]int)
	}
	s.open++
	s.byUID[peer.UID]++
	return true
}

func (s *SocketServer) release(peer Peer) {
	if peer.Root() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open--
	if s.byUID[peer.UID]--; s.byUID[peer.UID] <= 0 {
		delete(s.byUID, peer.UID)
	}
}

var _ Server = (*SocketServer)(nil)

// Listen creates the socket. It refuses to replace a socket another server is
// still answering on.
func (s *SocketServer) Listen() error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
		return fmt.Errorf("ipc: %w", err)
	}
	if c, err := net.DialTimeout("unix", s.Path, 200*time.Millisecond); err == nil {
		_ = c.Close()
		return fmt.Errorf("ipc: %s is already being served", s.Path)
	}
	_ = os.Remove(s.Path)
	ln, err := net.Listen("unix", s.Path)
	if err != nil {
		return fmt.Errorf("ipc: listening on %s: %w", s.Path, err)
	}
	mode := s.Mode
	if mode == 0 {
		mode = 0o660
	}
	if err := os.Chmod(s.Path, mode); err != nil {
		_ = ln.Close()
		return fmt.Errorf("ipc: %w", err)
	}
	s.mu.Lock()
	s.ln = ln
	s.conns = make(map[net.Conn]context.CancelFunc)
	s.mu.Unlock()
	return nil
}

// Serve accepts until ctx ends or Shutdown is called.
func (s *SocketServer) Serve(ctx context.Context) error {
	s.mu.Lock()
	if s.ln == nil {
		s.mu.Unlock()
		if err := s.Listen(); err != nil {
			return err
		}
		s.mu.Lock()
	}
	ln := s.ln
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = s.Shutdown(context.Background())
	}()

	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			// Out of descriptors, most likely. Retrying at once would spin.
			backoff = min(max(2*backoff, 5*time.Millisecond), maxAcceptBackoff)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		backoff = 0
		cctx, cancel := context.WithCancel(ctx)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			cancel()
			_ = c.Close()
			return nil
		}
		s.conns[c] = cancel
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveConn(cctx, cancel, c)
	}
}

// Shutdown stops accepting, cancels open streams, and waits for in-flight
// requests until ctx ends.
func (s *SocketServer) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.ln != nil {
		_ = s.ln.Close()
	}
	for _, cancel := range s.conns {
		cancel()
	}
	s.mu.Unlock()

	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	_ = os.Remove(s.Path)
	return nil
}

func (s *SocketServer) serveConn(ctx context.Context, cancel context.CancelFunc, c net.Conn) {
	defer s.wg.Done()
	defer func() {
		cancel()
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()
	// One request that hits a bug fails alone. Without this it would end the
	// daemon, and with it every agent on the machine.
	defer func() {
		if p := recover(); p != nil {
			log := s.Logger
			if log == nil {
				log = slog.Default()
			}
			log.Error("a control request crashed", "panic", p, "stack", string(debug.Stack()))
			_ = c.SetWriteDeadline(time.Now().Add(time.Second))
			_ = writeJSON(c, response{Error: Errorf(ErrCodeInternal, "the daemon failed on this request; its log has the details")})
		}
	}()

	peer, err := peerOf(c)
	if err != nil {
		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		_ = writeJSON(c, response{Error: Errorf(ErrCodePermissionDenied, "cannot identify the caller: %v", err)})
		return
	}
	// Refused before anything is read, so a refused caller costs no buffer.
	if !s.admit(peer) {
		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		_ = writeJSON(c, response{Error: Errorf(ErrCodeBusy,
			"too many open connections from uid %d; close some and retry", peer.UID)})
		return
	}
	defer s.release(peer)

	_ = c.SetReadDeadline(time.Now().Add(firstLineTimeout))
	r := newReader(c)
	line, err := readLimited(r, maxRequest)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		_ = writeJSON(c, response{Error: Errorf(ErrCodeInvalidRequest, "malformed request: %v", err)})
		return
	}
	if req.Protocol != ProtocolVersion {
		_ = writeJSON(c, response{Error: Errorf(ErrCodeVersionMismatch,
			"protocol %q is not supported; this daemon speaks %q", req.Protocol, ProtocolVersion)})
		return
	}

	if IsStream(req.Method) {
		if sc, ok := s.Handler.(StreamChecker); ok {
			if err := sc.CheckStream(ctx, peer, req.Method, req.Params); err != nil {
				_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_ = writeJSON(c, response{Error: AsError(err)})
				return
			}
		}
		// The client sends nothing more; a read returning means it went away.
		go func() {
			_, _ = r.ReadByte()
			cancel()
		}()
		var mu sync.Mutex
		mu.Lock()
		err := writeJSON(c, response{OK: true})
		mu.Unlock()
		if err != nil {
			return
		}
		send := func(v any) error {
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			return writeJSON(c, response{OK: true, Result: b})
		}
		if err := s.Handler.Stream(ctx, peer, req.Method, req.Params, send); err != nil && ctx.Err() == nil {
			mu.Lock()
			_ = writeJSON(c, response{Error: AsError(err)})
			mu.Unlock()
		}
		return
	}

	result, err := s.Handler.Call(ctx, peer, req.Method, req.Params)
	if err != nil {
		_ = writeJSON(c, response{Error: AsError(err)})
		return
	}
	b, err := json.Marshal(result)
	if err != nil {
		_ = writeJSON(c, response{Error: Errorf(ErrCodeInternal, "encoding result: %v", err)})
		return
	}
	_ = writeJSON(c, response{OK: true, Result: b})
}
