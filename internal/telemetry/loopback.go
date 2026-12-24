package telemetry

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// A connection to this machine's own loopback address is two different things.
// A test suite talking to the server it just started never leaves the session.
// The same call to a container runtime, a database or sshd reaches a program
// that nothing here observes. The kernel records which cgroup made each socket,
// so the two can be told apart by who is listening.

// LoopbackEnricher names a loopback destination capability.HostSession when no
// program outside the session is listening there: the session's own server, or
// nobody. A destination somebody else serves keeps its address, and so does one
// that could not be checked.
//
// The check runs shortly after the call. A server from outside the session that
// stops in between is missed.
type LoopbackEnricher struct {
	// sockets lists the sockets waiting on a port. Nil asks the kernel.
	sockets func(family, protocol uint8, port uint16) ([]waiting, error)
	// sameNet reports whether a process sees the daemon's network.
	sameNet func(pid int32) bool
	now     func() time.Time

	mu    sync.Mutex
	known map[loopbackKey]loopbackAnswer
}

var _ Enricher = (*LoopbackEnricher)(nil)

type loopbackKey struct {
	cgroup uint64
	dest   netip.AddrPort
	proto  string
}

type loopbackAnswer struct {
	own bool
	at  time.Time
}

const (
	// loopbackTTL spares a client that connects in a loop a query per call.
	loopbackTTL  = 500 * time.Millisecond
	loopbackKept = 1024
)

// waiting is a socket that accepts connections or datagrams on a port.
type waiting struct {
	addr   netip.Addr
	v6Only bool
	cgroup uint64
}

// serves reports whether a connection to dest reaches the socket.
func (w waiting) serves(dest netip.Addr) bool {
	a := w.addr.Unmap()
	if a.IsUnspecified() {
		return a.Is4() == dest.Is4() || (a.Is6() && !w.v6Only)
	}
	return a == dest
}

// Name identifies the enricher.
func (*LoopbackEnricher) Name() string { return "loopback" }

// Enrich fills Network.Hostname for a loopback connection that stays in the
// session.
func (l *LoopbackEnricher) Enrich(_ context.Context, e *event.Event) error {
	if e == nil || e.Network == nil || e.Capability != capability.KindNetConnect || e.Network.Hostname != "" {
		return nil
	}
	dest, ok := loopback(e.Network.DestAddr)
	if !ok || e.Process.CgroupID == 0 {
		return nil
	}
	same := l.sameNet
	if same == nil {
		same = sharesNetwork
	}
	// What is listening in another network namespace is not visible from here.
	if !same(e.Process.PID) {
		return nil
	}
	key := loopbackKey{e.Process.CgroupID, netip.AddrPortFrom(dest, uint16(e.Network.DestPort)), e.Network.Protocol}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	ans, ok := l.known[key]
	if !ok || now.Sub(ans.at) >= loopbackTTL {
		own, err := l.staysInside(key)
		if err != nil {
			return err
		}
		if l.known == nil || len(l.known) >= loopbackKept {
			l.known = map[loopbackKey]loopbackAnswer{}
		}
		ans = loopbackAnswer{own, now}
		l.known[key] = ans
	}
	if ans.own {
		e.Network.Hostname = capability.HostSession
	}
	return nil
}

// loopback parses a destination on this machine's loopback. The kernel sends a
// connection to the unspecified address there too.
func loopback(addr string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return a, false
	}
	a = a.Unmap()
	if a.IsUnspecified() {
		if a.Is4() {
			return netip.AddrFrom4([4]byte{127, 0, 0, 1}), true
		}
		return netip.IPv6Loopback(), true
	}
	return a, a.IsLoopback()
}

// staysInside reports whether nobody but the session is waiting at a
// destination.
func (l *LoopbackEnricher) staysInside(k loopbackKey) (bool, error) {
	sockets := l.sockets
	if sockets == nil {
		sockets = waitingOn
	}
	protocols := []uint8{syscall.IPPROTO_TCP, syscall.IPPROTO_UDP}
	switch k.proto {
	case "udp":
		protocols = protocols[1:]
	case "tcp", mptcpName:
		protocols = protocols[:1]
	}
	for _, p := range protocols {
		for _, family := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
			ws, err := sockets(family, p, k.dest.Port())
			if err != nil {
				return false, err
			}
			for _, w := range ws {
				if w.cgroup != k.cgroup && w.serves(k.dest.Addr()) {
					return false, nil
				}
			}
		}
	}
	return true, nil
}

// sharesNetwork compares network namespaces. A process that has already exited
// is taken to have been in the daemon's: leaving it takes setns or unshare,
// which are observed on their own.
func sharesNetwork(pid int32) bool {
	theirs, err := os.Readlink("/proc/" + strconv.Itoa(int(pid)) + "/ns/net")
	if err != nil {
		return os.IsNotExist(err)
	}
	ours, err := os.Readlink("/proc/self/ns/net")
	return err == nil && ours == theirs
}

// mptcpName is how the decoder names multipath TCP, which Go servers and
// clients use by default. Its listeners are listed as TCP.
const mptcpName = "IPPROTO(262)"

// The sock_diag interface, from linux/inet_diag.h and linux/sock_diag.h.
const (
	netlinkSockDiag   = 4
	sockDiagByFamily  = 20
	inetDiagReqLen    = 56
	inetDiagMsgLen    = 72
	inetDiagV6Only    = 11
	inetDiagCgroupID  = 21
	tcpListen         = 10
	tcpClose          = 7 // also the state of a UDP socket with no peer
	netlinkHeaderLen  = 16
	attributeHeadLen  = 4
	sockDiagRecvBytes = 64 << 10
)

// waitingOn asks the kernel for the sockets of one family that accept
// connections (TCP) or datagrams from anyone (UDP) on a port.
func waitingOn(family, protocol uint8, port uint16) ([]waiting, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return nil, fmt.Errorf("telemetry: opening sock_diag: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 1}); err != nil {
		return nil, fmt.Errorf("telemetry: opening sock_diag: %w", err)
	}

	state := uint32(1 << tcpListen)
	if protocol == syscall.IPPROTO_UDP {
		state = 1 << tcpClose
	}
	req := make([]byte, netlinkHeaderLen+inetDiagReqLen)
	binary.NativeEndian.PutUint32(req[0:], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], sockDiagByFamily)
	binary.NativeEndian.PutUint16(req[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	req[16], req[17] = family, protocol
	binary.NativeEndian.PutUint32(req[20:], state)
	binary.BigEndian.PutUint16(req[24:], port)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("telemetry: asking sock_diag: %w", err)
	}

	var out []waiting
	buf := make([]byte, sockDiagRecvBytes)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("telemetry: reading sock_diag: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, fmt.Errorf("telemetry: reading sock_diag: %w", err)
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				// The end of a listing can carry the reason it is incomplete.
				if len(m.Data) >= 4 {
					if e := int32(binary.NativeEndian.Uint32(m.Data)); e < 0 {
						return nil, fmt.Errorf("telemetry: reading sock_diag: %w", syscall.Errno(-e))
					}
				}
				return out, nil
			case syscall.NLMSG_ERROR:
				return nil, fmt.Errorf("telemetry: sock_diag refused the query")
			}
			w, ok := parseWaiting(m.Data)
			if !ok {
				return nil, fmt.Errorf("telemetry: sock_diag sent a record that cannot be read")
			}
			// The kernel ignores a zero port in the filter.
			if port != 0 {
				out = append(out, w)
			}
		}
	}
}

// parseWaiting reads one struct inet_diag_msg and the attributes behind it. A
// socket whose cgroup the kernel does not say is nobody's session's.
func parseWaiting(b []byte) (waiting, bool) {
	if len(b) < inetDiagMsgLen {
		return waiting{}, false
	}
	var w waiting
	if b[0] == syscall.AF_INET {
		w.addr = netip.AddrFrom4([4]byte(b[8:12]))
	} else {
		w.addr = netip.AddrFrom16([16]byte(b[8:24]))
	}
	for at := b[inetDiagMsgLen:]; len(at) >= attributeHeadLen; {
		size := int(binary.NativeEndian.Uint16(at))
		if size < attributeHeadLen || size > len(at) {
			return waiting{}, false
		}
		val := at[attributeHeadLen:size]
		switch binary.NativeEndian.Uint16(at[2:]) {
		case inetDiagV6Only:
			w.v6Only = len(val) > 0 && val[0] != 0
		case inetDiagCgroupID:
			if len(val) >= 8 {
				w.cgroup = binary.NativeEndian.Uint64(val)
			}
		}
		at = at[min((size+3)&^3, len(at)):]
	}
	return w, true
}
