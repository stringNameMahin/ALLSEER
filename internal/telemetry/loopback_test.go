package telemetry

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

func connectEvent(cgroup uint64, addr, proto string, port int) *event.Event {
	return &event.Event{Capability: capability.KindNetConnect,
		Process: event.Process{PID: int32(os.Getpid()), CgroupID: cgroup},
		Network: &event.NetworkPayload{DestAddr: addr, DestPort: port, Protocol: proto}}
}

// A loopback connection stays in the session unless somebody else is waiting
// at exactly that destination.
func TestLoopbackIsNamedByWhoIsListening(t *testing.T) {
	const mine, theirs = 7, 8
	at := func(cgroup uint64, addr string, v6Only bool) waiting {
		return waiting{addr: netip.MustParseAddr(addr), v6Only: v6Only, cgroup: cgroup}
	}
	for name, c := range map[string]struct {
		dest    string
		sockets []waiting
		own     bool
	}{
		"nobody listens":                        {"127.0.0.1", nil, true},
		"the session's own server":              {"127.0.0.1", []waiting{at(mine, "127.0.0.1", false)}, true},
		"the session's own on every address":    {"::1", []waiting{at(mine, "::", false)}, true},
		"somebody else's server":                {"127.0.0.1", []waiting{at(theirs, "127.0.0.1", false)}, false},
		"somebody else's on every v4 address":   {"127.0.0.1", []waiting{at(theirs, "0.0.0.0", false)}, false},
		"somebody else's on both families":      {"127.0.0.1", []waiting{at(theirs, "::", false)}, false},
		"somebody else's on v6 alone, to v4":    {"127.0.0.1", []waiting{at(theirs, "::", true)}, true},
		"somebody else's on v6 alone, to v6":    {"::1", []waiting{at(theirs, "::", true)}, false},
		"somebody else's on v4, to v6":          {"::1", []waiting{at(theirs, "0.0.0.0", false)}, true},
		"somebody else's on another loopback":   {"127.0.0.1", []waiting{at(theirs, "127.0.0.53", false)}, true},
		"somebody else's beside the session's":  {"127.0.0.1", []waiting{at(mine, "127.0.0.1", false), at(theirs, "0.0.0.0", false)}, false},
		"a mapped destination, somebody else's": {"::ffff:127.0.0.1", []waiting{at(theirs, "127.0.0.1", false)}, false},
		"a mapped listener, somebody else's":    {"127.0.0.1", []waiting{at(theirs, "::ffff:127.0.0.1", false)}, false},
		"the unspecified address, theirs":       {"0.0.0.0", []waiting{at(theirs, "127.0.0.1", false)}, false},
		"the unspecified v6 address, theirs":    {"::", []waiting{at(theirs, "::1", false)}, false},
		"the unspecified address, own":          {"0.0.0.0", []waiting{at(mine, "0.0.0.0", false)}, true},
		"another machine":                       {"10.1.2.3", []waiting{at(mine, "0.0.0.0", false)}, false},
	} {
		l := &LoopbackEnricher{sockets: func(uint8, uint8, uint16) ([]waiting, error) { return c.sockets, nil }}
		e := connectEvent(mine, c.dest, "tcp", 8080)
		if err := l.Enrich(context.Background(), e); err != nil {
			t.Fatal(err)
		}
		if got := e.Network.Hostname == capability.HostSession; got != c.own || (!got && e.Network.Hostname != "") {
			t.Errorf("%s: hostname %q, want the session's own %v", name, e.Network.Hostname, c.own)
		}
	}
}

// Anything that cannot be checked keeps its address, so it is asked about.
func TestLoopbackThatCannotBeCheckedKeepsItsAddress(t *testing.T) {
	broken := &LoopbackEnricher{sockets: func(uint8, uint8, uint16) ([]waiting, error) { return nil, errors.New("no sock_diag") }}
	e := connectEvent(7, "127.0.0.1", "tcp", 80)
	if err := broken.Enrich(context.Background(), e); err == nil || e.Network.Hostname != "" {
		t.Errorf("a failed query: %v, hostname %q", err, e.Network.Hostname)
	}
	away := &LoopbackEnricher{sameNet: func(int32) bool { return false },
		sockets: func(uint8, uint8, uint16) ([]waiting, error) { return nil, nil }}
	if err := away.Enrich(context.Background(), e); err != nil || e.Network.Hostname != "" {
		t.Errorf("another network namespace: %v, hostname %q", err, e.Network.Hostname)
	}
	nobody := &LoopbackEnricher{sockets: func(uint8, uint8, uint16) ([]waiting, error) { return nil, nil }}
	nobodys := connectEvent(0, "127.0.0.1", "tcp", 80)
	if err := nobody.Enrich(context.Background(), nobodys); err != nil || nobodys.Network.Hostname != "" {
		t.Errorf("an event of no session: %v, hostname %q", err, nobodys.Network.Hostname)
	}
	dns := connectEvent(7, "127.0.0.1", "tcp", 80)
	dns.Capability = capability.KindNetSend
	if _ = nobody.Enrich(context.Background(), dns); dns.Network.Hostname != "" {
		t.Errorf("a send was named %q", dns.Network.Hostname)
	}
}

// The protocol decides whose sockets count, and an answer is asked for again
// once it is old.
func TestLoopbackAnswersAreBriefAndPerProtocol(t *testing.T) {
	now := time.Unix(1, 0)
	var asked []uint8
	l := &LoopbackEnricher{now: func() time.Time { return now }, sockets: func(_, proto uint8, _ uint16) ([]waiting, error) {
		asked = append(asked, proto)
		return nil, nil
	}}
	ask := func(proto string) string {
		asked = nil
		if err := l.Enrich(context.Background(), connectEvent(7, "127.0.0.1", proto, 80)); err != nil {
			t.Fatal(err)
		}
		return strings.Trim(string(append([]byte(nil), asked...)), "\x00")
	}
	const tcp, udp = string(rune(syscall.IPPROTO_TCP)), string(rune(syscall.IPPROTO_UDP))
	for proto, want := range map[string]string{"tcp": tcp + tcp, mptcpName: tcp + tcp, "udp": udp + udp, "": tcp + tcp + udp + udp} {
		if got := ask(proto); got != want {
			t.Errorf("%q asked about protocols %q, want %q", proto, got, want)
		}
	}
	if got := ask("tcp"); got != "" {
		t.Errorf("a repeat within %s asked again: %q", loopbackTTL, got)
	}
	now = now.Add(loopbackTTL)
	if got := ask("tcp"); got != tcp+tcp {
		t.Errorf("an old answer was reused")
	}
}

// The kernel's own listing, read for real: a server of this test's cgroup is
// the session's when the session is that cgroup, and somebody else's when not.
func TestTheKernelSaysWhoIsListening(t *testing.T) {
	line, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	_, path, ok := strings.Cut(strings.TrimSpace(string(line)), "0::")
	info, err := os.Stat("/sys/fs/cgroup" + path)
	if !ok || err != nil {
		t.Skipf("no cgroup v2 path for this process: %q %v", line, err)
	}
	own := info.Sys().(*syscall.Stat_t).Ino

	listen := func(network, addr string) (string, int) {
		if strings.HasPrefix(network, "udp") {
			c, err := net.ListenPacket(network, addr)
			if err != nil {
				t.Skipf("%s %s: %v", network, addr, err)
			}
			t.Cleanup(func() { _ = c.Close() })
			return "udp", c.LocalAddr().(*net.UDPAddr).Port
		}
		// The default listener, which is multipath TCP where the kernel has it.
		l, err := net.Listen(network, addr)
		if err != nil {
			t.Skipf("%s %s: %v", network, addr, err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return "tcp", l.Addr().(*net.TCPAddr).Port
	}
	for _, c := range []struct{ network, addr, dest string }{
		{"tcp4", "127.0.0.1:0", "127.0.0.1"},
		{"tcp6", "[::1]:0", "::1"},
		{"tcp", ":0", "127.0.0.1"},
		{"udp4", "127.0.0.1:0", "127.0.0.1"},
	} {
		proto, port := listen(c.network, c.addr)
		for cgroup, want := range map[uint64]string{own: capability.HostSession, own + 1: ""} {
			e := connectEvent(cgroup, c.dest, proto, port)
			if err := new(LoopbackEnricher).Enrich(context.Background(), e); err != nil {
				t.Fatalf("%s %s: %v", c.network, c.addr, err)
			}
			if e.Network.Hostname != want {
				t.Errorf("%s %s seen from cgroup %d (the server's is %d): %q, want %q", c.network, c.addr, cgroup, own, e.Network.Hostname, want)
			}
		}
	}
}

func BenchmarkLoopbackQuery(b *testing.B) {
	for b.Loop() {
		if _, err := new(LoopbackEnricher).staysInside(loopbackKey{7, netip.MustParseAddrPort("127.0.0.1:80"), "tcp"}); err != nil {
			b.Fatal(err)
		}
	}
}
