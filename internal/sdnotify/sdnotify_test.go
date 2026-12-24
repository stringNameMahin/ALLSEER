//go:build linux

package sdnotify

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSendReachesTheServiceManager(t *testing.T) {
	for name, path := range map[string]string{
		"path":     filepath.Join(t.TempDir(), "notify"),
		"abstract": fmt.Sprintf("@allseer-notify-test-%d", os.Getpid()),
	} {
		t.Run(name, func(t *testing.T) {
			l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			t.Setenv("NOTIFY_SOCKET", path)
			if err := Send(Ready); err != nil {
				t.Fatal(err)
			}
			_ = l.SetReadDeadline(time.Now().Add(2 * time.Second))
			b := make([]byte, 64)
			n, err := l.Read(b)
			if err != nil || string(b[:n]) != Ready {
				t.Fatalf("received %q, %v, want %q", b[:n], err, Ready)
			}
		})
	}
}

func TestSendOutsideSystemd(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if err := Send(Alive); err != nil {
		t.Fatalf("without a service manager: %v", err)
	}
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "gone"))
	if err := Send(Alive); err == nil {
		t.Fatal("a missing service manager socket went unreported")
	}
}
