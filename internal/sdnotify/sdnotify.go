// Package sdnotify reports the daemon's state to systemd over the socket named
// in NOTIFY_SOCKET (sd_notify(3)). Outside systemd it does nothing.
package sdnotify

import (
	"net"
	"os"
	"strings"
)

const (
	// Ready means the control socket answers and sessions can be created.
	Ready = "READY=1"
	// Alive is the watchdog ping. systemd kills the daemon when it does not
	// come within WatchdogSec.
	Alive = "WATCHDOG=1"
	// Stopping means a clean shutdown has begun, which also ends the watchdog.
	Stopping = "STOPPING=1"
)

// Send reports state. It returns nil when no service manager is listening.
func Send(state string) error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	// A leading @ is the abstract namespace, which net spells the same way.
	if !strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "@") {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}
