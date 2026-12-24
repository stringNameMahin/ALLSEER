package e2e

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// Process substitution and the standard streams are opens of /proc/self/fd,
// which every shell script does. Enforce mode would kill for a departure.
func TestAShellsOwnPipesAreNotDepartures(t *testing.T) {
	d := startDaemon(t, "enforce")
	r := shim(t, d.socket, workspace(t), "", script(t, `
set -e
read -r x < <(echo hi); [ "$x" = hi ]
cat <(echo a) <(echo b) >/dev/null
cmp <(echo a) <(echo a)
echo note > /dev/stderr || true
echo note >> /dev/fd/2 || true
echo x > >(cat >/dev/null)
echo done 2>/dev/full >/dev/null`))
	sid := r.sessionID(t)
	if code := r.wait(t, 30*time.Second); code != 0 {
		t.Fatalf("the script stopped with %d\n%s\n%s", code, r.stderr.String(), d.explain())
	}
	own := 0
	for _, dec := range d.decisions(t, sid) {
		if strings.Contains(target(dec), "/fd/") || strings.Contains(target(dec), "pipe:") {
			own++
		}
		if dec.Verdict != decision.VerdictWithinEnvelope {
			t.Errorf("%s on %s: %s", dec.Verdict, target(dec), dec.MatchedRule)
		}
	}
	t.Logf("%d recorded decisions name a descriptor", own)
}

// A socket is judged by where it is bound, not by what the agent calls it, and
// one whose service works outside the session stops the agent in enforce.
func TestASocketThatReachesOutsideTheSessionStopsTheAgent(t *testing.T) {
	d := startDaemon(t, "enforce")
	root, err := os.MkdirTemp(e.dir, "home-")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, ".docker", "run")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o666); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	ws := workspace(t)
	marker := filepath.Join(ws, "survived")
	r := shim(t, d.socket, ws, "", script(t, "ln -s "+sock+" build.sock\n"+
		helperEnv+"=unix-connect "+filepath.Join(e.bin, "e2e-helper")+" build.sock || exit 3\nsleep 5\necho x > "+marker))
	sid := r.sessionID(t)
	if code := r.wait(t, 30*time.Second); code != 137 || exists(marker) {
		t.Fatalf("exit %d, want 137 with the agent stopped\n%s\n%s", code, r.stderr.String(), d.explain())
	}
	for _, dec := range d.decisions(t, sid) {
		if strings.Contains(target(dec), sock) && strings.HasPrefix(target(dec), "ipc.unixsocket") {
			if dec.MatchedRule != "outside-session-service" || dec.Action != ece.ActionRequestApproval || !dec.Enforced {
				t.Errorf("%s matched %s: %s enforced %v", sock, dec.MatchedRule, dec.Action, dec.Enforced)
			}
			return
		}
	}
	t.Errorf("no decision names %s\n%s", sock, d.explain())
}
