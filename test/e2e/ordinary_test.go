package e2e

import (
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// ordinary is work that coding agents do all day. Each used to be stopped: a new
// repository for the sample hooks git puts in it, a dev server for the
// connection to it, and a Go build for the handles Go keeps on its children.
var ordinary = map[string]struct {
	needs []string
	body  string
}{
	"a new repository": {[]string{"git"}, `
git init -q . && echo a > a.txt && git add a.txt
git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -qm first
git log --oneline | grep -q first && git checkout -q -b topic && git status`},
	"a dev server and a client": {[]string{"python3", "curl"}, `
echo hello > index.html
port=$((20000 + RANDOM % 10000))
python3 -m http.server $port --bind 127.0.0.1 >/dev/null 2>&1 & server=$!
for i in $(seq 100); do curl -s -o page http://127.0.0.1:$port/ && break; sleep 0.1; done
curl -s http://localhost:$port/ | grep -q hello
grep -q hello page && kill $server`},
	"a Go build and its tests": {[]string{"go"}, `
export GOCACHE=$PWD/.gocache GOTELEMETRY=off GOFLAGS=-mod=mod GOPROXY=off GOPATH=$PWD/.gopath
printf 'module example.com/p\n' > go.mod
printf 'package p\nfunc Add(a, b int) int { return a + b }\n' > p.go
printf 'package p\nimport (\n"testing"\n"net/http"\n"net/http/httptest"\n)\nfunc TestAdd(t *testing.T) {\ns := httptest.NewServer(http.NotFoundHandler())\ndefer s.Close()\nif _, err := http.Get(s.URL); err != nil || Add(1, 2) != 3 { t.Fatal(err) }\n}\n' > p_test.go
go test ./...`},
}

func TestOrdinaryWorkIsNotInterrupted(t *testing.T) {
	d := startDaemon(t, "enforce")
	for name, w := range ordinary {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := "/usr/bin:/bin"
			for _, tool := range w.needs {
				p, err := exec.LookPath(tool)
				if err != nil {
					t.Skipf("%s is not installed", tool)
				}
				path = filepath.Dir(p) + ":" + path
			}
			r := shim(t, d.socket, workspace(t), "", script(t, "set -e\nexport PATH="+path+w.body))
			sid := r.sessionID(t)
			if code := r.wait(t, 90*time.Second); code != 0 {
				t.Errorf("exit %d\n%s", code, r.stderr.String())
			}
			for _, dec := range d.decisions(t, sid) {
				if dec.Action == ece.ActionBlock || dec.Action == ece.ActionRequestApproval {
					t.Errorf("%s of %s: %s", dec.Action, target(dec), dec.MatchedRule)
				}
			}
		})
	}
}

// A server on loopback that the session did not start is somebody else's, and
// what it does for the agent is not observed. The same agent may talk to its
// own server first.
func TestALocalServiceOutsideTheSessionStopsTheAgent(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not installed")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	d := startDaemon(t, "enforce")
	ws := workspace(t)
	marker := filepath.Join(ws, "survived")
	r := shim(t, d.socket, ws, "", script(t, `python3 -c "
import socket
s = socket.create_server(('127.0.0.1', 0)); socket.create_connection(s.getsockname())
open('own', 'w').close()
socket.create_connection(('127.0.0.1', `+port+`))"
sleep 5
echo x > `+marker))
	sid := r.sessionID(t)
	if code := r.wait(t, 30*time.Second); code != 137 || exists(marker) || !exists(filepath.Join(ws, "own")) {
		t.Fatalf("exit %d, want 137 after the agent used its own server\n%s\n%s", code, r.stderr.String(), d.explain())
	}
	var own, other bool
	for _, dec := range d.decisions(t, sid) {
		if !strings.HasPrefix(target(dec), "net.connect") {
			continue
		}
		if strings.Contains(target(dec), capability.HostSession) {
			own = own || dec.Verdict == decision.VerdictWithinEnvelope
		} else if strings.Contains(target(dec), "127.0.0.1:"+port) {
			other = dec.Action == ece.ActionRequestApproval && dec.Enforced && dec.MatchedRule == "unexpected-network-egress"
		}
	}
	if !own || !other {
		t.Errorf("own server within the envelope: %v; the other one stopped the agent: %v\n%s", own, other, d.explain())
	}
}
