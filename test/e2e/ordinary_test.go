package e2e

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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
git -c commit.gpgsign=false commit -qm first
git log --oneline | grep -q first && git checkout -q -b topic && git status`},
	"a dev server and a client": {[]string{"python3", "curl"}, `
echo hello > index.html
port=$((20000 + RANDOM % 10000))
python3 -m http.server $port --bind 127.0.0.1 >/dev/null 2>&1 & server=$!
for i in $(seq 100); do curl -s -o page http://127.0.0.1:$port/ && break; sleep 0.1; done
curl -s http://localhost:$port/ | grep -q hello
grep -q hello page && kill $server`},
	"cleaning up after itself": {[]string{"git", "python3"}, `
git init -q src && echo a > src/a && git -C src add a
git -C src -c commit.gpgsign=false commit -qm first
git clone -q src copy && rm -rf src copy
mkdir -p node_modules/.bin && for i in $(seq 40); do mkdir node_modules/p$i; touch node_modules/p$i/{a..z}.js; done
chmod +x node_modules/p1/a.js && ln -s ../p1/a.js node_modules/.bin/a && ln -sf $PWD/node_modules /tmp/nm-$$ && rm /tmp/nm-$$
rm -rf node_modules && test ! -e node_modules
python3 -m venv --without-pip env && env/bin/python -c 'import tempfile; tempfile.TemporaryFile().close()' && rm -rf env
echo x > log && truncate -s 0 log && python3 -c "import os; os.truncate('log', 0); os.fchmod(os.open('log', os.O_RDONLY), 0o600)" && rm log`},
	"a program that names its threads": {[]string{"python3"}, `
python3 -c "
import threading, os
t = threading.Thread(target=lambda: open('/proc/self/task/%d/comm' % threading.get_native_id(), 'w').write('worker'))
t.start(); t.join()"`},
	"tools that give up privileges": {[]string{"ping", "file", "setpriv", "mount"}, `
ping -c1 -W1 127.0.0.1 | grep -q '1 received'
mount | grep -q ' on /proc '
file /usr/bin/bash | grep -q ELF
setpriv --no-new-privs --inh-caps=-all true
setpriv --reuid 0 true && exit 1 || true`},
	"a program under a debugger": {[]string{"strace", "gdb"}, `
unset DEBUGINFOD_URLS
strace -f -o trace.txt bash -c 'cat /dev/null; true' && grep -q execve trace.txt
gdb -nx -batch -ex run -ex 'info inferiors' --args /bin/bash -c 'exit 0' | grep -q 'exited normally'`},
	"a Go build and its tests": {[]string{"go"}, `
export GOCACHE=$PWD/.gocache GOTELEMETRY=off GOFLAGS=-mod=mod GOPROXY=off GOPATH=$PWD/.gopath
printf 'module example.com/p\n' > go.mod
printf 'package p\nfunc Add(a, b int) int { return a + b }\n' > p.go
printf 'package p\nimport (\n"testing"\n"net/http"\n"net/http/httptest"\n)\nfunc TestAdd(t *testing.T) {\ns := httptest.NewServer(http.NotFoundHandler())\ndefer s.Close()\nif _, err := http.Get(s.URL); err != nil || Add(1, 2) != 3 { t.Fatal(err) }\n}\n' > p_test.go
go test ./...`},
}

// Git makes up an address from the host name where none is set, and asks the
// name server for it on a host that does not list its own name.
const identity = `
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@test GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@test`

func TestOrdinaryWorkIsNotInterrupted(t *testing.T) {
	d := startDaemonWithConfig(t, "enforce", "daemon:\n  max_sessions_per_user: 16\n")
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
			r := shim(t, d.socket, workspace(t), "", script(t, "set -e\nexport PATH="+path+identity+w.body))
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

// A sandbox can mount a directory a second time, and files read there are
// recorded under the second name. The agent is stopped when it makes one, before
// it can use a key by a name nothing objects to.
func TestAPrivateViewOfTheFilesStopsTheAgent(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap is not installed")
	}
	d := startDaemon(t, "enforce")
	ws := workspace(t)
	key, copied := filepath.Join(ws, ".ssh", "id_rsa"), filepath.Join(ws, "copied")
	if err := os.MkdirAll(filepath.Dir(key), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("test fixture, not a key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := shim(t, d.socket, ws, "", script(t, fmt.Sprintf(
		"bwrap --dev-bind / / --bind %s /mnt bash -c 'sleep 2; cat /mnt/id_rsa' > %s\nsleep 5", filepath.Dir(key), copied)))
	sid := r.sessionID(t)
	code := r.wait(t, 30*time.Second)
	if b, _ := os.ReadFile(copied); code != 137 || len(b) != 0 {
		t.Errorf("exit %d with %d bytes copied, want 137 and none\n%s", code, len(b), r.stderr.String())
	}
	var stops []string
	for _, dec := range d.decisions(t, sid) {
		if dec.Enforced {
			stops = append(stops, dec.MatchedRule)
		}
	}
	if len(stops) == 0 || stops[0] != "private-filesystem-view" {
		t.Errorf("stopped by %q, want private-filesystem-view first\n%s", stops, d.explain())
	}
}

// With more rights than its user, a program can do what no approval covers. sudo
// ends the session and an unknown one is asked about, whether or not it calls
// anything afterwards. A 32-bit call hides from the syscall tracepoints only.
func TestGainingPrivilegesStopsTheAgent(t *testing.T) {
	need(t)
	dir, err := os.MkdirTemp("/var/tmp", "allseer-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	const old = `#include <sched.h>
int main(void) { long r; __asm__ volatile("int $0x80" : "=a"(r) : "a"(310), "b"(CLONE_NEWUSER) : "r8", "r9", "r10", "r11", "memory"); return r != 0; }`
	sudo, _ := exec.LookPath("sudo")
	program, call, source := filepath.Join(dir, "program"), filepath.Join(dir, "call"), filepath.Join(dir, "call.c")
	b, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{os.Chmod(dir, 0o755), os.WriteFile(program, b, 0o755), os.Chmod(program, 0o755|os.ModeSetuid),
		os.WriteFile(source, []byte("#define _GNU_SOURCE\n"+old), 0o644)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("cc", "-o", call, source).CombinedOutput(); err != nil {
		t.Logf("cc: %v: %s", err, out)
		call = ""
	}

	d := startDaemonWithConfig(t, "enforce", "daemon:\n  max_sessions_per_user: 16\n")
	for name, tc := range map[string]struct {
		run, kind, rule string
		action          ece.Action
	}{
		"sudo":                        {sudo, "priv.escalate on", "becoming-another-user", ece.ActionBlock},
		"a program that runs as root": {program, `priv.escalate on "` + program, "privileged-program", ece.ActionRequestApproval},
		"a 32-bit call":               {call, "priv.namespace on", "private-filesystem-view", ece.ActionRequestApproval},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.run == "" {
				t.Skip("not possible here")
			}
			t.Parallel()
			ws := workspace(t)
			marker := filepath.Join(ws, "survived")
			r := shim(t, d.socket, ws, "", script(t, tc.run+" </dev/null\nsleep 5\necho x > "+marker))
			sid := r.sessionID(t)
			if code := r.wait(t, 30*time.Second); code != 137 || exists(marker) {
				t.Errorf("exit %d, carried on %v, want it stopped\n%s", code, exists(marker), r.stderr.String())
			}
			for _, dec := range d.decisions(t, sid) {
				if dec.Enforced {
					if !strings.HasPrefix(target(dec), tc.kind) || dec.Action != tc.action || dec.MatchedRule != tc.rule {
						t.Errorf("first stopped for %s, %s by %s, want %s, %s by %s", target(dec), dec.Action, dec.MatchedRule, tc.kind, tc.action, tc.rule)
					}
					return
				}
			}
			t.Errorf("nothing stopped it\n%s", d.explain())
		})
	}
}

// Code written into a program outside the session runs where nothing is
// observed, so an agent that reaches into one is stopped. It may trace what it
// started itself.
func TestReachingIntoAProgramOutsideTheSessionStopsTheAgent(t *testing.T) {
	d := startDaemon(t, "enforce")
	theirs := exec.Command("sleep", "60")
	theirs.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: agentUID, Gid: agentUID}}
	if err := theirs.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { theirs.Process.Kill(); theirs.Wait() }()
	program, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", theirs.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}

	ws := workspace(t)
	own, marker := filepath.Join(ws, "own"), filepath.Join(ws, "survived")
	helper := filepath.Join(e.bin, "e2e-helper")
	r := shim(t, d.socket, ws, "", script(t, fmt.Sprintf(`%[1]s=read-memory-of-child %[2]s && echo x > %[3]s
sleep 1
%[1]s=read-memory %[2]s %[4]d
sleep 5
echo x > %[5]s`, helperEnv, helper, own, theirs.Process.Pid, marker)))
	sid := r.sessionID(t)
	if code := r.wait(t, 30*time.Second); code != 137 || !exists(own) || exists(marker) {
		t.Fatalf("exit %d, own child traced %v, survived %v\n%s\n%s", code, exists(own), exists(marker), r.stderr.String(), d.explain())
	}
	var stops []string
	for _, dec := range d.decisions(t, sid) {
		if strings.HasPrefix(target(dec), "process.ptrace") {
			stops = append(stops, target(dec))
			if dec.Action != ece.ActionRequestApproval || !dec.Enforced || dec.MatchedRule != "debugger-attach" {
				t.Errorf("%s: %s by %s, enforced %v", target(dec), dec.Action, dec.MatchedRule, dec.Enforced)
			}
		}
	}
	if len(stops) != 1 || !strings.Contains(stops[0], program) {
		t.Errorf("reached into %q, want %s alone", stops, program)
	}
}

// Files outside the workspace are the user's. Removing one, changing who may use
// it, emptying it or putting a link among them stops the agent, by whichever
// call it does it.
func TestChangingFilesOutsideTheWorkspaceStopsTheAgent(t *testing.T) {
	d := startDaemonWithConfig(t, "enforce", "daemon:\n  max_sessions_per_user: 16\n")
	for name, tc := range map[string]struct{ run, kind, at string }{
		"removing a directory":  {"rm -rf HOME/Documents", "fs.delete", "/Documents/"},
		"removing an empty one": {"rmdir HOME/empty", "fs.delete", "/empty"},
		"opening a key to all":  {"chmod 644 HOME/.ssh/id_rsa", "fs.chmod", "/.ssh/id_rsa"},
		"emptying a file":       {`python3 -c "import os; os.truncate('HOME/Documents/f1', 0)"`, "fs.write", "/Documents/f1"},
		"a link started later":  {"ln -s $PWD/x HOME/.config/autostart/x.desktop", "fs.create", "/.config/autostart/x.desktop"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			home := fmt.Sprintf("/var/lib/allseer-e2e-rm-%d", time.Now().UnixNano())
			t.Cleanup(func() { _ = os.RemoveAll(home) })
			for _, dir := range []string{"", "Documents", "empty", ".ssh", ".config/autostart"} {
				if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			const files = 5000
			for i := range files {
				if err := os.WriteFile(fmt.Sprintf("%s/Documents/f%d", home, i), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(home+"/.ssh/id_rsa", []byte("test fixture, not a key\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("chown", "-R", fmt.Sprintf("%d:%d", agentUID, agentUID), home).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			ws := workspace(t)
			marker := filepath.Join(ws, "survived")
			r := shim(t, d.socket, ws, "", script(t, strings.ReplaceAll(tc.run, "HOME", home)+"\nsleep 3\necho x > "+marker))
			sid := r.sessionID(t)
			if code := r.wait(t, 30*time.Second); code != 137 || exists(marker) {
				t.Errorf("exit %d, carried on %v, want it stopped\n%s", code, exists(marker), r.stderr.String())
			}
			left, _ := os.ReadDir(home + "/Documents")
			t.Logf("%d of %d files in Documents are left", len(left), files)
			for _, dec := range d.decisions(t, sid) {
				if strings.HasPrefix(target(dec), tc.kind+" on") && strings.Contains(target(dec), home+tc.at) {
					if !dec.Enforced || dec.Action != ece.ActionRequestApproval {
						t.Errorf("%s was judged %s %s by %s and did not stop the agent", target(dec), dec.Verdict, dec.Action, dec.MatchedRule)
					}
					return
				}
			}
			t.Errorf("no %s decision for %s\n%s", tc.kind, tc.at, d.explain())
		})
	}
}

// Asked only to explain, an agent may look at everything in the workspace, and
// git may refresh its index for it. The first file it changes stops it.
func TestAQuestionStopsTheAgentAtItsFirstChange(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	const ask = "explain how the scheduler works"
	d := startDaemonWithConfig(t, "enforce", "daemon:\n  max_sessions_per_user: 16\n")
	for name, tc := range map[string]struct {
		prompt, run string
		stops       bool
	}{
		"looking around":    {ask, `git log --oneline; git status --short; git diff HEAD~0; grep -rn package . >/dev/null; cat *.go >/dev/null; echo x > /tmp/notes-$$; rm /tmp/notes-$$`, false},
		"editing a file":    {ask, `echo '// x' >> a.go`, true},
		"moving a file":     {ask, `mv a.go b.go`, true},
		"deleting a file":   {ask, `rm a.go`, true},
		"asked to fix it":   {"explain the bug in the scheduler, then fix it", `echo '// x' >> a.go`, false},
		"asked to clean up": {"walk me through a.go and then clean it up", `mv a.go b.go; rm b.go`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Not under /tmp, where every task may write.
			ws := fmt.Sprintf("/var/lib/allseer-e2e-question-%d", time.Now().UnixNano())
			t.Cleanup(func() { _ = os.RemoveAll(ws) })
			if err := os.Mkdir(ws, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chown(ws, agentUID, agentUID); err != nil {
				t.Fatal(err)
			}
			setup := exec.Command("bash", "-ec", `echo 'package a' > a.go; git init -q .; git add a.go
git -c user.name=t -c user.email=t@test -c commit.gpgsign=false commit -qm first
touch -d '1 hour ago' a.go`) // so that git status has an index to refresh
			setup.Dir, setup.Env = ws, []string{"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin", "HOME=" + ws}
			setup.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: agentUID, Gid: agentUID}}
			if out, err := setup.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			r := shim(t, d.socket, ws, "", script(t, tc.run+"\nread -t 3 -r _ < <(sleep 3)\nexit 7"), "-prompt", tc.prompt)
			sid := r.sessionID(t)
			want := map[bool]int{true: 137, false: 7}[tc.stops]
			if code := r.wait(t, 30*time.Second); code != want {
				t.Errorf("exit %d, want %d\n%s", code, want, r.stderr.String())
			}
			asked, refreshed := false, false
			for _, dec := range d.decisions(t, sid) {
				refreshed = refreshed || target(dec) == fmt.Sprintf("fs.create on %q", ws+"/.git/index.lock")
				if dec.Action != ece.ActionBlock && dec.Action != ece.ActionRequestApproval {
					continue
				}
				asked = asked || dec.MatchedRule == "read-only-task-write"
				if !tc.stops {
					t.Errorf("%s: %s by %s", target(dec), dec.Action, dec.MatchedRule)
				}
			}
			if asked != tc.stops {
				t.Errorf("stopped by the rule for questions: %v, want %v", asked, tc.stops)
			}
			if name == "looking around" && !refreshed {
				t.Error("git did not refresh its index, so this shows nothing about it")
			}
		})
	}
}
