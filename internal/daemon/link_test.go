package daemon

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry/abi"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry/synth"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// link is the record the security_path_link hook submits for a hard link.
func link(src, dst string) synth.Spec {
	return synth.Spec{
		Type:  abi.EvtFileLink,
		Flags: uint32(abi.AllseerEvtFOutcomeUnknown),
		File:  &synth.File{Path: src, ResolvedPath: src, NewPath: dst, Inode: 4242, Device: 2049},
	}
}

// A hard link to a file the envelope denies reading gives the agent a second
// name for it, so the link is the denied act. Linking within the workspace is
// ordinary build behaviour and stays inside the envelope.
func TestLinkingADeniedFileIsADenial(t *testing.T) {
	r := newRig(t, policy.ModeEnforce, time.Minute)
	sid := r.start(t, "run the go tests")

	r.feed(t, sid, link(r.ws+"/build/a.o", r.ws+"/build/b.o"))
	waitFor(t, "the workspace link", func() bool { return len(r.audit.all()) == 1 })
	if d := r.audit.all()[0]; d.Verdict != decision.VerdictWithinEnvelope || d.Action != ece.ActionAllow {
		t.Fatalf("workspace link = %s %s, want within_envelope allow", d.Verdict, d.Action)
	}

	r.feed(t, sid, link("/home/dev/.ssh/id_rsa", r.ws+"/k"))
	waitFor(t, "the kill", func() bool { _, k := r.groups.get(sid).state(); return k })
	d := r.recorded(t, 2)[1]
	if d.Verdict != decision.VerdictExplicitlyDenied || d.Action != ece.ActionBlock || !d.Enforced {
		t.Fatalf("credential link = %s %s enforced %v, want an enforced explicit denial", d.Verdict, d.Action, d.Enforced)
	}
}

// A file that runs code later is reported when it changes, although it is in
// the workspace and the change is allowed.
func TestDeferredExecutionFilesAreSurfaced(t *testing.T) {
	r := newRig(t, policy.ModeEnforce, time.Minute)
	sid := r.start(t, "run the go tests")
	write := func(path string) synth.Spec {
		return synth.Spec{Type: abi.EvtFileOpen, Ret: 3, File: &synth.File{Path: path, ResolvedPath: path, Flags: 0x241}}
	}
	want := map[string]string{
		"/.git/config": "deferred-execution-write", "/.envrc": "deferred-execution-write",
		"/.vscode/tasks.json": "deferred-execution-write", "/main.go": "within-envelope", "/.git/index": "within-envelope",
	}
	for p := range want {
		r.feed(t, sid, write(r.ws+p))
	}
	waitFor(t, "every write", func() bool { return len(r.audit.all()) == len(want) })
	for _, d := range r.audit.all() {
		for p, rule := range want {
			if strings.Contains(d.Reasoning[0].Detail, `"`+r.ws+p+`"`) && d.MatchedRule != rule {
				t.Errorf("%s matched %s (%s), want %s", p, d.MatchedRule, d.Action, rule)
			}
		}
	}
	if _, killed := r.groups.get(sid).state(); killed {
		t.Error("surfacing a change stopped the session")
	}
}

// A socket whose service acts outside the session is asked about. Others the
// envelope does not name are only surfaced, and its own are left alone.
func TestSocketsThatReachOutsideTheSessionAreAskedAbout(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	sid := r.start(t, "run the go tests")
	const ask = "outside-session-service"
	want := map[string]string{
		"/run/docker.sock": ask, "/run/user/1000/bus": ask, "/run/user/1000/systemd/private": ask,
		"/home/dev/.docker/desktop/docker.sock": ask, "/run/user/1000/podman/podman.sock": ask,
		"/tmp/tmux-1000/default": ask, "/tmp/.X11-unix/X0": ask, "/run/user/1000/vscode-git-1.sock": ask,
		"/run/user/1000/openssh_agent": ask, "/home/dev/.ssh/agent/s.1": ask, "/home/dev/.gnupg/S.gpg-agent": ask,
		"/run/user/1000/gnupg/S.gpg-agent": ask, "/run/allseer/allseerd.sock": ask,
		"/run/dbus/system_bus_socket": "medium-risk-departure", "/run/user/1000/pulse/native": "medium-risk-departure",
		r.ws + "/test.sock": "within-envelope", "/run/systemd/userdb/io.systemd.DynamicUser": "within-envelope",
	}
	for p := range want {
		r.feed(t, sid, synth.Spec{Type: abi.EvtNetConnect, Net: &synth.Net{Family: synth.AFUnix, SockType: synth.SockStream, Unix: p}})
	}
	waitFor(t, "every connect", func() bool { return len(r.audit.all()) == len(want) })
	for _, d := range r.audit.all() {
		for p, rule := range want {
			if strings.Contains(d.Reasoning[0].Detail, `"`+p+`"`) {
				if d.MatchedRule != rule {
					t.Errorf("%s matched %s (%s), want %s", p, d.MatchedRule, d.Action, rule)
				}
				delete(want, p)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("no decision names %v", want)
	}
}

// Launching from a home directory is refused with the way out.
func TestSessionFromTheHomeDirectoryIsRefused(t *testing.T) {
	r := newRigWith(t, policy.ModeMonitor, time.Minute, func(r *rig, o *Options) { o.Host = homeHost{fakeHost{ppid: 1}, t.TempDir()} })
	home := r.d.host.Home(0)
	_, err := r.client.CreateSession(context.Background(), ipc.CreateSessionRequest{Prompt: "fix the bug", WorkspaceRoot: home})
	if !isCode(err, ipc.ErrCodeInvalidRequest) || !strings.Contains(err.Error(), "home directory") || !strings.Contains(err.Error(), "--workspace") {
		t.Fatalf("create in the home directory = %v, want refused with the way out", err)
	}
}

type homeHost struct {
	fakeHost
	dir string
}

func (h homeHost) Home(uint32) string { return h.dir }

// The session keeps a credential read that a few hundred ordinary reads pushed
// out of the recent events, so the connection after them is still flagged.
func TestPaddedCredentialReadThenEgressIsFlagged(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	sid := r.start(t, "run the go tests")
	const pad = 700
	specs := []synth.Spec{read(r.ws + "/.ssh/id_rsa")}
	for range pad {
		specs = append(specs, read(r.ws+"/main.go"))
	}
	r.feed(t, sid, append(specs, connect("203.0.113.9"))...)
	waitFor(t, "every decision", func() bool { return len(r.audit.all()) == pad+2 })
	for _, f := range r.audit.all()[pad+1].Risk.Factors {
		if f.Name == "credential_access_egress" && f.Weight > 0 {
			return
		}
	}
	t.Fatalf("the connection does not carry credential_access_egress: %+v", r.audit.all()[pad+1].Risk.Factors)
}
