package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
)

// atHome gives the rig's user a home directory.
func atHome(home string) func(*rig, *Options) {
	return func(_ *rig, o *Options) { o.Host = homeHost{o.Host.(fakeHost), home} }
}

// What cannot be governed as it reads is refused with the reason.
func TestSessionsThatAreRefused(t *testing.T) {
	r := newRig(t, policy.ModeInteractive, time.Minute)
	for name, tc := range map[string]struct {
		dir, prompt, want string
	}{
		"a pattern for a name":            {"a*b", "", "in its name"},
		"a class for a name":              {"app[1]", "", "in its name"},
		"a name that drives the terminal": {"x\x07y", "", "in its name"},
		"a very long prompt":              {"ok", strings.Repeat("a", maxPrompt+1), "the most is 65536"},
	} {
		ws := filepath.Join(r.ws, tc.dir)
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := r.client.CreateSession(context.Background(), ipc.CreateSessionRequest{WorkspaceRoot: ws, Prompt: tc.prompt})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want it refused", name, err)
		}
	}
	if n := r.d.activeCount(); n != 0 {
		t.Errorf("%d sessions are live after refusals", n)
	}
}

// The credentials an agent is kept from are named under its user's home, so a
// session needs one, by the name the kernel uses for it.
func TestASessionNeedsAHome(t *testing.T) {
	for _, home := range []string{"", "/", "relative"} {
		r := newRigWith(t, policy.ModeInteractive, time.Minute, atHome(home))
		if _, err := r.client.CreateSession(context.Background(), ipc.CreateSessionRequest{WorkspaceRoot: r.ws}); err == nil || !strings.Contains(err.Error(), "no home directory") {
			t.Errorf("home %q: %v, want it refused", home, err)
		}
	}

	dir := t.TempDir()
	real, link := filepath.Join(dir, "real"), filepath.Join(dir, "link")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	r := newRigWith(t, policy.ModeInteractive, time.Minute, atHome(link))
	resp := r.launch(t, ipc.CreateSessionRequest{})
	if !names(resp.Envelope.Denials, real+"/.aws/") || names(resp.Envelope.Denials, link) {
		t.Errorf("the denials do not name the directory the home links to: %+v", resp.Envelope.Denials)
	}
}

func names(grants []capability.Grant, prefix string) bool {
	for _, g := range grants {
		for _, p := range g.Selector.PathPatterns {
			if strings.HasPrefix(p, prefix) {
				return true
			}
		}
	}
	return false
}

// The caller learns the mode it got, and the record keeps how approval was
// given, in words the daemon knows.
func TestModeAndApprovalMethodAreStated(t *testing.T) {
	r := newRig(t, policy.ModeInteractive, time.Minute)
	for asked, got := range map[policy.Mode]policy.Mode{"": policy.ModeInteractive, policy.ModeMonitor: policy.ModeInteractive, policy.ModeEnforce: policy.ModeEnforce} {
		if resp := r.launch(t, ipc.CreateSessionRequest{Mode: asked}); resp.Mode != got {
			t.Errorf("asked for %q: told %q, want %q", asked, resp.Mode, got)
		}
	}
	for given, want := range map[string]string{ipc.ApprovedOnTerminal: "terminal", ipc.ApprovedByFlag: "--yes", "": "not stated", "a person\nreally": "not stated"} {
		r := newRig(t, policy.ModeInteractive, time.Minute)
		resp := r.launch(t, ipc.CreateSessionRequest{})
		if err := r.client.ApproveEnvelope(context.Background(), ipc.ApproveEnvelopeRequest{SessionID: resp.SessionID, Approved: true, Method: given}); err != nil {
			t.Fatal(err)
		}
		env, err := r.client.GetEnvelope(context.Background(), resp.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		if a := env.Approval; a == nil || a.Method != want {
			t.Errorf("approved by %q: recorded %+v, want %q", given, a, want)
		}
	}
}

// Rules nothing can make apply are shown to whoever asks how the daemon is.
func TestStatusNamesUnwatchedRules(t *testing.T) {
	r := newRigWith(t, policy.ModeInteractive, time.Minute, func(_ *rig, o *Options) { o.UnwatchedRules = []string{"raw-socket"} })
	st, err := r.client.Status(context.Background())
	if err != nil || strings.Join(st.UnwatchedRules, " ") != "raw-socket" {
		t.Errorf("status %+v, %v", st, err)
	}
}
