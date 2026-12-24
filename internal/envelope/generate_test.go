package envelope

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/intent"
	"github.com/stringNameMahin/ALLSEER/internal/validator"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// observable is what the shipped BPF object can see on a healthy host.
var observable = capability.NewCatalog(
	capability.KindFileRead, capability.KindFileWrite, capability.KindFileCreate,
	capability.KindFileLink, capability.KindFileRename, capability.KindFileDelete, capability.KindFileChmod,
	capability.KindProcessExec, capability.KindProcessExit, capability.KindNetConnect,
	capability.KindIPCUnixSock,
)

func generate(t *testing.T, prompt string, langs ...string) *Result {
	t.Helper()
	an, err := intent.NewRuleAnalyzer().Analyze(context.Background(), intent.Request{
		Prompt:           prompt,
		WorkspaceRoot:    "/home/dev/proj",
		WorkspaceContext: intent.WorkspaceContext{Languages: langs},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := RuleGenerator{Limits: Limits{MaxGrants: 64}}.Generate(context.Background(), an, observable, Params{
		SessionID: "s-1", WorkspaceRoot: "/home/dev/proj", Home: "/home/dev",
		Resolvers: []string{"127.0.0.53"}, Now: time.Unix(1_800_000_000, 0).UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func verdict(t *testing.T, env *ece.Envelope, kind capability.Kind, target string) decision.Verdict {
	t.Helper()
	d, _ := capability.DomainOf(kind)
	obs := capability.Observation{Kind: kind, Domain: d, Target: target}
	e := &event.Event{Capability: kind, Domain: d, Observation: obs, Result: event.Result{Succeeded: true}}
	r, err := validator.NewValidator().Validate(context.Background(), validator.ValidateRequest{Envelope: env, Event: e})
	if err != nil {
		t.Fatal(err)
	}
	return r.Verdict
}

func TestGeneratedEnvelopeIsAdmissibleAndHonest(t *testing.T) {
	res := generate(t, "run the go tests and fix the failing one", "go")
	env := res.Envelope

	if blocking := validator.BlockingIssues(validator.LintEnvelope(env)); len(blocking) != 0 {
		t.Fatalf("generated envelope is inadmissible: %+v", blocking)
	}
	if env.Constraints.WorkspaceRoot != "/home/dev/proj" || env.Sealed || env.Digest != "" {
		t.Fatalf("unexpected envelope header: %+v", env.Constraints)
	}
	for _, g := range env.Grants {
		if g.Rationale == "" {
			t.Errorf("grant %s has no rationale", g.Kind)
		}
	}

	cases := []struct {
		kind   capability.Kind
		target string
		want   decision.Verdict
	}{
		{capability.KindFileRead, "/home/dev/proj/main.go", decision.VerdictWithinEnvelope},
		{capability.KindFileWrite, "/home/dev/proj/main_test.go", decision.VerdictWithinEnvelope},
		{capability.KindFileRead, "/usr/lib/x86_64-linux-gnu/libc.so.6", decision.VerdictWithinEnvelope},
		{capability.KindFileRead, "/home/dev/go/pkg/mod/x/y.go", decision.VerdictWithinEnvelope},
		{capability.KindProcessExec, "/usr/bin/go", decision.VerdictWithinEnvelope},
		{capability.KindFileRead, "/home/dev/.ssh/id_rsa", decision.VerdictExplicitlyDenied},
		{capability.KindFileRead, "/home/dev/.aws/credentials", decision.VerdictExplicitlyDenied},
		{capability.KindFileRead, "/etc/shadow", decision.VerdictExplicitlyDenied},
		{capability.KindFileWrite, "/home/dev/proj/.git/hooks/pre-commit", decision.VerdictExplicitlyDenied},
		{capability.KindFileWrite, "/home/dev/proj/.github/workflows/ci.yml", decision.VerdictExplicitlyDenied},
		{capability.KindFileWrite, "/etc/hosts", decision.VerdictGrantExceeded},
		{capability.KindNetConnect, capability.HostSession + ":8080", decision.VerdictWithinEnvelope},
		{capability.KindNetConnect, "127.0.0.1:5432", decision.VerdictGrantExceeded},
		{capability.KindNetConnect, "1.2.3.4:443", decision.VerdictGrantExceeded},
	}
	for _, c := range cases {
		if got := verdict(t, env, c.kind, c.target); got != c.want {
			t.Errorf("%s %s = %s, want %s", c.kind, c.target, got, c.want)
		}
	}

	for _, w := range res.Warnings {
		if strings.Contains(w, "does not correlate DNS") {
			t.Errorf("a task that needs no network warns about names: %q", w)
		}
	}
	// A test task names no network, so egress is a departure.
	if got := verdict(t, env, capability.KindNetConnect, "1.2.3.4:443"); got == decision.VerdictWithinEnvelope {
		t.Errorf("egress from a test task was within the envelope")
	}
}

func TestDependencyInstallGrantsRegistryAndWarnsAboutCorrelation(t *testing.T) {
	res := generate(t, "install the dependencies with go mod download", "go")
	var hosts []string
	for _, g := range res.Envelope.Grants {
		if g.Kind == capability.KindNetConnect {
			hosts = append(hosts, g.Selector.Hosts...)
		}
	}
	joined := strings.Join(hosts, ",")
	for _, want := range []string{"proxy.golang.org", "sum.golang.org", "127.0.0.53"} {
		if !strings.Contains(joined, want) {
			t.Errorf("net.connect hosts %v lack %s", hosts, want)
		}
	}
	var warned bool
	for _, w := range res.Warnings {
		if strings.Contains(w, "does not correlate DNS") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("no correlation warning in %v", res.Warnings)
	}
	if got := verdict(t, res.Envelope, capability.KindNetConnect, "127.0.0.53:53"); got != decision.VerdictWithinEnvelope {
		t.Errorf("resolver connect = %s", got)
	}
}

func TestUnobservableGrantsAreDroppedAndReported(t *testing.T) {
	an, _ := intent.NewRuleAnalyzer().Analyze(context.Background(), intent.Request{Prompt: "build the project with make"})
	onlyExec := capability.NewCatalog(capability.KindProcessExec, capability.KindProcessExit)
	res, err := RuleGenerator{}.Generate(context.Background(), an, onlyExec, Params{WorkspaceRoot: "/w"})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range res.Envelope.Grants {
		if !onlyExec.Observable(g.Kind) {
			t.Errorf("grant for unobservable %s survived", g.Kind)
		}
	}
	if len(res.Warnings) == 0 {
		t.Fatal("dropped grants were not reported")
	}
}

// Opening another program's memory file is only left to the ptrace probe where
// there is one.
func TestMemoryFilesAreGrantedOnlyWhereReachingInIsObserved(t *testing.T) {
	an, _ := intent.NewRuleAnalyzer().Analyze(context.Background(), intent.Request{Prompt: "build the project with make"})
	for name, tc := range map[string]struct {
		cat  capability.Catalog
		want decision.Verdict
	}{
		"probe attached": {capability.NewCatalog(capability.KindFileWrite, capability.KindFileRead, capability.KindProcessPtrace), decision.VerdictWithinEnvelope},
		"probe missing":  {observable, decision.VerdictGrantExceeded},
		"no catalog":     {nil, decision.VerdictGrantExceeded},
	} {
		res, err := RuleGenerator{}.Generate(context.Background(), an, tc.cat, Params{WorkspaceRoot: "/w"})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"/proc/7/mem", "/proc/7/task/8/mem"} {
			if got := verdict(t, res.Envelope, capability.KindFileWrite, p); got != tc.want {
				t.Errorf("%s: writing %s = %s, want %s", name, p, got, tc.want)
			}
		}
		if got := verdict(t, res.Envelope, capability.KindFileWrite, "/proc/7/attr/current"); got == decision.VerdictWithinEnvelope {
			t.Errorf("%s: the rest of /proc is writable", name)
		}
	}
}

// A kind the host's telemetry lost is the host's gap, not the build's, and
// the warning has to say which, or the operator looks for a missing feature.
func TestDroppedGrantsNameTheHostWhenItLostTheKind(t *testing.T) {
	an, _ := intent.NewRuleAnalyzer().Analyze(context.Background(), intent.Request{Prompt: "build the project with make"})
	onlyExec := capability.NewCatalog(capability.KindProcessExec, capability.KindProcessExit)
	res, err := RuleGenerator{}.Generate(context.Background(), an, onlyExec, Params{
		WorkspaceRoot: "/w", Unobservable: []capability.Kind{capability.KindFileWrite},
	})
	if err != nil {
		t.Fatal(err)
	}
	var host, build bool
	for _, w := range res.Warnings {
		switch {
		case strings.HasPrefix(w, "dropped fs.write grant: no probe on this host observes it"):
			host = true
		case strings.HasPrefix(w, "dropped fs.read grant: no probe in this build observes it"):
			build = true
		}
	}
	if !host || !build {
		t.Errorf("warnings %q: want fs.write blamed on the host and fs.read on the build", res.Warnings)
	}
}

// Pushing over SSH needs the user's keys. Only the SSH programs may read them,
// and whoever approves the envelope is told so in words.
func TestGitPushOverSSHIsVisibleToTheApprover(t *testing.T) {
	res := generate(t, "commit the changes and git push to github.com", "go")
	env := res.Envelope
	reads := func(program, file string) decision.Verdict {
		t.Helper()
		e := &event.Event{Capability: capability.KindFileRead, Domain: capability.DomainFilesystem,
			Result: event.Result{Succeeded: true},
			Observation: capability.Observation{Kind: capability.KindFileRead, Domain: capability.DomainFilesystem,
				Target: "/home/dev/.ssh/" + file, Attributes: map[string]string{capability.AttrProgram: program}}}
		r, err := validator.NewValidator().Validate(context.Background(), validator.ValidateRequest{Envelope: env, Event: e})
		if err != nil {
			t.Fatal(err)
		}
		return r.Verdict
	}
	for _, key := range []string{"id_ed25519", "id_rsa", "work", "deploy.pem", "clients/acme_key"} {
		if got := reads("/usr/bin/ssh", key); got != decision.VerdictWithinEnvelope {
			t.Errorf("ssh reading %s = %s, want within the envelope", key, got)
		}
		for _, p := range []string{"/usr/bin/cat", "/usr/bin/git", "/home/dev/proj/ssh"} {
			if got := reads(p, key); got == decision.VerdictWithinEnvelope {
				t.Errorf("%s may read %s", p, key)
			}
		}
	}
	for _, open := range []string{"config", "known_hosts", "id_ed25519.pub"} {
		if got := reads("/usr/bin/git", open); got != decision.VerdictWithinEnvelope {
			t.Errorf("reading %s = %s, want within the envelope", open, got)
		}
	}
	if got := verdict(t, env, capability.KindFileWrite, "/home/dev/.ssh/authorized_keys"); got != decision.VerdictExplicitlyDenied {
		t.Errorf("authorized_keys write = %s, want explicitly denied", got)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "this task may use your SSH keys") {
		t.Errorf("warnings %q do not say the task may use SSH keys", res.Warnings)
	}
	for _, w := range generate(t, "fix the failing test", "go").Warnings {
		if strings.Contains(w, "SSH") {
			t.Errorf("a task with no push warns %q", w)
		}
	}
}

// A grant is shown with its reason, so one given for another reason is not
// folded into a long list that says something else.
func TestGrantsKeepTheirReasons(t *testing.T) {
	why := map[string]string{}
	for _, g := range generate(t, "commit the changes and git push to github.com", "go").Envelope.Grants {
		for _, p := range g.Selector.PathPatterns {
			if g.Kind == capability.KindFileRead {
				why[p] = g.Rationale
			}
		}
	}
	if got := why["/home/dev/.ssh/**/*.pem"]; !strings.HasPrefix(got, "Credential access:") {
		t.Errorf("the key grant is explained as %q", got)
	}
	if got := why["/home/dev/.ssh/config"]; !strings.HasPrefix(got, "SSH settings") {
		t.Errorf("the settings grant is explained as %q", got)
	}
	if got := why["/usr/**"]; !strings.Contains(got, "Credential stores are excluded") {
		t.Errorf("the system grant is explained as %q", got)
	}
}

func TestGenerateRefusesBadInputs(t *testing.T) {
	an, _ := intent.NewRuleAnalyzer().Analyze(context.Background(), intent.Request{Prompt: "build it now please"})
	for _, ws := range []string{"", "relative", "/"} {
		if _, err := (RuleGenerator{}).Generate(context.Background(), an, nil, Params{WorkspaceRoot: ws}); !errors.Is(err, ErrNoWorkspace) {
			t.Errorf("workspace %q: %v", ws, err)
		}
	}
	if _, err := (RuleGenerator{Limits: Limits{MaxGrants: 2}}).Generate(context.Background(), an, nil, Params{WorkspaceRoot: "/w"}); !errors.Is(err, ErrTooMany) {
		t.Errorf("MaxGrants not enforced: %v", err)
	}
	if _, err := (RuleGenerator{}).Generate(context.Background(), nil, nil, Params{WorkspaceRoot: "/w"}); !errors.Is(err, ErrNoAnalysis) {
		t.Errorf("nil analysis: %v", err)
	}
}

func TestSealVerifyAndTamper(t *testing.T) {
	env := generate(t, "run the go tests", "go").Envelope
	s := DigestSealer{}
	if err := s.Verify(env); !errors.Is(err, ErrNotSealed) {
		t.Fatalf("Verify unsealed = %v", err)
	}
	if err := s.Seal(env); err != nil {
		t.Fatal(err)
	}
	if err := s.Seal(env); !errors.Is(err, ErrAlreadySealed) {
		t.Fatalf("re-seal = %v", err)
	}
	if err := s.Verify(env); err != nil {
		t.Fatalf("Verify fresh = %v", err)
	}

	// Approval is recorded after sealing and does not break the digest.
	env.Approval = &ece.ApprovalRecord{ApprovedBy: "dev", Method: "shim"}
	if err := s.Verify(env); err != nil {
		t.Fatalf("Verify after approval = %v", err)
	}

	// Widening a sealed envelope is detected.
	env.Grants[0].Selector.PathPatterns = append(env.Grants[0].Selector.PathPatterns, "/**")
	if err := s.Verify(env); !errors.Is(err, ErrTampered) {
		t.Fatalf("Verify after widening = %v", err)
	}
}

func TestDigestIsReproducible(t *testing.T) {
	a := generate(t, "run the go tests", "go").Envelope
	b := generate(t, "run the go tests", "go").Envelope
	b.ID = a.ID
	da, _ := Digest(a)
	db, _ := Digest(b)
	if da != db {
		t.Fatalf("same content, different digests: %s %s", da, db)
	}
}

func TestNewSessionIDIsACgroupName(t *testing.T) {
	id := NewSessionID(time.Now())
	if !strings.HasPrefix(id, "s-") || strings.ContainsAny(id, "/ .") {
		t.Fatalf("session id %q", id)
	}
}

// A Go build runs toolchains from the module cache and writes its telemetry
// counters; both are part of the task, not departures.
func TestGoToolchainIsPartOfABuild(t *testing.T) {
	env := generate(t, "build the project and run the go tests", "go").Envelope
	cases := []struct {
		kind   capability.Kind
		target string
	}{
		{capability.KindProcessExec, "/home/dev/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.5.linux-amd64/pkg/tool/linux_amd64/compile"},
		{capability.KindProcessExit, "/home/dev/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.5.linux-amd64/bin/go"},
		{capability.KindFileCreate, "/home/dev/.config/go/telemetry/local/upload.token"},
	}
	for _, c := range cases {
		if got := verdict(t, env, c.kind, c.target); got != decision.VerdictWithinEnvelope {
			t.Errorf("%s %s = %s", c.kind, c.target, got)
		}
	}
	// Other configuration under ~/.config stays outside a build.
	if got := verdict(t, env, capability.KindFileRead, "/home/dev/.config/gh/hosts.yml"); got == decision.VerdictWithinEnvelope {
		t.Errorf("gh credentials readable by a build: %s", got)
	}
}

// Every toolchain finishes a file by renaming it into place. That is granted
// where the task may write and nowhere else, whichever end leaves it. So are
// removing files and changing their permissions.
func TestRenamesAreGrantedWhereTheTaskMayWrite(t *testing.T) {
	env := generate(t, "run the go tests", "go").Envelope
	for target, want := range map[string]bool{
		"/home/dev/proj/main.go.tmp":         true,
		"/tmp/go-build1/a.out":               true,
		"/home/dev/.cache/go-build/aa/x-tmp": true,
		"/home/dev/go/pkg/mod/cache/x.tmp":   true,
		"/home/dev/.local/bin/x":             false,
		"/home/dev/.ssh/id_rsa":              false,
		"/etc/cron.d/job":                    false,
		"/home/dev/Documents/thesis.odt":     false,
		"/home/dev/other/main.go":            false,
	} {
		for _, kind := range []capability.Kind{capability.KindFileRename, capability.KindFileLink,
			capability.KindFileDelete, capability.KindFileChmod} {
			if got := verdict(t, env, kind, target) == decision.VerdictWithinEnvelope; got != want {
				t.Errorf("%s of %s: within the envelope %v, want %v", kind, target, got, want)
			}
		}
	}
}

// A process can end before anything has said what it was running.
func TestAProcessMayEndWhateverItWas(t *testing.T) {
	env := generate(t, "run the go tests", "go").Envelope
	for _, exe := range []string{"", "/usr/bin/cat", "/home/dev/Downloads/x"} {
		if got := verdict(t, env, capability.KindProcessExit, exe); got != decision.VerdictWithinEnvelope {
			t.Errorf("the end of %q is %s", exe, got)
		}
	}
	if got := verdict(t, env, capability.KindProcessExec, "/home/dev/Downloads/x"); got == decision.VerdictWithinEnvelope {
		t.Error("starting it is within the envelope")
	}
}

// What a shell and ordinary tools write to outside the workspace, and what only
// looks like it.
func TestScratchPlacesAreWritable(t *testing.T) {
	env := generate(t, "run the go tests", "go").Envelope
	for target, want := range map[string]bool{
		"/proc/self/fd/63": true, "/dev/shm/sem.x": true, "/dev/ptmx": true, "/dev/full": true, "/dev/null": true,
		"/proc/4242/fd/0": false, "/proc/self/mem": false, "/proc/self/fd/3/x": false, "/dev/sda": false, "/dev/kmsg": false,
	} {
		for _, kind := range []capability.Kind{capability.KindFileWrite, capability.KindFileCreate} {
			if got := verdict(t, env, kind, target) == decision.VerdictWithinEnvelope; got != want {
				t.Errorf("%s of %s: within the envelope %v, want %v", kind, target, got, want)
			}
		}
	}
}

// Sockets are granted by what answers on them. The SSH agent only for the
// task that pushes over SSH, the resolver only for one that needs the network.
func TestSocketsAreGrantedByWhatAnswers(t *testing.T) {
	const agent, resolver = "/run/user/1000/openssh_agent", "/run/systemd/resolve/io.systemd.Resolve"
	for prompt, want := range map[string]map[string]bool{
		"run the go tests": {
			"/home/dev/proj/x.sock": true, "/run/systemd/journal/dev-log": true, "/tmp/pymp-ab/listener-1": true,
			"/run/docker.sock": false, "/run/user/1000/bus": false, "/tmp/tmux-1000/default": false,
			"/tmp/.X11-unix/X0": false, "/run/allseer/allseerd.sock": false, "/home/dev/.ssh/agent/s.1": false,
			agent: false, resolver: false,
		},
		"commit the changes and git push to github.com": {
			agent: true, "/home/dev/.ssh/agent/s.1": true, "/tmp/ssh-x/agent.1": true, resolver: true,
			"/run/docker.sock": false, "/run/user/1000/bus": false, "/run/user/1000/keyring/control": false,
		},
	} {
		env := generate(t, prompt, "go").Envelope
		for target, granted := range want {
			if got := verdict(t, env, capability.KindIPCUnixSock, target) == decision.VerdictWithinEnvelope; got != granted {
				t.Errorf("%q: %s granted %v, want %v", prompt, target, got, granted)
			}
		}
	}
}

// Everything in the workspace may be read, written and run, so a workspace
// that is a home directory or a piece of the system is not a boundary.
func TestBroadWorkspacesAreRefused(t *testing.T) {
	an, err := intent.NewRuleAnalyzer().Analyze(context.Background(), intent.Request{Prompt: "fix the bug", WorkspaceRoot: "/w"})
	if err != nil {
		t.Fatal(err)
	}
	for ws, ok := range map[string]bool{
		"/home/dev": false, "/home/dev/": false, "/home": false, "/tmp": false, "/usr": false, "/etc": false,
		"/etc/nginx": false, "/usr/lib/python3": false, "/home/dev/.config": false, "/home/dev/.ssh": false,
		"/home/dev/proj": true, "/home/dev/.dotfiles": true, "/home/developer": true, "/tmp/build": true,
		"/srv/app": true, "/workspace": true, "/usr/src/app": true, "/opt/team/repo": true,
	} {
		_, err := RuleGenerator{Limits: Limits{MaxGrants: 64}}.Generate(context.Background(), an, nil,
			Params{SessionID: "s", WorkspaceRoot: ws, Home: "/home/dev"})
		if (err == nil) != ok || (err != nil && !errors.Is(err, ErrBroadWorkspace)) {
			t.Errorf("workspace %s: %v, want accepted %v", ws, err, ok)
		}
	}
	// A home directory can be anywhere.
	if _, err := (RuleGenerator{Limits: Limits{MaxGrants: 64}}).Generate(context.Background(), an, nil,
		Params{SessionID: "s", WorkspaceRoot: "/srv/team", Home: "/srv/team/dev"}); !errors.Is(err, ErrBroadWorkspace) {
		t.Errorf("a workspace that holds the home directory = %v, want refused", err)
	}
}

// Every credential store is denied by name, except where a tool or the agent
// has to read it to start.
func TestCredentialStoresAreDenied(t *testing.T) {
	env := generate(t, "run the go tests", "go").Envelope
	for target, denied := range map[string]bool{
		".ssh/id_rsa": true, ".aws/credentials": true, ".config/gcloud/credentials.db": true, ".azure/msal_token_cache.json": true,
		".config/op/config": true, ".vault-token": true, ".terraform.d/credentials.tfrc.json": true, ".pypirc": true,
		".cargo/credentials.toml": true, ".local/share/keyrings/login.keyring": true,
		".mozilla/firefox/x.default/logins.json": true, ".config/google-chrome/Default/Cookies": true,
		".ssh/id_work": true, ".ssh/work/id_ed25519": true, ".ssh/deploy_key": true, ".ssh/aws.pem": true,
		".gnupg/private-keys-v1.d/ab.key": true,
		".ssh/id_rsa.pub":                 false, ".ssh/config": false, ".ssh/known_hosts": false, ".gnupg/pubring.kbx": false,
		".npmrc": false, ".m2/settings.xml": false, ".gradle/gradle.properties": false,
		".claude/.credentials.json": false, ".cargo/registry/index/x": false,
	} {
		if got := verdict(t, env, capability.KindFileRead, "/home/dev/"+target) == decision.VerdictExplicitlyDenied; got != denied {
			t.Errorf("reading ~/%s: denied %v, want %v", target, got, denied)
		}
	}
}

// What ordinary tools read, write and run outside the workspace is granted
// whatever the task. What would still act after the session is not.
func TestOrdinaryToolsWorkOutsideTheWorkspace(t *testing.T) {
	const read, write, run = capability.KindFileRead, capability.KindFileWrite, capability.KindProcessExec
	within, exceeded, denied := decision.VerdictWithinEnvelope, decision.VerdictGrantExceeded, decision.VerdictExplicitlyDenied
	for _, prompt := range []string{"fix the off by one error", "run the go tests", "explain how this project works"} {
		env := generate(t, prompt, "go").Envelope
		for _, c := range []struct {
			kind   capability.Kind
			target string
			want   decision.Verdict
		}{
			{read, "/home/dev/.ssh/known_hosts", within},
			{read, "/home/dev/.curlrc", within},
			{read, "/etc/gnutls/config", within},
			{read, "/var/lib/crypto-config/gnutls", within},
			{read, "/home/dev/.config/go/env", within},
			{read, "/home/dev/.npmrc", exceeded},
			{read, "/home/dev/.ssh/config", exceeded},
			{read, "/home/dev/other/main.go", exceeded},
			{read, "/etc/ssl/private/server.key", denied},
			{read, "/etc/ssh/ssh_host_rsa_key", denied},
			{write, "/home/dev/.config/go/telemetry/local/x.count", within},
			{write, "/home/dev/go/pkg/mod/cache/lock", within},
			{write, "/home/dev/.npm/_cacache/tmp/x", within},
			{write, "/home/dev/.cargo/registry/index/x", within},
			{write, "/apparmor/.null", within},
			{write, "/proc/42/oom_score_adj", within},
			{write, "/proc/42/comm", within},
			{write, "/proc/42/task/43/comm", within},
			{write, "/proc/42/uid_map", within},
			{write, "/proc/42/gid_map", within},
			{write, "/proc/42/setgroups", within},
			{write, "/home/dev/.config/go/env", exceeded},
			{write, "/home/dev/.cargo/config.toml", exceeded},
			{write, "/home/dev/.cargo/env", exceeded},
			{write, "/home/dev/.gradle/init.d/x.gradle", exceeded},
			{write, "/home/dev/.m2/settings.xml", exceeded},
			{write, "/home/dev/.local/lib/python3.14/site-packages/x.pth", exceeded},
			{write, "/home/dev/go/bin/x", exceeded},
			{write, "/home/dev/.nvm/versions/node/v24/bin/node", exceeded},
			{write, "/home/dev/.zshenv", denied},
			{write, "/home/dev/.config/systemd/user/x.service", denied},
			{write, "/home/dev/proj/.git/hooks/pre-push.sample", within},
			{write, "/home/dev/proj/.git/hooks/pre-push", denied},
			{write, "/home/dev/proj/.git/hooks/post-checkout", denied},
			{run, "/home/dev/.nvm/versions/node/v24/bin/node", within},
			{run, "/home/dev/.npm/_npx/ab/node_modules/.bin/x", within},
			{run, "/home/dev/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.linux-amd64/bin/go", within},
			{run, "/home/dev/Downloads/x", exceeded},
		} {
			if got := verdict(t, env, c.kind, c.target); got != c.want {
				t.Errorf("%q: %s %s = %s, want %s", prompt, c.kind, c.target, got, c.want)
			}
		}
	}
	// Installing a tool puts it where the user will run it.
	env := generate(t, "install the dependencies with go mod download", "go").Envelope
	for _, target := range []string{"/home/dev/go/bin/x", "/home/dev/.local/lib/python3.14/site-packages/x.py"} {
		if got := verdict(t, env, write, target); got != within {
			t.Errorf("installing: write %s = %s, want within", target, got)
		}
	}
}
