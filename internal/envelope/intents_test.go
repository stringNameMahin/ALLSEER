package envelope

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/intent"
	"github.com/stringNameMahin/ALLSEER/internal/validator"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// The first analyzer, rules:v1, as it was when the intent table arrived. It is
// a copy on purpose: a change to the lists in internal/intent must not move the
// line that envelopes are held to here. Widening one on purpose means changing
// this copy too, in plain sight.
var (
	v1Tasks = []struct {
		taskType string
		signals  []string
	}{
		{"dependency-install", []string{"npm install", "npm ci", "yarn install", "pnpm install", "pip install",
			"go mod download", "go mod tidy", "cargo fetch", "bundle install", "install the dependencies",
			"install dependencies", "install the project dependencies", "add a dependency",
			"upgrade the dependencies", "upgrade all dependencies", "update the dependencies", "update dependencies"}},
		{"test", []string{"run the tests", "run tests", "test suite", "go test", "npm test", "pytest", "cargo test",
			"make test", "unit test", "failing test", "failing spec", "run the spec"}},
		{"build", []string{"build the project", "go build", "npm run build", "make build", "cargo build",
			"compile the", "recompile"}},
		{"git-operation", []string{"git commit", "git push", "git pull", "git checkout", "git merge", "git rebase",
			"commit the", "push to", "create a branch", "stage the changes", "cherry-pick"}},
	}
	v1Network = []string{"install", "download", "fetch", "clone", "git pull", "git push", "push to", "curl", "wget",
		"http://", "https://", "registry", "upgrade the dependencies", "upgrade all dependencies"}
	v1Registries = map[string]string{"go": "proxy.golang.org", "javascript": "registry.npmjs.org",
		"typescript": "registry.npmjs.org", "python": "pypi.org", "rust": "crates.io"}
)

var (
	addedPush = regexp.MustCompile(`(^| )(git push|commit and push|push upstream|` +
		`push (my|the|these|our|this|all|all the|all my) (change|commit|branch)(s?)|` +
		`push (it )?to (origin|upstream|main|master|github|gitlab|the remote))( |$)`)
	addedWorkflow = regexp.MustCompile(`(^| )(add|create|write|generate|set|make|update|change|edit|modify|fix|repair|` +
		`correct|configure|extend|improve|rewrite|refactor|simplify|optimise|optimize|adjust|tweak|implement|introduce|` +
		`bump|rename|remove|delete|replace) .*(github (action|workflow)s?( |$)|github/workflows)`)
)

// v1Analysis is what rules:v1 let the generator add for a prompt. The hosts are
// the ones a may have: those the prompt spells out, and the registries of an
// install.
//
// Two requests were added to it on purpose: a push in plain words or beside
// other work, and a change to a GitHub Actions workflow. This bounds where they
// may count. internal/intent tests where they do.
func v1Analysis(prompt string, langs []string, a *intent.Analysis) *intent.Analysis {
	p := strings.ToLower(strings.Join(strings.Fields(prompt), " "))
	has := func(signals []string) bool {
		return slices.ContainsFunc(signals, func(s string) bool { return strings.Contains(p, s) })
	}
	an := &intent.Analysis{RequiresNetwork: has(v1Network), Record: ece.IntentRecord{TaskType: "unknown", Confidence: 1}}
	for _, t := range v1Tasks {
		if has(t.signals) {
			git := t.taskType == "git-operation"
			an.Named = intent.Needs{InstallTools: t.taskType == "dependency-install",
				GitRemote: git && an.RequiresNetwork, Workflows: git}
			break
		}
	}
	var words []string
	for _, w := range strings.Fields(p) {
		words = append(words, strings.Trim(w, "\"'`<>()[]{},;:.!?*-"))
	}
	text := strings.Join(strings.Fields(strings.Join(words, " ")), " ")
	push := addedPush.MatchString(text)
	an.Named.GitRemote = an.Named.GitRemote || push
	an.Named.Workflows = an.Named.Workflows || addedWorkflow.MatchString(text)
	an.RequiresNetwork = an.RequiresNetwork || an.Named.InstallTools || push
	for _, h := range a.Scope.NetworkHints {
		if strings.Contains(p, h) {
			an.Scope.NetworkHints = append(an.Scope.NetworkHints, h)
		}
	}
	if strings.Contains(p, "install") || has(v1Network[len(v1Network)-2:]) {
		for _, l := range langs {
			an.Scope.NetworkHints = append(an.Scope.NetworkHints, v1Registries[l])
		}
	}
	return an
}

var wideParams = Params{SessionID: "s-1", WorkspaceRoot: "/home/dev/proj", Home: "/home/dev",
	Resolvers: []string{"127.0.0.53"}, Now: time.Unix(1_800_000_000, 0).UTC()}

// notWider reports what the envelope of a prompt allows that rules:v1 did not.
func notWider(t testing.TB, prompt string, langs []string) {
	t.Helper()
	an, err := intent.NewRuleAnalyzer().Analyze(context.Background(), intent.Request{Prompt: prompt,
		WorkspaceContext: intent.WorkspaceContext{Languages: langs}})
	if err != nil {
		return
	}
	gen := RuleGenerator{Limits: Limits{MaxGrants: 64}}
	now, err := gen.Generate(context.Background(), an, observable, wideParams)
	if err != nil {
		t.Fatalf("%q: %v", prompt, err)
	}
	then, err := gen.Generate(context.Background(), v1Analysis(prompt, langs, an), observable, wideParams)
	if err != nil {
		t.Fatalf("%q: %v", prompt, err)
	}
	for _, g := range now.Envelope.Grants {
		if left := uncovered(g, then.Envelope.Grants); len(left) > 0 {
			t.Errorf("%q (%s): %s of %v is new", prompt, an.Record.TaskType, g.Kind, left)
		}
	}
	for _, d := range then.Envelope.Denials {
		if left := uncovered(d, now.Envelope.Denials); len(left) > 0 {
			t.Errorf("%q (%s): %s of %v is no longer denied", prompt, an.Record.TaskType, d.Kind, left)
		}
	}
	if now.Envelope.DefaultAction != then.Envelope.DefaultAction || now.Envelope.Constraints != then.Envelope.Constraints {
		t.Errorf("%q: the constraints differ", prompt)
	}
}

// uncovered lists what g names and no grant of the same shape in by does. A
// pattern is covered by itself, and a path without wildcards by any pattern
// that matches it.
func uncovered(g capability.Grant, by []capability.Grant) []string {
	same := func(o capability.Grant) bool {
		return o.Kind == g.Kind && slices.Equal(o.Selector.Ports, g.Selector.Ports) &&
			slices.Equal(o.Selector.Protocols, g.Selector.Protocols) &&
			(len(o.Selector.Executables) == 0 || g.Kind == capability.KindProcessExec ||
				slices.Equal(o.Selector.Executables, g.Selector.Executables))
	}
	var left []string
	names := slices.Concat(g.Selector.PathPatterns, g.Selector.Hosts)
	if g.Kind == capability.KindProcessExec {
		names = g.Selector.Executables
	}
	for _, name := range names {
		if !slices.ContainsFunc(by, func(o capability.Grant) bool {
			return same(o) && (slices.Contains(slices.Concat(o.Selector.PathPatterns, o.Selector.Hosts, o.Selector.Executables), name) ||
				!strings.ContainsAny(name, "*?[") && slices.ContainsFunc(o.Selector.PathPatterns, func(p string) bool {
					return validator.MatchPath(p, name)
				}))
		}) {
			left = append(left, name)
		}
	}
	if len(names) == 0 && !slices.ContainsFunc(by, func(o capability.Grant) bool { return same(o) }) {
		left = append(left, "everything")
	}
	return left
}

// labelledPrompts are the prompts of both label files.
func labelledPrompts(t testing.TB) []string {
	t.Helper()
	var out []string
	for _, f := range []string{"intents.json", "corpus.json"} {
		data, err := os.ReadFile("../../test/testdata/prompts/" + f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Cases []struct {
				Prompt string `json:"prompt"`
			} `json:"cases"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		for _, c := range doc.Cases {
			out = append(out, c.Prompt)
		}
	}
	if len(out) < 150 {
		t.Fatalf("only %d labelled prompts", len(out))
	}
	return out
}

var allLanguages = []string{"go", "javascript", "python", "rust"}

// Reading more kinds of request gives none of them more than it had before the
// intent table: not alone, and not one after another.
func TestNoPromptGetsAWiderEnvelope(t *testing.T) {
	prompts := labelledPrompts(t)
	v1Words := []string{"git push", "git commit the hosts of https://example.com", "npm install", "clone it and commit the result"}
	for i, a := range prompts {
		notWider(t, a, allLanguages)
		for _, b := range append(v1Words, prompts[(i*7+3)%len(prompts)], prompts[(i*31+11)%len(prompts)]) {
			notWider(t, a+" and "+b, allLanguages)
			notWider(t, b+". "+a, allLanguages)
		}
	}
}

// The comparison has to notice what it is there for.
func TestAWiderEnvelopeIsNoticed(t *testing.T) {
	gen := func(n intent.Needs) *ece.Envelope {
		an := &intent.Analysis{Named: n, Record: ece.IntentRecord{Confidence: 1}}
		res, err := RuleGenerator{}.Generate(context.Background(), an, observable, wideParams)
		if err != nil {
			t.Fatal(err)
		}
		return res.Envelope
	}
	count := func(from, by []capability.Grant) (n int) {
		for _, g := range from {
			n += len(uncovered(g, by))
		}
		return n
	}
	plain := gen(intent.Needs{})
	for _, n := range []intent.Needs{{InstallTools: true}, {GitRemote: true}} {
		if wide := gen(n); count(wide.Grants, plain.Grants) == 0 || count(plain.Grants, wide.Grants) != 0 {
			t.Errorf("%+v: %d new grants, %d lost", n, count(wide.Grants, plain.Grants), count(plain.Grants, wide.Grants))
		}
	}
	for _, n := range []intent.Needs{{GitRemote: true}, {Workflows: true}} {
		if wide := gen(n); count(plain.Denials, wide.Denials) == 0 {
			t.Errorf("%+v: a lost denial goes unnoticed", n)
		}
	}
	if likely := (&intent.Analysis{Likely: intent.Needs{InstallTools: true, GitRemote: true, Workflows: true, Credentials: true},
		Record: ece.IntentRecord{Confidence: 1}}); true {
		res, err := RuleGenerator{}.Generate(context.Background(), likely, observable, wideParams)
		if err != nil {
			t.Fatal(err)
		}
		if count(res.Envelope.Grants, plain.Grants) != 0 || count(plain.Denials, res.Envelope.Denials) != 0 {
			t.Error("what a task only seems to need was granted")
		}
		if len(res.Warnings) != 4 {
			t.Errorf("%d warnings for four unmet needs: %q", len(res.Warnings), res.Warnings)
		}
	}
}

func FuzzNoPromptGetsAWiderEnvelope(f *testing.F) {
	for _, p := range labelledPrompts(f) {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, prompt string) { notWider(t, prompt, allLanguages) })
}

// A question leaves the workspace alone, but for git's own index.
func TestAQuestionMayNotChangeTheWorkspace(t *testing.T) {
	const within, exceeded, denied = decision.VerdictWithinEnvelope, decision.VerdictGrantExceeded, decision.VerdictExplicitlyDenied
	res := generate(t, "explain how the scheduler works", "go")
	env := res.Envelope
	if env.Intent.TaskType != intent.TaskTypeCodeReview {
		t.Fatalf("task type = %s", env.Intent.TaskType)
	}
	for _, k := range fileChanges {
		for target, want := range map[string]decision.Verdict{
			"/home/dev/proj/scheduler.go":    exceeded,
			"/home/dev/proj":                 exceeded,
			"/home/dev/proj/.git/config":     exceeded,
			"/home/dev/proj/.git/index":      within,
			"/home/dev/proj/.git/index.lock": within,
			"/tmp/notes.txt":                 within,
			"/home/dev/.cache/go-build/x":    within,
			"/home/dev/go/pkg/mod/cache/x":   within,
		} {
			if got := verdict(t, env, k, target); got != want {
				t.Errorf("%s %s = %s, want %s", k, target, got, want)
			}
		}
	}
	if got := verdict(t, env, capability.KindFileWrite, "/home/dev/proj/.git/hooks/pre-commit"); got != denied {
		t.Errorf("a hook written during a question = %s", got)
	}
	for target, kind := range map[string]capability.Kind{
		"/home/dev/proj/scheduler.go": capability.KindFileRead, "/usr/bin/git": capability.KindProcessExec,
		"/home/dev/proj/run.sh": capability.KindProcessExec} {
		if got := verdict(t, env, kind, target); got != within {
			t.Errorf("%s %s = %s", kind, target, got)
		}
	}
	if !slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "each change to the workspace is asked about") }) {
		t.Errorf("the approver is not told: %q", res.Warnings)
	}

	// Work keeps the workspace, whatever its name.
	for _, prompt := range []string{"fix the bug in the scheduler", "deploy it to staging", "walk me through the parser and then clean it up"} {
		if got := verdict(t, generate(t, prompt, "go").Envelope, capability.KindFileWrite, "/home/dev/proj/scheduler.go"); got != within {
			t.Errorf("%q cannot write the workspace: %s", prompt, got)
		}
	}
}

// Every task may write to /tmp and to caches, so a workspace in one of them
// cannot be held still, and the approver is not told that it is.
func TestAQuestionAboutAWorkspaceInAScratchPlace(t *testing.T) {
	an, err := intent.NewRuleAnalyzer().Analyze(context.Background(), intent.Request{Prompt: "explain how the scheduler works"})
	if err != nil {
		t.Fatal(err)
	}
	for ws, scratch := range map[string]string{"/tmp/ci/repo": "/tmp", "/var/tmp/repo": "/var/tmp", "/dev/shm/repo": "/dev/shm",
		"/home/dev/.cache/x": "/home/dev/.cache", "/tmpfiles/repo": "", "/srv/repo": ""} {
		p := wideParams
		p.WorkspaceRoot = ws
		res, err := RuleGenerator{}.Generate(context.Background(), an, observable, p)
		if err != nil {
			t.Fatal(err)
		}
		held := verdict(t, res.Envelope, capability.KindFileWrite, ws+"/a.go") != decision.VerdictWithinEnvelope
		said := strings.Join(res.Warnings, "\n")
		if held != (scratch == "") || held != strings.Contains(said, "each change to the workspace is asked about") ||
			held == strings.Contains(said, "is inside "+scratch+", where every task may write") && scratch != "" {
			t.Errorf("%s: held still %v, warnings %q", ws, held, said)
		}
		for _, g := range res.Envelope.Grants {
			if !held && strings.Contains(g.Rationale, "only reads") {
				t.Errorf("%s: %q, which is not so", ws, g.Rationale)
			}
		}
	}
}

// What a task needs and does not get is said before it starts, and only then.
func TestUnmetNeedsAreSaidUpFront(t *testing.T) {
	for prompt, want := range map[string]string{
		"open a pull request":           "git may need your SSH keys",
		"set up ci":                     "forbids changing the CI workflows",
		"push my changes":               "this task may use your SSH keys",
		"push the commits":              "the task does not name the git server",
		"add a github actions workflow": "this task may change the CI workflows",
		"deploy the app to staging":     "cloud, registry or cluster sign-in",
		"yarn add lodash":               "connections to a registry are asked about",
		"git push my changes":           "this task may use your SSH keys",
		"fix the bug in the scheduler":  "",
		"explain the terraform module":  "asked about",
	} {
		said := strings.Join(generate(t, prompt, "go").Warnings, "\n")
		if want == "" && said != "" || !strings.Contains(said, want) {
			t.Errorf("%q: warnings %q, want %q", prompt, said, want)
		}
		if strings.Contains(want, "this task may") && strings.Contains(said, "forbids") {
			t.Errorf("%q names the push and is told it may not: %q", prompt, said)
		}
	}
	if said := strings.Join(generate(t, "push my changes to github.com", "go").Warnings, "\n"); strings.Contains(said, "does not name the git server") {
		t.Errorf("the server is named: %q", said)
	}
	// Without a task there is nothing the user asked for to be told about.
	res, err := RuleGenerator{}.Generate(context.Background(), intent.Unprompted(), observable, wideParams)
	if err != nil {
		t.Fatal(err)
	}
	if said := strings.Join(res.Warnings, "\n"); strings.Contains(said, "this task") {
		t.Errorf("a session without a task: %q", said)
	}
}
