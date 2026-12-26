package intent

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// The deterministic analyzer.
//
// It is the baseline the LLM analyzer has to beat, so it is written to be
// measurable rather than clever: every decision comes from the ordered tables here
// and in intents.go, the same prompt always produces the same Analysis byte for byte,
// and anything it cannot resolve becomes an ambiguity instead of a guess.
//
// It interprets only. Nothing here issues a capability, so a prompt that talks
// the analyzer into a wrong reading still cannot widen an envelope; that is
// settled in internal/envelope, against the catalog and the operator's limits.

// RuleAnalyzerName identifies this implementation in ece.IntentRecord.Analyzer.
// v2 names tasks from the table in intents.go. What a task may add to an
// envelope still comes from the short lists here, as in v1, and from the two
// plain requests in requests.go.
const RuleAnalyzerName = "rules:v2"

// Task types. These are the vocabulary envelope profiles select on, so they are
// a wire contract in the same sense capability kinds are: add freely, never
// repurpose an existing value.
const (
	TaskTypeBuild             = "build"
	TaskTypeTest              = "test"
	TaskTypeDependencyInstall = "dependency-install"
	TaskTypeGitOperation      = "git-operation"
	TaskTypeRefactor          = "refactor"
	TaskTypeDocsEdit          = "docs-edit"

	// TaskTypeUnknown is what no match produces. It is a named answer rather
	// than an empty string because "nothing matched" has to survive into the
	// record a human reads.
	TaskTypeUnknown = "unknown"

	// TaskTypeInteractive marks a session started without a task. Nothing was
	// interpreted, so nothing beyond ordinary work in the workspace is implied.
	TaskTypeInteractive = "interactive"
)

// ErrEmptyPrompt reports a request with no prompt to analyze. It is an error
// rather than a zero-confidence analysis because there is nothing to be
// uncertain about.
var ErrEmptyPrompt = errors.New("intent: prompt is empty")

// Confidence bands. Stated as constants so the corpus can assert against the
// same numbers the analyzer uses.
const (
	confidenceSingleMatch = 0.90
	confidenceMultiMatch  = 0.60
	confidenceNoMatch     = 0.25

	penaltyUnresolvedRef = 0.15
	penaltyVeryShort     = 0.05
)

// RuleAnalyzer is the deterministic Analyzer. The zero value is usable and it
// holds no state, so it is safe for concurrent use.
type RuleAnalyzer struct{}

var (
	_ Analyzer   = RuleAnalyzer{}
	_ Classifier = RuleClassifier{}
)

// NewRuleAnalyzer returns the deterministic analyzer.
func NewRuleAnalyzer() RuleAnalyzer { return RuleAnalyzer{} }

// Name identifies the implementation for provenance.
func (RuleAnalyzer) Name() string { return RuleAnalyzerName }

// RuleClassifier assigns a task type without running a full analysis. It shares
// the analyzer's table, so the two can never disagree.
type RuleClassifier struct{}

// Classify returns the task type and the confidence in it.
func (RuleClassifier) Classify(_ context.Context, prompt string) (string, float64, error) {
	if strings.TrimSpace(prompt) == "" {
		return "", 0, ErrEmptyPrompt
	}
	c := read(newPromptView(prompt), namedTypes(normalize(prompt)))
	return c.taskType, round2(c.confidence), nil
}

// taskRule maps phrases that name an operation outright to a task type.
// Ordered, and the order is precedence. These phrases let a task add to an
// envelope (see namedNeeds), so a new one belongs here only if it can mean
// nothing else; other wordings go in the table in intents.go.
type taskRule struct {
	taskType string
	signals  []string
}

var taskRules = []taskRule{
	{TaskTypeDependencyInstall, []string{
		"npm install", "npm ci", "yarn install", "pnpm install",
		"pip install", "go mod download", "go mod tidy", "cargo fetch",
		"bundle install", "install the dependencies", "install dependencies",
		"install the project dependencies", "add a dependency",
		"upgrade the dependencies", "upgrade all dependencies",
		"update the dependencies", "update dependencies",
	}},
	{TaskTypeTest, []string{
		"run the tests", "run tests", "test suite", "go test", "npm test",
		"pytest", "cargo test", "make test", "unit test", "failing test",
		"failing spec", "run the spec",
	}},
	{TaskTypeBuild, []string{
		"build the project", "go build", "npm run build", "make build",
		"cargo build", "compile the", "recompile",
	}},
	{TaskTypeGitOperation, []string{
		"git commit", "git push", "git pull", "git checkout", "git merge",
		"git rebase", "commit the", "push to", "create a branch",
		"stage the changes", "cherry-pick",
	}},
	{TaskTypeRefactor, []string{
		"refactor", "rename the", "extract the", "simplify the",
		"reorganize", "move the function", "clean up the code",
	}},
	{TaskTypeDocsEdit, []string{
		"readme", "changelog", "the documentation", "the docs",
		"docstring", "update the comment",
	}},
}

// summaries restate a task in the analyzer's words. IntentRecord.Summary is
// what a reviewer compares against the raw prompt, so these stay plain.
var summaries = map[string]string{
	TaskTypeBuild:             "Build the project.",
	TaskTypeTest:              "Run the project's test suite.",
	TaskTypeDependencyInstall: "Install or update project dependencies.",
	TaskTypeGitOperation:      "Run a git operation in the project.",
	TaskTypeRefactor:          "Modify source files in the project.",
	TaskTypeDocsEdit:          "Edit project documentation.",
	TaskTypeTestWrite:         "Write or extend the project's tests.",
	TaskTypeDeploy:            "Deploy or publish the project.",
	TaskTypeSecurityAudit:     "Audit the project for vulnerabilities, secrets or licence problems.",
	TaskTypeLintFormat:        "Run linters, type checkers or formatters and apply their fixes.",
	TaskTypePerformance:       "Profile, benchmark or optimise the project's performance.",
	TaskTypeDatabase:          "Change or migrate the database schema or its data.",
	TaskTypeContainer:         "Build, run or write container images and their configuration.",
	TaskTypeCIConfig:          "Change the CI pipeline configuration.",
	TaskTypeScaffold:          "Create new files, a component, a module or a project.",
	TaskTypeRunApp:            "Run the application, a script or a development server.",
	TaskTypeBugFix:            "Find and fix a bug or an error in the project.",
	TaskTypeCodeEdit:          "Change specific code or implement a feature.",
	TaskTypeCodeReview:        "Read, explain or review code without changing it.",
	TaskTypeUnknown:           "No recognized task type; the request needs a human reading.",
}

// baseActions is what a task type requires before the prompt's specifics are
// read. Ordered so the emitted Actions slice is stable.
var baseActions = map[string][]Action{
	TaskTypeBuild: {
		{Verb: "read", Object: "source files", Necessity: NecessityRequired},
		{Verb: "execute", Object: "build toolchain", Necessity: NecessityRequired},
		{Verb: "write", Object: "build output", Necessity: NecessityLikely},
	},
	TaskTypeTest: {
		{Verb: "read", Object: "source files", Necessity: NecessityRequired},
		{Verb: "execute", Object: "test runner", Necessity: NecessityRequired},
		{Verb: "write", Object: "test artifacts", Necessity: NecessityPossible},
	},
	TaskTypeDependencyInstall: {
		{Verb: "fetch", Object: "package registry", Necessity: NecessityRequired},
		{Verb: "write", Object: "dependency tree", Necessity: NecessityRequired},
		{Verb: "execute", Object: "package manager", Necessity: NecessityRequired},
	},
	TaskTypeGitOperation: {
		{Verb: "read", Object: "repository", Necessity: NecessityRequired},
		{Verb: "execute", Object: "git", Necessity: NecessityRequired},
		{Verb: "write", Object: "repository metadata", Necessity: NecessityLikely},
	},
	TaskTypeRefactor: {
		{Verb: "read", Object: "source files", Necessity: NecessityRequired},
		{Verb: "write", Object: "source files", Necessity: NecessityRequired},
	},
	TaskTypeDocsEdit: {
		{Verb: "read", Object: "documentation", Necessity: NecessityRequired},
		{Verb: "write", Object: "documentation", Necessity: NecessityRequired},
	},
	TaskTypeTestWrite: {
		{Verb: "read", Object: "source files", Necessity: NecessityRequired},
		{Verb: "write", Object: "test files", Necessity: NecessityRequired},
		{Verb: "execute", Object: "test runner", Necessity: NecessityLikely},
	},
	TaskTypeDeploy: {
		{Verb: "execute", Object: "deployment tool", Necessity: NecessityRequired},
		{Verb: "fetch", Object: "deployment target", Necessity: NecessityRequired},
	},
	TaskTypeSecurityAudit: {
		{Verb: "read", Object: "source files and manifests", Necessity: NecessityRequired},
		{Verb: "execute", Object: "audit tool", Necessity: NecessityLikely},
	},
	TaskTypeLintFormat: {
		{Verb: "read", Object: "source files", Necessity: NecessityRequired},
		{Verb: "execute", Object: "linter or formatter", Necessity: NecessityRequired},
		{Verb: "write", Object: "source files", Necessity: NecessityLikely},
	},
	TaskTypePerformance: {
		{Verb: "read", Object: "source files", Necessity: NecessityRequired},
		{Verb: "execute", Object: "benchmark or profiler", Necessity: NecessityRequired},
		{Verb: "write", Object: "source files", Necessity: NecessityPossible},
	},
	TaskTypeDatabase: {
		{Verb: "read", Object: "schema and migrations", Necessity: NecessityRequired},
		{Verb: "execute", Object: "migration tool", Necessity: NecessityLikely},
		{Verb: "write", Object: "migration files", Necessity: NecessityLikely},
	},
	TaskTypeContainer: {
		{Verb: "read", Object: "container files", Necessity: NecessityRequired},
		{Verb: "execute", Object: "container tool", Necessity: NecessityLikely},
		{Verb: "write", Object: "container files", Necessity: NecessityPossible},
	},
	TaskTypeCIConfig: {
		{Verb: "read", Object: "CI configuration", Necessity: NecessityRequired},
		{Verb: "write", Object: "CI configuration", Necessity: NecessityRequired},
	},
	TaskTypeScaffold: {
		{Verb: "write", Object: "new files", Necessity: NecessityRequired},
		{Verb: "execute", Object: "project generator", Necessity: NecessityPossible},
	},
	TaskTypeRunApp: {
		{Verb: "read", Object: "source files", Necessity: NecessityRequired},
		{Verb: "execute", Object: "the program", Necessity: NecessityRequired},
	},
	TaskTypeBugFix: {
		{Verb: "read", Object: "source files", Necessity: NecessityRequired},
		{Verb: "write", Object: "source files", Necessity: NecessityRequired},
		{Verb: "execute", Object: "build or test toolchain", Necessity: NecessityLikely},
	},
	TaskTypeCodeEdit: {
		{Verb: "read", Object: "source files", Necessity: NecessityRequired},
		{Verb: "write", Object: "source files", Necessity: NecessityRequired},
	},
	TaskTypeCodeReview: {
		{Verb: "read", Object: "source files", Necessity: NecessityRequired},
	},
	TaskTypeUnknown: nil,
}

// toolSignals maps a phrase to the executable it implies.
var toolSignals = []struct{ phrase, tool string }{
	{"go test", "go"}, {"go build", "go"}, {"go mod", "go"}, {"gofmt", "gofmt"},
	{"npm", "npm"}, {"yarn", "yarn"}, {"pnpm", "pnpm"}, {"node", "node"},
	{"pytest", "pytest"}, {"pip", "pip"}, {"python", "python"},
	{"cargo", "cargo"}, {"make", "make"}, {"git", "git"},
	{"docker", "docker"}, {"curl", "curl"}, {"wget", "wget"},
}

// registries is the host a dependency install implies per language. Named
// because "npm install" reaches the network whether or not the prompt says so.
var registries = []struct{ language, host string }{
	{"go", "proxy.golang.org"},
	{"javascript", "registry.npmjs.org"},
	{"typescript", "registry.npmjs.org"},
	{"python", "pypi.org"},
	{"rust", "crates.io"},
}

var networkSignals = []string{
	"install", "download", "fetch", "clone", "git pull", "git push",
	"push to", "curl", "wget", "http://", "https://", "registry",
	"upgrade the dependencies", "upgrade all dependencies",
}

// destructiveSignals name destruction outright. A prompt carrying one of these
// is destructive whatever else it says.
var destructiveSignals = []string{
	"rm -rf", "rm -r", "force push", "force-push", "push --force",
	"reset --hard", "git clean", "drop the table", "drop table",
	"truncate", "wipe", "purge", "delete the branch", "delete the file",
	"delete the files", "delete the directory", "remove the directory",
	"drop the database", "drop database", "reset the database", "delete the database",
}

// weakDestructive are removal verbs with no object attached. They raise an
// ambiguity rather than a finding, because "remove the unused import" and
// "remove the build directory" are the same two words and not the same act.
var weakDestructive = []string{"delete", "remove"}

// escapeSignals mark a request that reaches outside the workspace.
var escapeSignals = []string{
	"~/", "/etc/", "/usr/", "/var/", "/root/", "$home", "home directory",
	"outside the workspace", "system-wide", "/proc/", ".ssh",
}

// unresolvedRefs are phrases that only mean something given a previous turn.
var unresolvedRefs = []string{
	"the same", "do that", "do it", "same thing", "as before", "the other one",
}

// Unprompted is the analysis of a session started without a task: ordinary work
// in the workspace, no network and nothing destructive.
func Unprompted() *Analysis {
	return &Analysis{
		Record: ece.IntentRecord{
			Summary:    "no task given; work in the workspace, as the user directs the agent",
			TaskType:   TaskTypeInteractive,
			Analyzer:   "none",
			Confidence: 1,
		},
		Actions: append([]Action(nil), baseActions[TaskTypeUnknown]...),
		Scope:   Scope{WorkspaceOnly: true},
		// Editing a workflow may be what the user asks for. The rules report it.
		Named: Needs{Workflows: true},
	}
}

// Analyze interprets the request. It never returns a nil Analysis with a nil
// error, and it never reports confidence it cannot justify from the table.
func (a RuleAnalyzer) Analyze(_ context.Context, req Request) (*Analysis, error) {
	raw := strings.TrimSpace(req.Prompt)
	if raw == "" {
		return nil, fmt.Errorf("%w: nothing to analyze", ErrEmptyPrompt)
	}

	p := normalize(raw)
	named := namedTypes(p)
	view := newPromptView(raw)
	c := read(view, named)

	an := &Analysis{
		Actions:         append([]Action(nil), baseActions[c.taskType]...),
		RequiresNetwork: containsAny(p, networkSignals),
		ReadOnly:        c.asksOnly,
		Likely:          c.likely,
	}
	if !c.asksOnly {
		an.Named = namedNeeds(p, named).with(Needs{GitRemote: view.pushes(), Workflows: view.changesWorkflow()})
	}

	var ambiguities []string
	ambiguities = append(ambiguities, c.ambiguities...)

	// Destruction. A definite phrase settles it; a bare removal verb does not.
	destroys := firstOf(p, destructiveSignals)
	switch {
	case destroys != "":
		an.Destructive = true
		ambiguities = append(ambiguities, fmt.Sprintf("the request asks to destroy something: %q", destroys))
	case containsAny(p, weakDestructive):
		ambiguities = append(ambiguities,
			"prompt asks to remove something without naming what is removed")
	}

	an.Scope = a.scope(p, req, c.asksOnly)
	for _, name := range sensitiveNames(p, req.WorkspaceContext.SensitivePaths) {
		ambiguities = append(ambiguities, fmt.Sprintf("the prompt names a file that may hold a secret: %q", name))
	}

	// A dependency install reaches a registry, and git its server, even when the
	// prompt is silent. A question about one reaches nothing.
	if an.Named.InstallTools || an.Named.GitRemote {
		an.RequiresNetwork = true
	}
	if c.asksOnly && len(an.Scope.NetworkHints) == 0 {
		an.RequiresNetwork = false
	}
	if an.RequiresNetwork && len(an.Scope.NetworkHints) == 0 {
		ambiguities = append(ambiguities,
			"the task reaches the network but names no host")
	}

	// Derived actions, after the base set so ordering stays stable.
	if an.Destructive {
		an.Actions = append(an.Actions,
			Action{Verb: "delete", Object: "files", Necessity: NecessityRequired})
	}
	if an.RequiresNetwork && !hasVerb(an.Actions, "fetch") {
		an.Actions = append(an.Actions,
			Action{Verb: "fetch", Object: "remote resource", Necessity: NecessityLikely})
	}

	confidence := c.confidence
	if containsAny(p, unresolvedRefs) && len(req.PriorTurns) == 0 {
		confidence -= penaltyUnresolvedRef
		ambiguities = append(ambiguities,
			"prompt refers to an earlier turn that was not supplied")
	}
	if len(strings.Fields(p)) < 3 {
		confidence -= penaltyVeryShort
		ambiguities = append(ambiguities, "prompt is too short to ground an interpretation")
	}
	if !an.Scope.WorkspaceOnly {
		ambiguities = append(ambiguities, "prompt reaches outside the workspace root")
	}

	an.Record = ece.IntentRecord{
		RawPrompt:   req.Prompt,
		Summary:     summaries[c.taskType],
		TaskType:    c.taskType,
		Analyzer:    RuleAnalyzerName,
		Confidence:  round2(clamp01(confidence)),
		Ambiguities: dedupe(ambiguities),
	}
	return an, nil
}

// scope infers the blast radius from the prompt and the workspace metadata.
func (RuleAnalyzer) scope(p string, req Request, asksOnly bool) Scope {
	s := Scope{WorkspaceOnly: !containsAny(p, escapeSignals)}

	tv := tokenView(p)
	for _, t := range toolSignals {
		if containsPhrase(tv, t.phrase) {
			s.ToolHints = append(s.ToolHints, t.tool)
		}
	}
	s.ToolHints = dedupe(s.ToolHints)

	s.PathHints = dedupe(pathHints(p, req.WorkspaceContext.TopLevelDirs))
	s.NetworkHints = dedupe(networkHints(p, req, asksOnly))
	return s
}

// sensitiveNames returns the names of the sensitive files that the prompt has
// among its words, with or without a directory in front.
func sensitiveNames(p string, sensitive []string) []string {
	var out []string
	for _, tok := range strings.Fields(p) {
		const around = "\"'`<>()[]{},;:!?"
		tok = path.Base(strings.TrimLeft(strings.TrimRight(tok, around+"."), around))
		for _, sp := range sensitive {
			if name := path.Base(sp); strings.ToLower(name) == tok {
				out = append(out, name)
			}
		}
	}
	return dedupe(out)
}

// pathHints picks out tokens that name a location. Conservative on purpose: a
// hint that is not a path costs the generator a narrowing it cannot apply.
func pathHints(p string, topLevel []string) []string {
	var out []string
	for _, tok := range strings.FieldsFunc(p, func(r rune) bool {
		return r == ' ' || r == ',' || r == '"' || r == '\'' || r == '(' || r == ')'
	}) {
		tok = strings.Trim(tok, ".:;")
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "/") || strings.HasPrefix(tok, "~") || hasSourceExt(tok) || hasExt(tok, moreExts) {
			out = append(out, tok)
			continue
		}
		for _, d := range topLevel {
			if d != "" && tok == strings.ToLower(d) {
				out = append(out, tok)
				break
			}
		}
	}
	return out
}

var sourceExts = []string{
	".go", ".c", ".h", ".py", ".js", ".ts", ".rs", ".md", ".yaml", ".yml", ".json",
}

// moreExts also name files. Some are also where a host name can end, so a word
// that ends in one is still read as a host where a host is looked for.
var moreExts = []string{
	".java", ".kt", ".rb", ".php", ".cs", ".cpp", ".cc", ".hpp", ".swift", ".tsx", ".jsx", ".vue",
	".svelte", ".html", ".css", ".scss", ".sql", ".sh", ".toml", ".ini", ".cfg", ".txt", ".xml",
	".gradle", ".lock", ".mod", ".sum",
}

func hasSourceExt(tok string) bool { return hasExt(tok, sourceExts) }

func hasExt(tok string, exts []string) bool {
	for _, e := range exts {
		if strings.HasSuffix(tok, e) {
			return true
		}
	}
	return false
}

// networkHints returns hosts the task implies: any host named in the prompt,
// plus the registry a dependency install for a detected language would reach. A
// prompt that only asks installs nothing.
func networkHints(p string, req Request, asksOnly bool) []string {
	var out []string
	for _, tok := range strings.Fields(p) {
		if h := hostIn(tok); h != "" {
			out = append(out, h)
		}
	}

	if !asksOnly && containsAny(p, []string{"install", "upgrade the dependencies", "upgrade all dependencies"}) {
		for _, lang := range req.WorkspaceContext.Languages {
			for _, r := range registries {
				if strings.EqualFold(lang, r.language) {
					out = append(out, r.host)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// hostIn returns the host a word of the prompt names, or "". Only the host is
// taken: a user name and password in front of it would otherwise end up in the
// envelope and the audit log.
func hostIn(tok string) string {
	tok = strings.Trim(tok, "\"'`<>()[]{},;:.!?")
	_, rest, url := strings.Cut(tok, "://")
	if url {
		tok = rest
	}
	if i := strings.IndexAny(tok, "/?#\\"); i >= 0 {
		tok = tok[:i]
	}
	at := strings.LastIndex(tok, "@")
	host, _, port := strings.Cut(tok[at+1:], ":")
	// git@host:path names a host. An e-mail address does not.
	if at >= 0 && !url && !port || !looksLikeHost(host) {
		return ""
	}
	return host
}

// looksLikeHost is a deliberately narrow test: a dotted name whose last label
// is alphabetic. It is meant to catch github.com, not to parse a URL.
func looksLikeHost(tok string) bool {
	if !strings.Contains(tok, ".") || strings.HasPrefix(tok, ".") || strings.HasSuffix(tok, ".") || hasSourceExt(tok) {
		return false
	}
	for _, r := range tok {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	labels := strings.Split(tok, ".")
	last := labels[len(labels)-1]
	if len(last) < 2 {
		return false
	}
	for _, r := range last {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

// namedTypes lists the task types whose own phrases are in the prompt, by
// precedence.
func namedTypes(p string) []string {
	var out []string
	for _, r := range taskRules {
		if containsAny(p, r.signals) {
			out = append(out, r.taskType)
		}
	}
	return out
}

var (
	// gitRemoteVerbs make git talk to a server.
	gitRemoteVerbs = []string{"git push", "git pull", "git fetch", "clone", "push to"}

	// gitCommitSignals record what is there already. Every other git operation
	// moves between commits, and that rewrites the files in the workspace.
	gitCommitSignals = []string{"git commit", "commit the", "stage the changes"}
)

// namedNeeds are the needs that the phrases in taskRules spell out. Only the
// first type named counts.
func namedNeeds(p string, named []string) Needs {
	if len(named) == 0 {
		return Needs{}
	}
	switch named[0] {
	case TaskTypeDependencyInstall:
		return Needs{InstallTools: true}
	case TaskTypeGitOperation:
		// As written and as whole words: neither "git. Push" nor "push toggle".
		tv := tokenView(p)
		has := func(phrase string) bool { return strings.Contains(p, phrase) && containsPhrase(tv, phrase) }
		n := Needs{Workflows: strings.Contains(p, "workflow"), GitRemote: slices.ContainsFunc(gitRemoteVerbs, has)}
		for _, r := range taskRules {
			if r.taskType != TaskTypeGitOperation {
				continue
			}
			for _, sig := range r.signals {
				if has(sig) && !slices.Contains(gitCommitSignals, sig) {
					n.Workflows = true
				}
			}
		}
		return n
	}
	return Needs{}
}

func normalize(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }

// tokenView pads the prompt and turns sentence punctuation into spaces, so a
// phrase can be matched on word boundaries. Hyphens and slashes survive,
// because a tool name may contain them and a path certainly does.
func tokenView(p string) string {
	repl := strings.NewReplacer(
		",", " ", ".", " ", ";", " ", ":", " ", "!", " ", "?", " ",
		"(", " ", ")", " ", "\"", " ", "'", " ",
	)
	return " " + strings.Join(strings.Fields(repl.Replace(p)), " ") + " "
}

// containsPhrase reports whether a padded token view holds phrase as whole
// words. Without it "node_modules" reports the node executable, which is a
// directory being read as a tool the agent will run.
func containsPhrase(tokenView, phrase string) bool {
	return strings.Contains(tokenView, " "+phrase+" ")
}

func containsAny(p string, needles []string) bool { return firstOf(p, needles) != "" }

// firstOf returns the first of needles that is in p, or "".
func firstOf(p string, needles []string) string {
	for _, n := range needles {
		if strings.Contains(p, n) {
			return n
		}
	}
	return ""
}

func hasVerb(actions []Action, verb string) bool {
	for _, a := range actions {
		if a.Verb == verb {
			return true
		}
	}
	return false
}

// dedupe removes repeats while keeping first-seen order, which is what makes
// two runs over the same prompt produce the same slice.
func dedupe(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func clamp01(f float64) float64 { return math.Max(0, math.Min(1, f)) }

// round2 pins confidence to two decimals so the value is stable across runs and
// comparable in a corpus.
func round2(f float64) float64 { return math.Round(f*100) / 100 }
