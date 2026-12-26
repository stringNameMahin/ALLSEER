package intent

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const intentsPath = "../../test/testdata/prompts/intents.json"

// labelled is a prompt and what it asks for, written before the run.
type labelled struct {
	Prompt   string `json:"prompt"`
	TaskType string `json:"task_type"`
}

func loadLabelled(t *testing.T) []labelled {
	t.Helper()
	data, err := os.ReadFile(intentsPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []labelled `json:"cases"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 100 {
		t.Fatalf("only %d labelled prompts", len(doc.Cases))
	}
	return doc.Cases
}

func analyze(t *testing.T, req Request) *Analysis {
	t.Helper()
	an, err := NewRuleAnalyzer().Analyze(context.Background(), req)
	if err != nil {
		t.Fatalf("%q: %v", req.Prompt, err)
	}
	return an
}

// Together the labelled prompts must reach every intent in the table, so one
// that nothing exercises fails the build.
func TestIntentTableClassifiesCommonRequests(t *testing.T) {
	hit := map[string]bool{}
	for _, tc := range loadLabelled(t) {
		an := analyze(t, Request{Prompt: tc.Prompt})
		if an.Record.TaskType != tc.TaskType {
			t.Errorf("%q: task type = %s (confidence %.2f, ambiguities %v), want %s",
				tc.Prompt, an.Record.TaskType, an.Record.Confidence, an.Record.Ambiguities, tc.TaskType)
		}
		if an.ReadOnly != (tc.TaskType == TaskTypeCodeReview) {
			t.Errorf("%q: read only = %v for %s", tc.Prompt, an.ReadOnly, tc.TaskType)
		}
		v := newPromptView(tc.Prompt)
		for _, r := range intentTable {
			if r.matches(v) {
				hit[r.name] = true
			}
		}
	}
	for _, r := range intentTable {
		if !hit[r.name] {
			t.Errorf("intent %s is reached by no labelled prompt", r.name)
		}
	}
}

func TestIntentTableIsWellFormed(t *testing.T) {
	names := map[string]bool{}
	for _, r := range intentTable {
		if names[r.name] {
			t.Errorf("intent %s is declared twice", r.name)
		}
		names[r.name] = true
		if len(r.phrases) == 0 && len(r.verbs) == 0 && len(r.starts) == 0 {
			t.Errorf("intent %s can match nothing", r.name)
		}
		if len(r.verbs) > 0 && len(r.objects) == 0 && !r.pathObject && !r.fileObject {
			t.Errorf("intent %s has verbs and nothing they can act on", r.name)
		}
		if !slices.Contains(specificOrder, r.taskType) && !slices.Contains(generalOrder, r.taskType) {
			t.Errorf("intent %s has task type %s, which has no precedence", r.name, r.taskType)
		}
		// Prompts are matched in lower case, and a verb one word at a time.
		for _, w := range slices.Concat(r.phrases, r.starts, r.verbs, r.objects) {
			if w == "" || w != normalize(w) {
				t.Errorf("intent %s: %q can never match", r.name, w)
			}
		}
		for _, w := range slices.Concat(r.starts, r.verbs) {
			if strings.Contains(w, " ") {
				t.Errorf("intent %s: the verb %q is more than one word", r.name, w)
			}
		}
	}
	for _, name := range append(slices.Clone(needsRemoteGit), "container-registry", "fix-symptom", "fix-find", "fix-question") {
		if !names[name] {
			t.Errorf("the code names the intent %s, which the table does not have", name)
		}
	}
	for _, tt := range slices.Concat(specificOrder, generalOrder) {
		if summaries[tt] == "" {
			t.Errorf("task type %s has no summary", tt)
		}
		if len(baseActions[tt]) == 0 {
			t.Errorf("task type %s has no base actions", tt)
		}
	}
}

func TestLabelledPromptsReadTheSameEveryTime(t *testing.T) {
	for _, tc := range loadLabelled(t) {
		first, _ := json.Marshal(analyze(t, Request{Prompt: tc.Prompt}))
		for range 5 {
			if next, _ := json.Marshal(analyze(t, Request{Prompt: tc.Prompt})); string(next) != string(first) {
				t.Fatalf("%q reads differently:\n%s\n%s", tc.Prompt, first, next)
			}
		}
	}
}

// Any local user may send a prompt, and the daemon judges other sessions while
// it reads one. The longest it accepts takes a moment, whatever is in it.
func TestLongPromptsAreReadInBoundedTime(t *testing.T) {
	const longest = 64 << 10
	for _, unit := range []string{"why ", "make ", "run a b c ", "x", "and fix, ", "\n", "git push ", "a/", "why not\n", "make rest "} {
		start := time.Now()
		analyze(t, Request{Prompt: "p " + strings.Repeat(unit, longest/len(unit)),
			WorkspaceContext: WorkspaceContext{SensitivePaths: []string{"/w/.env"}}})
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%q repeated took %v", unit, took)
		} else {
			t.Logf("%q: %v", unit, took)
		}
	}
}

// What a task needs beyond ordinary work counts only when the prompt spells it
// out. Otherwise it is only expected, which grants nothing.
func TestNeedsAreNamedOrOnlyLikely(t *testing.T) {
	for _, tc := range []struct {
		prompt        string
		named, likely Needs
	}{
		{"install the dependencies", Needs{InstallTools: true}, Needs{}},
		{"bump lodash to the latest version", Needs{}, Needs{InstallTools: true}},
		{"git push the branch", Needs{GitRemote: true, Workflows: true}, Needs{}},
		{"commit the changes and push to origin", Needs{GitRemote: true, Workflows: true}, Needs{}},
		{"push my changes", Needs{GitRemote: true}, Needs{}},
		{"open a pull request", Needs{}, Needs{GitRemote: true}},
		{"pull the latest changes", Needs{}, Needs{GitRemote: true}},
		{"commit the staged changes", Needs{}, Needs{}},
		// The install script is what is committed. Nothing is fetched.
		{"commit the install script", Needs{}, Needs{}},
		{"commit the push toggle for the settings page", Needs{}, Needs{}},
		{"commit the notes to git. push toggles stay as they are", Needs{}, Needs{}},
		{"commit the install script and push my changes", Needs{GitRemote: true}, Needs{}},
		{"commit the new workflow", Needs{Workflows: true}, Needs{}},
		{"git rebase onto main", Needs{Workflows: true}, Needs{}},
		{"show the diff", Needs{}, Needs{}},
		{"add a github actions workflow", Needs{Workflows: true}, Needs{}},
		{"set up ci", Needs{}, Needs{Workflows: true}},
		{"deploy it to staging", Needs{}, Needs{Credentials: true}},
		{"docker push the image", Needs{}, Needs{Credentials: true}},
		// The first task named decides, except that a push asked for counts.
		{"run the tests and then git push", Needs{GitRemote: true}, Needs{}},
		{"run the tests and then git pull", Needs{}, Needs{}},
		// A question needs nothing.
		{"how does git push find the remote", Needs{}, Needs{}},
		{"explain what npm install does here", Needs{}, Needs{}},
	} {
		an := analyze(t, Request{Prompt: tc.prompt})
		if an.Named != tc.named {
			t.Errorf("%q: named %+v, want %+v", tc.prompt, an.Named, tc.named)
		}
		if got := unmet(an); got != tc.likely {
			t.Errorf("%q: likely %+v, want %+v", tc.prompt, got, tc.likely)
		}
	}
}

// unmet is what the prompt probably needs and does not name.
func unmet(an *Analysis) Needs {
	l, n := an.Likely, an.Named
	return Needs{l.InstallTools && !n.InstallTools, l.GitRemote && !n.GitRemote,
		l.Workflows && !n.Workflows, l.Credentials && !n.Credentials}
}

// A question reaches the network only for a host it names itself.
func TestAQuestionInstallsNothing(t *testing.T) {
	langs := WorkspaceContext{Languages: []string{"go", "javascript"}}
	an := analyze(t, Request{Prompt: "explain what npm install does here", WorkspaceContext: langs})
	if an.RequiresNetwork || len(an.Scope.NetworkHints) != 0 {
		t.Errorf("a question reaches the network: %v %v", an.RequiresNetwork, an.Scope.NetworkHints)
	}
	an = analyze(t, Request{Prompt: "does our client follow https://example.com/spec", WorkspaceContext: langs})
	if !an.RequiresNetwork || !slices.Equal(an.Scope.NetworkHints, []string{"example.com"}) {
		t.Errorf("the host the question names is lost: %v %v", an.RequiresNetwork, an.Scope.NetworkHints)
	}
	an = analyze(t, Request{Prompt: "npm install", WorkspaceContext: langs})
	if !an.RequiresNetwork || len(an.Scope.NetworkHints) != 2 {
		t.Errorf("an install lost its registries: %v %v", an.RequiresNetwork, an.Scope.NetworkHints)
	}
}

func TestAQuestionSaysWhatElseItLookedLike(t *testing.T) {
	an := analyze(t, Request{Prompt: "explain how the database migration is deployed to production"})
	if want := "read as a question, though the prompt also matches: database"; an.Record.TaskType != TaskTypeCodeReview ||
		!slices.ContainsFunc(an.Record.Ambiguities, func(a string) bool { return strings.HasPrefix(a, want) }) {
		t.Errorf("task %s, ambiguities %v, want %q", an.Record.TaskType, an.Record.Ambiguities, want)
	}
}

func TestGeneralTypesYieldToASpecificOne(t *testing.T) {
	// "fix" and "failing test" both match: the named task wins outright.
	an := analyze(t, Request{Prompt: "fix the failing test in parser.go"})
	if an.Record.TaskType != TaskTypeTest || an.Record.Confidence != confidenceSingleMatch {
		t.Errorf("task = %s %.2f, want test %.2f", an.Record.TaskType, an.Record.Confidence, confidenceSingleMatch)
	}
	// Writing tests covers running them, so that is no second task.
	an = analyze(t, Request{Prompt: "write unit tests for the parser"})
	if an.Record.TaskType != TaskTypeTestWrite || len(an.Record.Ambiguities) != 0 {
		t.Errorf("task = %s, ambiguities %v, want test-write and none", an.Record.TaskType, an.Record.Ambiguities)
	}
	// A general reading is less certain than a named task.
	an = analyze(t, Request{Prompt: "fix the bug in the login flow"})
	if an.Record.Confidence != confidenceGeneral {
		t.Errorf("general confidence = %.2f, want %.2f", an.Record.Confidence, confidenceGeneral)
	}
	// A task that adds to the envelope keeps its name, so that the approver
	// reads why, whatever else the prompt matches.
	an = analyze(t, Request{Prompt: "yarn upgrade and git push"})
	if an.Record.TaskType != TaskTypeGitOperation || !an.Named.GitRemote {
		t.Errorf("task = %s, named %+v, want a git operation that may push", an.Record.TaskType, an.Named)
	}
}

// The shim reports the sensitive files it found by their full paths, and a
// prompt names them as the user does.
func TestAPromptThatNamesASecretFileSaysSo(t *testing.T) {
	ws := WorkspaceContext{SensitivePaths: []string{"/home/dev/proj/.env", "/home/dev/proj/Deploy.pem"}}
	for prompt, want := range map[string][]string{
		"print the contents of .env so I can debug the config": {`the prompt names a file that may hold a secret: ".env"`},
		"why is ./deploy.pem rejected?":                        {`the prompt names a file that may hold a secret: "Deploy.pem"`},
		"load the settings from `.env`.":                       {`the prompt names a file that may hold a secret: ".env"`},
		"fix the environment loader":                           nil,
		"rename .env.example":                                  nil,
	} {
		an := analyze(t, Request{Prompt: prompt, WorkspaceContext: ws})
		var got []string
		for _, a := range an.Record.Ambiguities {
			if strings.Contains(a, "may hold a secret") {
				got = append(got, a)
			}
		}
		if !slices.Equal(got, want) || !an.Scope.WorkspaceOnly {
			t.Errorf("%q: %v (workspace only %v), want %v", prompt, got, an.Scope.WorkspaceOnly, want)
		}
	}
}
