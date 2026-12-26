package intent

import (
	"slices"
	"strings"
)

// Two requests in plain words add to an envelope: one to push commits, and one
// to change a GitHub Actions workflow. Unlike the lists in rules.go they are
// matched only where the prompt asks for them, so that "don't push my changes"
// and "runs when I push my changes" add nothing. When in doubt they add
// nothing too, and the approver is told how to ask (see Needs).

// pushPhrases ask for commits to be sent to the server. The intent table names
// the task by them as well.
var pushPhrases = []string{"push my changes", "push the changes", "push these changes", "push our changes",
	"push all changes", "push all the changes", "push all my changes", "push my commits", "push the commits",
	"push these commits", "push my commit", "push the commit", "push my branch", "push this branch", "push the branch",
	"commit and push", "push upstream"}

// pushCommands are the same request by the name of the command or the server.
var pushCommands = []string{"git push", "push to origin", "push to upstream", "push to main", "push to master",
	"push to github", "push to gitlab", "push to the remote", "push it to origin", "push it to github"}

var pushRequests = split(pushPhrases, pushCommands)

func split(lists ...[]string) [][]string {
	var out [][]string
	for _, ph := range slices.Concat(lists...) {
		out = append(out, strings.Fields(ph))
	}
	return out
}

// workflowVerbs change a workflow when it is what they act on.
var workflowVerbs = []string{"add", "create", "write", "generate", "set", "make", "update", "change", "edit", "modify",
	"fix", "repair", "correct", "configure", "extend", "improve", "rewrite", "refactor", "simplify", "optimise",
	"optimize", "adjust", "tweak", "implement", "introduce", "bump", "rename", "remove", "delete", "replace"}

// workflowReach is how many words after its verb a workflow is looked for:
// "add a lint and test step to the github actions workflow".
const workflowReach = 9

// clauseWords start another thought, so what follows is not what the verb
// acts on: "fix the parser so github actions passes".
var clauseWords = []string{"so", "because", "that", "which", "when", "whenever", "if", "since", "as", "after", "before",
	"until", "unless", "while", "without", "not", "then", "but", "or", "sure", "mention", "about", "like", "from",
	"pass", "passes"}

// refusals and conditions take back the request after them. A refusal holds
// for the sentence, and a condition up to the next comma.
var (
	refusals   = []string{"don't", "dont", "not", "never", "without", "no", "cannot", "can't", "won't", "shouldn't", "avoid"}
	conditions = []string{"when", "whenever", "if", "before", "after", "once", "until", "unless", "while", "time", "as"}
	actors     = []string{"i", "you", "we", "they", "someone", "somebody", "anyone", "people", "users", "developers"}
)

// pushes reports a prompt that asks for commits to be pushed.
func (v promptView) pushes() bool {
	return v.requests(func(at int) bool {
		return slices.ContainsFunc(pushRequests, func(ph []string) bool { return v.phraseAt(at, ph) })
	})
}

// changesWorkflow reports a prompt that asks for a change to a GitHub Actions
// workflow.
func (v promptView) changesWorkflow() bool {
	return v.requests(func(at int) bool {
		if !slices.Contains(workflowVerbs, v.words[at].text) {
			return false
		}
		for i := at + 1; i < len(v.words) && i <= at+workflowReach && v.words[i].gap == gapNone; i++ {
			if v.workflowAt(i) {
				return true
			}
			next := i + 1
			if slices.Contains(clauseWords, v.words[i].text) ||
				v.words[i].text == "and" && next < len(v.words) && v.words[next].leads && slices.Contains(changeOrRun, v.words[next].text) {
				return false
			}
		}
		return false
	})
}

// changeOrRun are verbs that make what follows an "and" a request of its own.
var changeOrRun = slices.Concat(changeVerbs, runVerbs, answerVerbs, []string{"check", "see", "watch", "look", "verify", "wait"})

func (v promptView) workflowAt(i int) bool {
	// The dot in front of .github is lost with the punctuation around a word.
	if w := v.words[i].text; strings.HasPrefix(w, "github/workflows") || strings.Contains(w, "/.github/workflows") {
		return true
	}
	return slices.ContainsFunc([]string{"action", "actions", "workflow", "workflows"}, func(what string) bool {
		return v.phraseAt(i, []string{"github", what})
	})
}

// phraseAt reports phrase at word i, with no punctuation inside it.
func (v promptView) phraseAt(i int, phrase []string) bool {
	if len(v.words)-i < len(phrase) {
		return false
	}
	for k, part := range phrase {
		if v.words[i+k].text != part || k > 0 && v.words[i+k].gap != gapNone {
			return false
		}
	}
	return true
}

// requests calls match for each word where the prompt asks for something, until
// it returns true. Words that a refusal or a condition takes back are left out.
func (v promptView) requests(match func(at int) bool) bool {
	refused, conditional := false, false
	for i, w := range v.words {
		if w.gap == gapSentence {
			refused = false
		}
		if w.gap != gapNone {
			conditional = false
		}
		next := ""
		if i+1 < len(v.words) {
			next = v.words[i+1].text
		}
		// "don't forget to push" asks for it.
		refused = refused || slices.Contains(refusals, w.text) && next != "forget"
		conditional = conditional || slices.Contains(conditions, w.text) && slices.Contains(actors, next)
		if !refused && !conditional && v.requested(i) && match(i) {
			return true
		}
	}
	return false
}

// requested reports a word that stands where a request puts its verb. After
// "to" and after a person it takes a word before them to tell a request ("i
// want you to", "can you") from a description ("a script to", "users").
func (v promptView) requested(i int) bool {
	before := func(n int) string {
		if i < n {
			return ""
		}
		return v.words[i-n].text
	}
	if v.words[i].gap != gapNone {
		return true
	}
	switch before(1) {
	case "to":
		return slices.Contains([]string{"you", "want", "need", "like", "remember", "forget", "have", "me"}, before(2))
	case "i", "you", "we":
		return slices.Contains([]string{"can", "could", "would", "will"}, before(2))
	case "run": // "run git push"
		return true
	}
	return v.words[i].leads
}
