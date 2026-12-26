package intent

import (
	"strings"
	"testing"
)

// A push and a workflow change add to an envelope when the prompt asks for
// them, wherever in it that is, and not when it only speaks of them.
func TestPlainRequestsAreToldFromMentions(t *testing.T) {
	const push, flow, both, none = "push", "workflow", "push workflow", ""
	for prompt, want := range map[string]string{
		"push my changes":  push,
		"Push my changes.": push,
		"commit and push":  push,
		"please commit everything and push my branch":         push,
		"fix the failing test and push my changes":            push,
		"run the tests, then git push":                        push,
		"run the tests and then push to origin":               push,
		"can you push the changes":                            push,
		"could you please commit and push":                    push,
		"i want you to push my changes":                       push,
		"fix the typo. don't forget to push my changes":       push,
		"when you are done, push my changes":                  push,
		"don't touch the api. push the commits when it works": push,
		"fix the bug\npush my changes":                        push,

		"don't push my changes":                               none,
		"don't commit or push my changes":                     none,
		"do not rebase and push my changes":                   none,
		"git: push notifications are broken":                  none,
		"fix the bug but do not push the changes":             none,
		"run the tests and never git push":                    none,
		"fix the bug, commit it, don't commit and push":       none,
		"fix the bug without trying to commit and push":       none,
		"add a hook that runs when i push my changes":         none,
		"run the linter before you push my changes":           none,
		"warn me if i commit and push the changes":            none,
		"fix the crash users see after they push the changes": none,
		"write a script to push the changes":                  none,
		"fix the button users push. my changes broke it":      none,
		"rename it to push, the changes come later":           none,
		"fix the push notifications":                          none,
		"push the changelog text into the footer":             none,
		"how do i push my changes":                            none,
		"what happens when you push the branch":               none,
		"explain why we push to origin":                       none,

		"add a github actions workflow":                                   flow,
		"add a github actions workflow to run the tests":                  flow,
		"create a new github workflow that runs the linter":               flow,
		"fix the failing github actions workflow":                         flow,
		"set up github actions":                                           flow,
		"add a lint step to the github actions workflow":                  flow,
		"add tests and a github actions workflow":                         flow,
		"update .github/workflows/ci.yml":                                 flow,
		"update `.github/workflows/ci.yml` to use go 1.26":                flow,
		"please edit the file ./.github/workflows/release.yml":            flow,
		"we have no ci. i need you to write a github actions workflow":    flow,
		"add a github actions workflow that runs when i push my changes":  flow,
		"add a github actions workflow and push my changes":               both,
		"fix the build, update the github workflow, then commit and push": both,
		"don't push my changes. add a github workflow for the unit tests": flow,

		"don't change the github actions workflow":                   none,
		"fix the tests without changing the github actions workflow": none,
		"fix the parser so github actions passes":                    none,
		"fix the parser because github actions fails":                none,
		"fix the parser and check github actions":                    none,
		"fix the parser, github actions is red":                      none,
		"make sure github actions stays green":                       none,
		"the github actions workflow is slow":                        none,
		"add an approval workflow to the invoices page":              none,
		"fix the github login action":                                none,
		"what does the github actions workflow do":                   none,
		"explain how to add a github actions workflow":               none,
		"read .github/workflows/ci.yml and tell me what it does":     none,
	} {
		n := analyze(t, Request{Prompt: prompt}).Named
		var got []string
		if n.GitRemote {
			got = append(got, push)
		}
		if n.Workflows {
			got = append(got, flow)
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%q asks for %q, want %q", prompt, g, want)
		}
	}
}

// Git reaches its server for a push even when the prompt names no network.
func TestAPushReachesTheNetwork(t *testing.T) {
	for prompt, want := range map[string]bool{"push my changes": true, "don't push my changes": false,
		"add a github actions workflow": false} {
		if an := analyze(t, Request{Prompt: prompt}); an.RequiresNetwork != want {
			t.Errorf("%q: network %v, want %v", prompt, an.RequiresNetwork, want)
		}
	}
}
