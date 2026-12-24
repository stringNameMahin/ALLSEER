package main

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

// missingFrom lists the settings the user's environment does not have yet, as
// NAME=value. A variable the user set, to anything, is left alone.
func missingFrom(environ []string, want map[string]string) []string {
	set := map[string]bool{}
	for _, e := range environ {
		name, _, _ := strings.Cut(e, "=")
		set[name] = true
	}
	var out []string
	for k, v := range want {
		if !set[k] {
			out = append(out, k+"="+v)
		}
	}
	sort.Strings(out)
	return out
}

// withoutNames returns the environment without some variables.
func withoutNames(environ, names []string) []string {
	return slices.DeleteFunc(slices.Clone(environ), func(e string) bool {
		name, _, _ := strings.Cut(e, "=")
		return slices.ContainsFunc(names, func(n string) bool { return strings.TrimSpace(n) == name })
	})
}

var (
	// credentialName is a variable whose name says it holds a secret. TOKENS is
	// left out: it counts them.
	credentialName = regexp.MustCompile(`(?i)(^|_)(\w*TOKEN|SECRETS?|\w*PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?|APIKEY|(API|ACCESS|PRIVATE|SECRET|AUTH|SIGNING|ENCRYPTION)_KEY|PAT)(_|$)`)
	// credentialValue is an address with a password in it.
	credentialValue = regexp.MustCompile(`://[^/\s:@]*:[^/\s@]+@`)
)

// credentials names the variables that look like they hold a secret. The names
// are for printing; the values are not.
func credentials(environ []string) []string {
	var out []string
	for _, e := range environ {
		name, value, _ := strings.Cut(e, "=")
		if value != "" && (credentialName.MatchString(name) || credentialValue.MatchString(value)) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
