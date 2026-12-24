package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// check runs allseerd --check on the shipped files with one of them replaced,
// and returns its exit code and everything it printed.
func check(t *testing.T, flag, content string) (int, string) {
	t.Helper()
	const configs = "../../configs/"
	files := map[string]string{
		"--config": configs + "allseerd.example.yaml", "--rules": configs + "rules.default.yaml",
		"--sensitivity": configs + "sensitivity.default.yaml", "--profiles": configs + "profiles",
	}
	if flag != "" {
		p := filepath.Join(t.TempDir(), "f.yaml")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if files[flag] = p; flag == "--profiles" {
			files[flag] = filepath.Dir(p)
		}
	}
	args := []string{"--check", "--allow-untrusted-files"}
	for f, v := range files {
		args = append(args, f, v)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	out, errs := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	defer func() { os.Stdout, os.Stderr = out, errs }()
	var b bytes.Buffer
	done := make(chan struct{})
	go func() { _, _ = io.Copy(&b, r); close(done) }()
	code := run(args)
	_ = w.Close()
	<-done
	return code, b.String()
}

func TestCheckReadsEveryFileTheDaemonActsOn(t *testing.T) {
	if code, out := check(t, "", ""); code != 0 || !strings.HasSuffix(out, " OK\n") {
		t.Fatalf("the shipped files: exit %d, %s", code, out)
	}
	for _, tc := range []struct{ flag, content, want string }{
		{"--config", "policy: {hot_reload: true}\n", "hot_reload"},
		{"--config", "intent: {analyzer: llm}\n", "intent.analyzer"},
		{"--rules", "name: x\ndefault_action: warn\nrules: [{id: a, enabled: true, action: block, match: {verdicts: [nope]}}]\n", "can never match"},
		{"--sensitivity", "paths: [{pattern: x}]\n", "sensitivity list"},
		{"--profiles", "name: x\n", "agent profiles"},
	} {
		if code, out := check(t, tc.flag, tc.content); code != 1 || !strings.Contains(out, tc.want) || strings.Contains(out, " OK\n") {
			t.Errorf("%s %q: exit %d and no mention of %q in\n%s", tc.flag, tc.content, code, tc.want, out)
		}
	}
}
