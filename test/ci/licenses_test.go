package ci

import (
	"os"
	"strings"
	"testing"
)

// The licenses of what is built into the programs ask to be passed on with
// them, so a new dependency has to be in the file the packages carry.
func TestEveryDependencyHasItsLicenseListed(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	listed, found := read("THIRD_PARTY_LICENSES"), 0
	for _, line := range strings.Split(read("go.mod"), "\n") {
		f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "require "))
		if len(f) < 2 || !strings.HasPrefix(f[1], "v") {
			continue
		}
		found++
		if !strings.Contains(listed, "\n"+f[0]+"\n") {
			t.Errorf("THIRD_PARTY_LICENSES does not list %s", f[0])
		}
	}
	if found < 2 {
		t.Errorf("found %d modules in go.mod, want at least the YAML and BPF libraries", found)
	}
	for file, title := range map[string]string{"LICENSE": "Apache License\n", "bpf/LICENSE": "GNU GENERAL PUBLIC LICENSE\n"} {
		if !strings.Contains(read(file), title) {
			t.Errorf("%s is not the %s", file, strings.TrimSpace(title))
		}
	}
	// The packages name the same holder as the license itself.
	_, holder, _ := strings.Cut(read("LICENSE"), "\n   Copyright ")
	holder, _, _ = strings.Cut(holder, "\n")
	if holder == "" || strings.Contains(holder, "[") {
		t.Fatalf("LICENSE names no copyright holder: %q", holder)
	}
	if n := strings.Count(read("deploy/debian/copyright"), "\nCopyright: "+holder+"\n"); n != 2 {
		t.Errorf("deploy/debian/copyright names %q %d times, want 2", holder, n)
	}
}
