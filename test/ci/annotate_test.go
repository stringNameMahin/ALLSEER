package ci

import (
	"path/filepath"
	"testing"
)

func TestFailedTestsAreNamedInOneAnnotation(t *testing.T) {
	const passed = `{"Action":"output","Package":"p","Test":"TestA","Output":"    a_test.go:1: fine\n"}
{"Action":"pass","Package":"p","Test":"TestA","Elapsed":0.1}
`
	dir := tree(t, map[string]string{
		"passed.json": passed,
		"failed.json": passed + `not json
{"Action":"output","Package":"p","Test":"TestB","Output":"libbpf: noise\n"}
{"Action":"output","Package":"p","Test":"TestB","Output":"    b_test.go:7: 100% wrong\n"}
{"Action":"output","Package":"p","Test":"TestB","Output":"    b_test.go:8: and more\n"}
{"Action":"fail","Package":"p","Test":"TestB","Elapsed":2.5}
{"Action":"fail","Package":"p","Test":"TestC","Elapsed":0}
{"Action":"fail","Package":"p"}
`,
	})
	for file, want := range map[string]string{
		"passed.json": "",
		"failed.json": "::error title=Tests (arm64%2C 7.0)::TestB (2.5s) b_test.go:7: 100%25 wrong%0ATestC (0s) \n",
	} {
		code, out := run(t, "", "annotate-failures.sh", "Tests (arm64, 7.0)", filepath.Join(dir, file))
		if code != 0 || out != want {
			t.Errorf("%s: exit %d, printed %q, want %q", file, code, out, want)
		}
	}
}
