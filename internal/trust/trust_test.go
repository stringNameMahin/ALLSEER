package trust

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOnlyFilesNobodyElseCanChangeAreTrusted(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	mk := func(rel string, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	dirMode := func(rel string, mode os.FileMode) {
		t.Helper()
		if err := os.Chmod(filepath.Join(base, rel), mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(rel, target string) string {
		t.Helper()
		p := filepath.Join(base, rel)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}

	ok := mk("etc/rules.yaml", 0o644)
	group := mk("etc/group.yaml", 0o664)
	world := mk("etc/world.yaml", 0o646)
	open := mk("open/rules.yaml", 0o644)
	dirMode("open", 0o777)
	sticky := mk("sticky/rules.yaml", 0o644)
	dirMode("sticky", 0o777|os.ModeSticky)

	for name, c := range map[string]struct {
		path    string
		trusted bool
	}{
		"private":                             {ok, true},
		"group writable":                      {group, false},
		"world writable":                      {world, false},
		"in a directory anyone can write":     {open, false},
		"in a sticky directory":               {sticky, true},
		"link to a trusted file":              {link("etc/a", ok), true},
		"relative link":                       {link("etc/b", "rules.yaml"), true},
		"link that climbs":                    {link("etc/c", "../open/rules.yaml"), false},
		"link that climbs to a trusted file":  {link("etc/e", "../sticky/rules.yaml"), true},
		"trusted file, link anyone can swap":  {link("open/d", ok), false},
		"through a linked directory":          {filepath.Join(link("dir", "open"), "rules.yaml"), false},
		"not there yet":                       {filepath.Join(base, "etc/new"), true},
		"not there yet, in an open directory": {filepath.Join(base, "open/new"), false},
		"in a directory that is missing":      {filepath.Join(base, "none/new"), false},
		"link to itself":                      {link("etc/loop", "loop"), false},
	} {
		if err := Check(c.path); (err == nil) != c.trusted {
			t.Errorf("%s: Check(%s) = %v, want trusted %v", name, c.path, err, c.trusted)
		}
	}
	if err := Check(group); !errors.Is(err, ErrUntrusted) {
		t.Errorf("Check = %v, want ErrUntrusted", err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(ok, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if err := Check(ok); !errors.Is(err, ErrUntrusted) {
			t.Errorf("a file another user owns = %v, want ErrUntrusted", err)
		}
	}
}
