package adapter

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const good = `name: tool
title: Tool
commands: [tool, tool-cli]
programs: [.local/share/tool/**]
reads: ["/etc/tool.conf", ".tool/[!.]*/**"]
parents: [TOOL.md]
state: [.tool.json*, .tool/history/**]
shared: [.tool/shell/**]
sign_in: [.tool/.token*]
destinations:
  - {name: api.example.com, addresses: [192.0.2.0/24, 198.51.100.7, "2001:db8::/32"], ports: [443]}
environment: {TOOL_OFFLINE: "1"}
environment_reason: updates are off
`

func TestParse(t *testing.T) {
	p, err := Parse([]byte(good), "tool.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "tool" || len(p.Commands) != 2 || len(p.Destinations) != 1 || p.Environment["TOOL_OFFLINE"] != "1" {
		t.Fatalf("parsed %+v", p)
	}
	for _, tc := range []struct{ name, old, new, want string }{
		{"a misspelled field", "reads:", "raeds:", "raeds"},
		{"no name", "name: tool\n", "", "name"},
		{"a name with a slash", "name: tool\n", "name: a/b\n", "name"},
		{"the name that means no profile", "name: tool\n", "name: none\n", "name"},
		{"no title", "title: Tool\n", "", "title"},
		{"no commands", "commands: [tool, tool-cli]\n", "", "commands"},
		{"a command with a directory", "tool-cli", "/usr/bin/tool", "without a directory"},
		{"the whole home directory", ".local/share/tool/**", `"**"`, "must start with the name"},
		{"everything in the home directory", ".local/share/tool/**", `"*/x"`, "must start with the name"},
		{"the whole system", "/etc/tool.conf", "/**", "must start with the name"},
		{"a path upwards", ".tool/shell/**", ".tool/../.ssh/**", ".."},
		{"an empty path", ".tool/shell/**", `""`, "must start with the name"},
		{"a pattern for parents", "TOOL.md", `"T*.md"`, "plain name"},
		{"state that covers the sign-in", ".tool/history/**", ".tool/**", "sign-in"},
		{"reads that cover the sign-in", ".tool/[!.]*/**", ".tool/**", "sign-in"},
		{"shared files that cover the sign-in", ".tool/shell/**", ".tool/*", "sign-in"},
		{"state that covers a program", ".tool/history/**", ".local/share/**", "program"},
		{"shared files that cover a program", ".tool/shell/**", ".local/share/**", "program"},
		{"shared files among the programs", ".tool/shell/**", ".local/share/tool/bin/**", "program"},
		{"state among the programs", ".tool/history/**", ".local/share/tool/cache/x", "program"},
		{"programs in the sign-in's place", ".tool/.token*", ".local/share/tool/token", "sign-in"},
		{"no program to own the sign-in", "programs: [.local/share/tool/**]\n", "", "programs is empty"},
		{"a host name for an address", "198.51.100.7", "api.example.com", "cannot be compared"},
		{"every address", "192.0.2.0/24", "0.0.0.0/0", "too much"},
		{"a block that is not one vendor's", "192.0.2.0/24", "160.0.0.0/8", "too much"},
		{"every v6 address", "2001:db8::/32", "::/0", "too much"},
		{"no ports", "ports: [443]", "ports: []", "ports"},
		{"port zero", "ports: [443]", "ports: [0]", "port 0"},
		{"a variable that is not a name", "TOOL_OFFLINE", `"A=B"`, "not a variable name"},
		{"variables without a reason", "environment_reason: updates are off\n", "", "environment_reason"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(good, tc.old) != 1 {
				t.Fatalf("%q is not in the profile once", tc.old)
			}
			_, err := Parse([]byte(strings.Replace(good, tc.old, tc.new, 1)), "tool.yaml")
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "tool.yaml") {
				t.Fatalf("err = %v, want ErrInvalid naming the file and %q", err, tc.want)
			}
		})
	}
	if _, err := Parse([]byte(good+"---\n"+good), "x"); !errors.Is(err, ErrInvalid) {
		t.Errorf("two documents: %v", err)
	}
	if _, err := Parse(nil, "x"); !errors.Is(err, ErrInvalid) {
		t.Errorf("an empty file: %v", err)
	}
}

func dir(t *testing.T, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	for n, body := range files {
		if err := os.WriteFile(filepath.Join(d, n), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func TestLoad(t *testing.T) {
	other := strings.NewReplacer("name: tool\n", "name: other\n", "[tool, tool-cli]", "[other]").Replace(good)
	set, err := Load(dir(t, map[string]string{"b.yaml": good, "a.yaml": other, "notes.txt": "x", ".c.yaml.swp": "x", ".d.yaml": "x"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(set.Names(), " "); got != "other tool" {
		t.Fatalf("names = %q", got)
	}
	for _, tc := range []struct{ requested, command, want string }{
		{"", "tool", "tool"}, {"", "tool-cli", "tool"}, {"", "other", "other"},
		{"", "bash", ""}, {"", "", ""}, {"none", "tool", ""}, {"tool", "bash", "tool"},
		{"other", "tool", "other"},
	} {
		p, err := set.For(tc.requested, tc.command)
		got := ""
		if p != nil {
			got = p.Name
		}
		if err != nil || got != tc.want {
			t.Errorf("For(%q, %q) = %q, %v; want %q", tc.requested, tc.command, got, err, tc.want)
		}
	}
	for _, s := range []*Set{set, nil} {
		if _, err := s.For("tool-cli", "tool"); !errors.Is(err, ErrUnknown) {
			t.Errorf("asking for a command's name as a profile: %v", err)
		}
	}
	if p, err := (*Set)(nil).For("", "tool"); p != nil || err != nil {
		t.Errorf("no profiles loaded: %v, %v", p, err)
	}

	if _, err := Load(filepath.Join(t.TempDir(), "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing directory: %v", err)
	}
	for name, files := range map[string]map[string]string{
		"one bad file":           {"a.yaml": good, "b.yaml": "name: x\n"},
		"the same name twice":    {"a.yaml": good, "b.yaml": strings.Replace(good, "[tool, tool-cli]", "[z]", 1)},
		"the same command twice": {"a.yaml": good, "b.yaml": strings.Replace(good, "name: tool\n", "name: z\n", 1)},
	} {
		if set, err := Load(dir(t, files)); !errors.Is(err, ErrInvalid) || set != nil {
			t.Errorf("%s: %v, %v", name, set, err)
		}
	}
}

// The files that ship load, and none opens the agent's own sign-in, or the
// settings that run commands in later sessions, to being changed.
func TestShippedProfiles(t *testing.T) {
	set, err := Load("../../configs/profiles")
	if err != nil {
		t.Fatal(err)
	}
	p, err := set.For("", "claude")
	if err != nil || p == nil {
		t.Fatalf("no profile for claude: %v", err)
	}
	if len(p.SignIn) == 0 || len(p.Destinations) == 0 || p.Tested == "" {
		t.Errorf("profile %+v", p)
	}
}
