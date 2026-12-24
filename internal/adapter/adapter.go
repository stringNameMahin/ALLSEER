// Package adapter describes the coding agents ALLSEER knows. A profile says
// what an agent needs for itself, whatever it is asked to do: its programs,
// its settings and history, and the addresses of its own service. These become
// grants in the envelope, so they are shown and approved like any other.
package adapter

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/stringNameMahin/ALLSEER/internal/validator"
)

// None is the profile name that asks for no profile at all.
const None = "none"

var (
	// ErrInvalid means a profile file cannot be used as written.
	ErrInvalid = errors.New("adapter: invalid agent profile")

	// ErrUnknown means no loaded profile has the requested name.
	ErrUnknown = errors.New("adapter: no such agent profile")
)

// Profile is one agent. Paths are patterns under the user's home directory
// unless they start with a slash.
type Profile struct {
	Name  string `yaml:"name"`
	Title string `yaml:"title"`

	// Commands are the names the agent is started by.
	Commands []string `yaml:"commands"`

	// Tested is the version the profile was tried with under ALLSEER.
	Tested string `yaml:"tested,omitempty"`

	// Programs are the agent's own files that it runs.
	Programs []string `yaml:"programs,omitempty"`

	// Reads are settings the agent only reads. Changing one is asked about.
	Reads []string `yaml:"reads,omitempty"`

	// Parents are files the agent looks for in every directory the workspace
	// is in, such as instructions shared by several projects.
	Parents []string `yaml:"parents,omitempty"`

	// State is what the agent keeps between runs. Anything in the session may
	// read it, and only the agent's own programs may change it. Nothing that
	// runs commands in a later session belongs here.
	State []string `yaml:"state,omitempty"`

	// Shared is what the agent and the commands it starts write and run.
	Shared []string `yaml:"shared,omitempty"`

	// SignIn holds the agent's credentials. Only its own programs may use it.
	SignIn []string `yaml:"sign_in,omitempty"`

	Destinations []Destination `yaml:"destinations,omitempty"`

	// Environment is set for the agent unless the user set the variable.
	Environment map[string]string `yaml:"environment,omitempty"`

	// EnvironmentReason tells the user what those variables change.
	EnvironmentReason string `yaml:"environment_reason,omitempty"`
}

// Destination is a service of the agent's own. Connections are judged by
// address, so it is one its vendor publishes addresses for; Name only says
// what they are.
type Destination struct {
	Name      string   `yaml:"name"`
	Addresses []string `yaml:"addresses"`
	Ports     []int    `yaml:"ports"`
}

// Set is the loaded profiles.
type Set struct {
	profiles []*Profile
}

// Names lists the profiles in order.
func (s *Set) Names() []string {
	var out []string
	if s != nil {
		for _, p := range s.profiles {
			out = append(out, p.Name)
		}
	}
	return out
}

// For picks the profile a session runs with: the one asked for by name, or the
// one whose command is being started. An agent without one gets nil.
func (s *Set) For(requested, command string) (*Profile, error) {
	if requested == None {
		return nil, nil
	}
	if s != nil {
		for _, p := range s.profiles {
			if requested == p.Name {
				return p, nil
			}
			for _, c := range p.Commands {
				if requested == "" && c == command {
					return p, nil
				}
			}
		}
	}
	if requested != "" {
		return nil, fmt.Errorf("%w: %q (known: %s)", ErrUnknown, requested, strings.Join(append(s.Names(), None), ", "))
	}
	return nil, nil
}

// Files lists the profile files in dir, sorted by name.
func Files(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if n := e.Name(); strings.HasSuffix(n, ".yaml") && !strings.HasPrefix(n, ".") {
			out = append(out, filepath.Join(dir, n))
		}
	}
	sort.Strings(out)
	return out, nil
}

// Load reads every profile in dir. One bad file fails the whole set: a profile
// that silently went missing would show up as an agent that is stopped for its
// own settings.
func Load(dir string) (*Set, error) {
	files, err := Files(dir)
	if err != nil {
		return nil, fmt.Errorf("adapter: %w", err)
	}
	set, owner := &Set{}, map[string]string{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("adapter: %w", err)
		}
		p, err := Parse(data, f)
		if err != nil {
			return nil, err
		}
		for _, k := range append([]string{"name " + p.Name}, prefixed("command ", p.Commands)...) {
			if prev, dup := owner[k]; dup {
				return nil, fmt.Errorf("%w: %s: %s is already used by %s", ErrInvalid, f, k, prev)
			}
			owner[k] = f
		}
		set.profiles = append(set.profiles, p)
	}
	return set, nil
}

func prefixed(prefix string, in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, prefix+s)
	}
	return out
}

// Parse decodes and checks one profile.
func Parse(data []byte, source string) (*Profile, error) {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrInvalid, source, fmt.Sprintf(format, a...))
	}
	p := &Profile{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(p); err != nil {
		return nil, bad("%v", err)
	}
	if err := dec.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return nil, bad("more than one document")
	}
	if err := p.check(); err != nil {
		return nil, bad("%v", err)
	}
	return p, nil
}

var (
	validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	validEnv  = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
)

func (p *Profile) check() error {
	if !validName.MatchString(p.Name) || p.Name == None {
		return fmt.Errorf("name %q: use lower-case letters, digits and dashes", p.Name)
	}
	if strings.TrimSpace(p.Title) == "" {
		return errors.New("title is missing")
	}
	if len(p.Commands) == 0 {
		return errors.New("commands is empty, so nothing would use this profile")
	}
	for _, c := range p.Commands {
		if c == "" || filepath.Base(c) != c {
			return fmt.Errorf("command %q: give the name alone, without a directory", c)
		}
	}
	for _, l := range []struct {
		field string
		paths []string
	}{{"programs", p.Programs}, {"reads", p.Reads}, {"parents", p.Parents}, {"state", p.State}, {"shared", p.Shared}, {"sign_in", p.SignIn}} {
		for _, path := range l.paths {
			if err := checkPath(path); err != nil {
				return fmt.Errorf("%s: %w", l.field, err)
			}
		}
	}
	for _, path := range p.Parents {
		if filepath.IsAbs(path) || strings.ContainsAny(path, "*?[") {
			return fmt.Errorf("parents: %q must be a plain name, looked for in each directory", path)
		}
	}
	if len(p.SignIn)+len(p.State) > 0 && len(p.Programs) == 0 {
		return errors.New("state and sign_in are for the agent's own programs, and programs is empty")
	}
	// A pattern that shares files with the sign-in would open it to everything
	// the agent runs. One that shares files with a program would let any command
	// replace it, or put a new file there that then counts as the agent.
	for _, l := range []struct {
		field string
		paths []string
		from  []string
		what  string
	}{
		{"reads", p.Reads, p.SignIn, "sign-in"}, {"parents", p.Parents, p.SignIn, "sign-in"}, {"state", p.State, p.SignIn, "sign-in"},
		{"shared", p.Shared, p.SignIn, "sign-in"}, {"programs", p.Programs, p.SignIn, "sign-in"},
		{"state", p.State, p.Programs, "program"}, {"shared", p.Shared, p.Programs, "program"},
	} {
		for _, pat := range l.paths {
			for _, target := range l.from {
				if overlap(rooted(pat), rooted(target)) {
					return fmt.Errorf("%s: %q shares files with the agent's %s %q", l.field, pat, l.what, target)
				}
			}
		}
	}
	for _, d := range p.Destinations {
		if err := d.check(); err != nil {
			return fmt.Errorf("destination %q: %w", d.Name, err)
		}
	}
	for k := range p.Environment {
		if !validEnv.MatchString(k) {
			return fmt.Errorf("environment: %q is not a variable name", k)
		}
	}
	if len(p.Environment) > 0 && strings.TrimSpace(p.EnvironmentReason) == "" {
		return errors.New("environment_reason is missing: say what the variables change")
	}
	return nil
}

func rooted(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return "/home/u/" + path
}

// overlap reports whether one pattern covers a file of the other.
func overlap(a, b string) bool {
	return validator.MatchPath(a, sample(b)) || validator.MatchPath(b, sample(a))
}

// sample is a file a pattern covers.
func sample(pattern string) string {
	return strings.ReplaceAll(strings.ReplaceAll(pattern, "**", "x"), "*", "")
}

// checkPath refuses a pattern that is not anchored at a named file or
// directory: one starting with a wildcard would open the whole home directory.
func checkPath(path string) error {
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if first == "" || strings.ContainsAny(first[:1], "*?[") {
		return fmt.Errorf("path %q must start with the name of a file or directory", path)
	}
	if err := validator.ValidatePattern(rooted(path)); err != nil {
		return fmt.Errorf("path %q: %w", path, err)
	}
	return nil
}

func (d Destination) check() error {
	if strings.TrimSpace(d.Name) == "" {
		return errors.New("name is missing")
	}
	if len(d.Addresses) == 0 || len(d.Ports) == 0 {
		return errors.New("addresses and ports are both needed")
	}
	for _, a := range d.Addresses {
		prefix, err := netip.ParsePrefix(a)
		if err != nil {
			addr, aerr := netip.ParseAddr(a)
			if aerr != nil {
				return fmt.Errorf("%q is not an address or a block of them; a name cannot be compared with a connection", a)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		// A block this large is not one vendor's.
		if floor := map[bool]int{true: 12, false: 28}[prefix.Addr().Is4()]; prefix.Bits() < floor {
			return fmt.Errorf("%s covers too much of the internet (at least /%d)", a, floor)
		}
	}
	for _, port := range d.Ports {
		if !validator.IsValidPort(port) {
			return fmt.Errorf("port %d is out of range", port)
		}
	}
	return nil
}
