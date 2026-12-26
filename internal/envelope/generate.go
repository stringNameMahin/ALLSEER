package envelope

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/stringNameMahin/ALLSEER/internal/adapter"
	"github.com/stringNameMahin/ALLSEER/internal/intent"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// Errors reported by generation.
var (
	ErrNoAnalysis  = errors.New("envelope: an analysis is required")
	ErrNoWorkspace = errors.New("envelope: an absolute workspace root is required")

	// ErrBroadWorkspace refuses a workspace that would make the envelope
	// meaningless: everything in the workspace may be read, written and run.
	ErrBroadWorkspace = errors.New("envelope: the workspace is too broad")

	// ErrUnusablePath refuses a workspace or home whose name would not mean
	// itself in a pattern, or not show as itself on a terminal.
	ErrUnusablePath = errors.New("envelope: the path cannot be used")
	ErrTooMany      = errors.New("envelope: generated grants exceed the configured maximum")
)

// Params are the per-request inputs to generation beyond the analysis.
type Params struct {
	SessionID     string
	WorkspaceRoot string
	// Home is the requesting user's home directory. Credential denials are
	// written under it.
	Home string
	// Resolvers are DNS server addresses the agent is expected to query.
	Resolvers []string
	// Agent is what is known about the agent that will run, or nil.
	Agent *adapter.Profile
	TTL   time.Duration
	Now   time.Time
	// Unobservable are kinds this build observes and this host's telemetry
	// does not, so a dropped grant blames the host rather than the build.
	Unobservable []capability.Kind
}

// where says whose gap an unobservable kind is.
func (p Params) where(k capability.Kind) string {
	if slices.Contains(p.Unobservable, k) {
		return "on this host"
	}
	return "in this build"
}

// Result is a generated envelope plus what generation could not honour.
type Result struct {
	Envelope *ece.Envelope
	// Warnings are surfaced to the approver. Each names a grant that was
	// dropped or one that cannot be matched as written.
	Warnings []string
}

// RuleGenerator builds envelopes from a deterministic analysis and the
// built-in profiles.
type RuleGenerator struct {
	Limits Limits
}

// systemTrees hold the host's own programs, configuration and devices. A
// workspace inside one would let the task change them.
var systemTrees = []string{"/etc", "/boot", "/proc", "/sys", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec"}

// sharedDirs hold many unrelated things. A directory inside one is fine.
var sharedDirs = []string{"/home", "/root", "/usr", "/usr/local", "/var", "/var/lib", "/var/tmp", "/tmp", "/opt", "/srv",
	"/mnt", "/media", "/run", "/dev", "/dev/shm", "/bin", "/sbin", "/lib", "/lib64"}

// tooBroad says why a directory cannot be a workspace, or returns "".
func tooBroad(ws, home string) string {
	if home != "" {
		if ws == home {
			return "your whole home directory"
		}
		if strings.HasPrefix(home, ws+"/") {
			return "a directory that holds your home directory"
		}
		for _, d := range []string{".config", ".local", ".cache", ".ssh", ".gnupg", ".aws", ".kube"} {
			if ws == filepath.Join(home, d) {
				return "a directory of settings and credentials"
			}
		}
	}
	if slices.Contains(sharedDirs, ws) {
		return "shared by the whole system"
	}
	for _, t := range systemTrees {
		if ws == t || strings.HasPrefix(ws, t+"/") {
			return "part of the operating system"
		}
	}
	return ""
}

// Generate builds an unsealed envelope. Grants for capabilities the catalog
// cannot observe are dropped and reported, because a grant with no probe
// behind it reads as a control and enforces nothing.
func (g RuleGenerator) Generate(_ context.Context, an *intent.Analysis, cat capability.Catalog, p Params) (*Result, error) {
	if an == nil {
		return nil, ErrNoAnalysis
	}
	ws := filepath.Clean(p.WorkspaceRoot)
	if p.WorkspaceRoot == "" || !filepath.IsAbs(ws) || ws == "/" {
		return nil, fmt.Errorf("%w: %q", ErrNoWorkspace, p.WorkspaceRoot)
	}
	home := ""
	if p.Home != "" && filepath.IsAbs(p.Home) && filepath.Clean(p.Home) != "/" {
		home = filepath.Clean(p.Home)
	}
	for what, p := range map[string]string{"workspace": ws, "home directory": home} {
		if strings.ContainsAny(p, "*?[") || strings.ContainsFunc(p, unicode.IsControl) {
			return nil, fmt.Errorf("%w: the %s %q has a *, ?, [ or control character in its name", ErrUnusablePath, what, p)
		}
	}
	if why := tooBroad(ws, home); why != "" {
		return nil, fmt.Errorf("%w: %s is %s; start in the project's own directory or name it with --workspace",
			ErrBroadWorkspace, ws, why)
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ttl := p.TTL
	if ttl <= 0 {
		ttl = time.Hour
	}

	b := &builder{ws: ws, home: home}
	b.base(b.holdsStill(an))
	if cat != nil && cat.Observable(capability.KindProcessPtrace) {
		b.debuggers()
	}
	b.task(an)
	b.network(an, p.Resolvers)
	b.agent(p.Agent, p.Resolvers)
	b.lookups()
	b.ownServers()
	b.denials(an)
	b.unmet(an)

	res := &Result{Warnings: b.warnings}
	var grants []capability.Grant
	for _, gr := range b.grants {
		if g.forbidden(gr.Kind) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("dropped %s grant: the kind is forbidden by configuration", gr.Kind))
			continue
		}
		if cat != nil && !cat.Observable(gr.Kind) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("dropped %s grant: no probe %s observes it", gr.Kind, p.where(gr.Kind)))
			continue
		}
		grants = append(grants, gr)
	}
	var denials []capability.Grant
	for _, d := range b.denials_ {
		if cat != nil && !cat.Observable(d.Kind) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("denial of %s is unenforceable: no probe %s observes it", d.Kind, p.where(d.Kind)))
			continue
		}
		denials = append(denials, d)
	}
	if g.Limits.MaxGrants > 0 && len(grants) > g.Limits.MaxGrants {
		return nil, fmt.Errorf("%w: %d > %d", ErrTooMany, len(grants), g.Limits.MaxGrants)
	}
	if hasHostnameGrant(grants) {
		res.Warnings = append(res.Warnings, "network grants name hosts, but this build does not correlate DNS answers; "+
			"connections to them reach policy as indeterminate rather than as matched")
	}
	if an.Record.Confidence < g.Limits.MinConfidence {
		res.Warnings = append(res.Warnings, fmt.Sprintf("analysis confidence %.2f is below the configured minimum %.2f",
			an.Record.Confidence, g.Limits.MinConfidence))
	}

	res.Envelope = &ece.Envelope{
		SchemaVersion: ece.SchemaVersion,
		ID:            newID(),
		SessionID:     p.SessionID,
		CreatedAt:     now,
		ExpiresAt:     now.Add(ttl),
		Intent:        an.Record,
		Grants:        grants,
		Denials:       denials,
		Constraints: ece.Constraints{
			WorkspaceRoot: ws,
			MaxDuration:   ttl,
		},
		DefaultAction: ece.ActionRequestApproval,
	}
	return res, nil
}

func (g RuleGenerator) forbidden(k capability.Kind) bool {
	for _, f := range g.Limits.ForbiddenKinds {
		if f == k {
			return true
		}
	}
	return false
}

type builder struct {
	ws, home string
	grants   []capability.Grant
	denials_ []capability.Grant
	resolves bool
	warnings []string
}

// add grants kind, joining a grant given for the same reason. One given for
// another stays apart, so that whoever approves the envelope sees both reasons.
func (b *builder) add(kind capability.Kind, sel capability.Selector, why string) {
	d, _ := capability.DomainOf(kind)
	for i := range b.grants {
		if b.grants[i].Kind == kind && b.grants[i].Rationale == why && sameDims(b.grants[i].Selector, sel) {
			b.grants[i].Selector.PathPatterns = union(b.grants[i].Selector.PathPatterns, sel.PathPatterns)
			b.grants[i].Selector.Hosts = union(b.grants[i].Selector.Hosts, sel.Hosts)
			b.grants[i].Selector.Executables = union(b.grants[i].Selector.Executables, sel.Executables)
			return
		}
	}
	b.grants = append(b.grants, capability.Grant{Kind: kind, Domain: d, Selector: sel, Rationale: why})
}

func (b *builder) deny(kind capability.Kind, paths []string, why string) {
	d, _ := capability.DomainOf(kind)
	b.denials_ = append(b.denials_, capability.Grant{Kind: kind, Domain: d,
		Selector: capability.Selector{PathPatterns: paths}, Rationale: why})
}

func (b *builder) homePaths(rel ...string) []string {
	if b.home == "" {
		return nil
	}
	out := make([]string, 0, len(rel))
	for _, r := range rel {
		out = append(out, b.home+"/"+r)
	}
	return out
}

func paths(p ...string) capability.Selector { return capability.Selector{PathPatterns: p} }

// systemReads are the host's programs and settings. What the credential files
// under /etc hold is denied by name.
var systemReads = []string{
	"/usr/**", "/lib/**", "/lib64/**", "/bin/**", "/sbin/**", "/opt/**", "/snap/**", "/etc/**",
	"/var/lib/gems/**", "/var/lib/dpkg/**", "/var/lib/crypto-config/**", "/var/cache/fontconfig/**",
	"/run/systemd/resolve/**", "/proc/**", "/sys/**", "/dev/null", "/dev/zero", "/dev/full",
	"/dev/urandom", "/dev/random", "/dev/tty", "/dev/ptmx", "/dev/pts/**", "/dev/shm/**", "/tmp/**", "/var/tmp/**",
}

// homeReads are settings under the home directory that common tools read on
// every run. Files that can hold a credential are left out.
var homeReads = []string{".gitconfig", ".config/git/**", ".cache/**", ".bashrc", ".bash_profile", ".bash_login",
	".bash_logout", ".bash_aliases", ".profile", ".zshrc", ".zshenv", ".zprofile", ".inputrc", ".curlrc",
	".config/curlrc", ".wgetrc", ".editorconfig", ".config/pip/**", ".gemrc", ".local/share/gem/**",
	".config/go/**", ".ssh/known_hosts*", ".local/lib/**"}

// toolTrees hold the toolchains a version manager installed.
var toolTrees = []string{"go/pkg/mod/golang.org/toolchain@*/**", ".rustup/toolchains/**", ".nvm/versions/**",
	".volta/**", ".fnm/**", ".nodenv/**", ".pyenv/**", ".rbenv/**", ".rvm/**", ".goenv/**", ".asdf/**",
	".sdkman/candidates/**", ".jdks/**", ".bun/**", ".deno/bin/**", ".npm/_npx/**", ".cache/**",
	".local/share/uv/**", ".local/share/pipx/**", ".local/share/mise/**", ".local/share/fnm/**", ".local/share/pnpm/**"}

// toolCaches are what build tools download and unpack. The settings beside
// them are left out, because a build tool runs what its settings name.
var toolCaches = []string{"go/pkg/**", ".npm/**", ".cargo/registry/**", ".cargo/git/**", ".cargo/.package-cache*",
	".cargo/.global-cache*", ".m2/repository/**", ".gradle/caches/**", ".gradle/wrapper/**", ".gradle/daemon/**",
	".gradle/native/**", ".gradle/notifications/**", ".gradle/.tmp/**", ".config/go/telemetry/**"}

// installTargets are where installing a tool for the user puts it.
var installTargets = []string{"go/bin/**", ".cargo/bin/**", ".cargo/.crates*", ".local/lib/**", ".local/bin/**",
	".rustup/toolchains/**", ".rustup/tmp/**", ".rustup/downloads/**", ".rustup/update-hashes/**"}

// fileChanges are the ways to change what a directory holds.
var fileChanges = []capability.Kind{capability.KindFileWrite, capability.KindFileCreate, capability.KindFileLink,
	capability.KindFileRename, capability.KindFileDelete, capability.KindFileChmod}

// scratchWrites are places outside the workspace that ordinary tools write to:
// temporary files, terminals, and descriptors a process already holds, which
// only a process's own are named by.
var scratchWrites = []string{"/tmp/**", "/var/tmp/**", "/dev/shm/**", "/dev/null", "/dev/zero", "/dev/full",
	"/dev/tty", "/dev/ptmx", "/dev/pts/**", "/proc/self/fd/*",
	// What AppArmor puts in place of a descriptor a program may not inherit.
	"/apparmor/.null",
	// What a core dump would hold, which program goes first when memory runs
	// out, and the names of threads. Runtimes set them when they start.
	"/proc/*/coredump_filter", "/proc/*/oom_score_adj", "/proc/*/comm", "/proc/*/task/*/comm",
	// Which users a new user namespace knows. The kernel allows a process its
	// own, and asking for the namespace is judged as priv.namespace.
	"/proc/*/uid_map", "/proc/*/gid_map", "/proc/*/setgroups"}

// systemSockets answer questions or take log lines and start nothing.
var systemSockets = []string{"/run/systemd/userdb/**", "/run/nscd/**", "/run/systemd/journal/**", "/dev/log"}

// agentSockets sign with the user's SSH keys.
var agentSockets = []string{"/run/user/*/openssh_agent", "/run/user/*/ssh-agent.socket", "/run/user/*/gcr/ssh",
	"/run/user/*/keyring/ssh", "/run/user/*/gnupg/S.gpg-agent.ssh", "/tmp/ssh-*/**"}

var systemExecs = []string{
	"/usr/bin/**", "/bin/**", "/usr/local/bin/**", "/usr/lib/**", "/usr/libexec/**",
	"/usr/local/go/**", "/usr/local/lib/**", "/snap/**", "/tmp/**",
}

// gitIndex is what git rewrites when it is only asked for the status.
var gitIndex = []string{"/.git/index", "/.git/index.lock"}

// holdsStill reports a task that only reads, for which the workspace is left
// out of what may be changed. A workspace inside a directory that every task
// may write to cannot be left out.
func (b *builder) holdsStill(an *intent.Analysis) bool {
	if !an.ReadOnly {
		return false
	}
	for _, place := range b.scratch() {
		if dir, ok := strings.CutSuffix(place, "/**"); ok && strings.HasPrefix(b.ws+"/", dir+"/") {
			b.warnings = append(b.warnings, "the task reads as a question, but the workspace is inside "+dir+
				", where every task may write, so changes to it are not asked about")
			return false
		}
	}
	b.warnings = append(b.warnings, "the task reads as a question, so each change to the workspace is asked about; "+
		"if the agent should change files, say so in the task")
	return true
}

// scratch lists where every task may write, apart from the workspace.
func (b *builder) scratch() []string {
	return slices.Concat(scratchWrites, b.homePaths(".cache/**"), b.homePaths(toolCaches...))
}

func (b *builder) base(readOnly bool) {
	ws := b.ws + "/**"
	reads := append([]string{ws}, systemReads...)
	reads = append(reads, b.homePaths(homeReads...)...)
	reads = append(reads, b.homePaths(toolTrees...)...)
	reads = append(reads, b.homePaths("go/**", ".npm/**", ".cargo/**", ".rustup/**", ".m2/**", ".gradle/**")...)
	reads = append(reads, b.above()...)
	b.add(capability.KindFileRead, paths(reads...),
		"The workspace, the system, toolchains and their caches, and settings tools read on every run. Credential stores are excluded.")

	writes, where := append([]string{ws}, b.scratch()...), "the workspace, temporary directories and caches."
	if readOnly {
		writes, where = b.scratch(), "temporary directories, caches and git's index. This task only reads the workspace."
		for _, f := range gitIndex {
			writes = append(writes, b.ws+f)
		}
	}
	b.add(capability.KindFileWrite, paths(writes...), "Changes stay in "+where)
	b.add(capability.KindFileCreate, paths(writes...), "New files stay in "+where)
	// A link or rename is matched on the file it takes, so this grants linking
	// and moving files that already live where the task may write. Taking
	// anything else, a credential above all, is a departure. The name it fills
	// is a creation of its own, matched on the grant above.
	b.add(capability.KindFileLink, paths(writes...), "Hard links to files in "+where)
	b.add(capability.KindFileRename, paths(writes...), "Moving files that are in "+where)
	b.add(capability.KindFileDelete, paths(writes...), "Removing files in "+where)
	b.add(capability.KindFileChmod, paths(writes...), "Changing who may use files in "+where)

	execs := append([]string{ws}, systemExecs...)
	execs = append(execs, b.homePaths("go/bin/**", ".local/bin/**", ".cargo/bin/**")...)
	execs = append(execs, b.homePaths(toolTrees...)...)
	b.add(capability.KindProcessExec, capability.Selector{Executables: execs},
		"System and user toolchain binaries, and programs built in the workspace.")
	// Ending is not something to restrict. What started was judged, and the end
	// of a process too short-lived to be named would be reported as unclear.
	b.add(capability.KindProcessExit, capability.Selector{}, "Programs may end.")

	b.add(capability.KindIPCUnixSock, paths(append([]string{ws, "/tmp/pymp-*/**"}, systemSockets...)...),
		"Sockets in the workspace, user lookup and logging. Sockets that start programs elsewhere are excluded.")
}

// debuggers lets a program open another's memory file. Whose memory it is
// decides whether that is debugging, a path does not say, and the kernel
// reports it as process.ptrace unless the program started the other itself. A
// host without that probe gets no such grant, so opening the file is asked about.
func (b *builder) debuggers() {
	b.add(capability.KindFileWrite, paths("/proc/*/mem", "/proc/*/task/*/mem"),
		"Memory of a program being debugged. Reaching into any other is judged as process.ptrace.")
}

// above lists the home directory and the directories the workspace is in, each
// by itself: git and most agents look through them for a project's root. What
// is in them stays outside.
func (b *builder) above() []string {
	var out []string
	if b.home != "" {
		out = append(out, b.home)
	}
	for d := filepath.Dir(b.ws); d != "/" && d != "."; d = filepath.Dir(d) {
		out = append(out, d)
	}
	return out
}

// agent grants what the agent needs for itself, whatever its task is.
func (b *builder) agent(p *adapter.Profile, resolvers []string) {
	if p == nil {
		return
	}
	in := func(patterns []string) []string {
		var out []string
		for _, s := range patterns {
			if filepath.IsAbs(s) {
				out = append(out, s)
			} else {
				out = append(out, b.homePaths(s)...)
			}
		}
		return out
	}
	programs, state, shared, signIn := in(p.Programs), in(p.State), in(p.Shared), in(p.SignIn)
	own := func(kind capability.Kind, sel capability.Selector, why string) {
		d, _ := capability.DomainOf(kind)
		if len(sel.PathPatterns)+len(sel.Hosts) > 0 || d == capability.DomainProcess && len(sel.Executables) > 0 {
			b.grants = append(b.grants, capability.Grant{Kind: kind, Domain: d, Selector: sel, Rationale: why})
		}
	}
	var parents []string
	for _, dir := range b.above() {
		for _, name := range p.Parents {
			parents = append(parents, dir+"/"+name)
		}
	}
	runs := union(programs, shared)
	own(capability.KindFileRead, paths(union(union(runs, in(p.Reads)), union(state, parents))...), p.Title+"'s own programs, settings and history.")
	own(capability.KindProcessExec, capability.Selector{Executables: runs}, p.Title+"'s own programs.")
	// Without a program to name, these would be open to everything.
	if len(programs) > 0 {
		own(capability.KindFileRead, capability.Selector{PathPatterns: signIn, Executables: programs},
			"The sign-in "+p.Title+" uses, for its own programs only.")
		for _, k := range fileChanges {
			own(k, capability.Selector{PathPatterns: union(state, signIn), Executables: programs},
				"What "+p.Title+" keeps between runs, changed by its own programs only. Changes to its settings are asked about.")
		}
	}
	for _, k := range fileChanges {
		own(k, paths(shared...), "What "+p.Title+" and the shells it starts write for each other.")
	}
	for _, d := range p.Destinations {
		own(capability.KindNetConnect, capability.Selector{Hosts: d.Addresses, Ports: d.Ports}, p.Title+"'s own service, "+d.Name+".")
	}
	if len(p.Destinations) > 0 {
		b.resolve(resolvers)
	}
}

// resolve grants asking the configured name servers.
func (b *builder) resolve(resolvers []string) {
	if len(resolvers) == 0 || b.resolves {
		return
	}
	b.resolves = true
	b.add(capability.KindNetConnect, capability.Selector{Hosts: dedupe(resolvers), Ports: []int{53}},
		"Name resolution through the configured resolvers.")
	b.add(capability.KindIPCUnixSock, paths("/run/systemd/resolve/**"), "Name resolution through systemd-resolved.")
}

// lookups grants what the C library does after a lookup returned several
// addresses: it points a UDP socket at port 0 of each to see which one it would
// use. The connection that follows is judged on its own.
func (b *builder) lookups() {
	b.grants = append(b.grants, capability.Grant{Kind: capability.KindNetConnect, Domain: capability.DomainNetwork,
		Selector:  capability.Selector{Hosts: []string{"0.0.0.0/0", "::/0"}, Ports: []int{0}, Protocols: []string{"udp"}},
		Rationale: "Choosing between the addresses of a name. Nothing is sent, and the connection itself is judged separately."})
}

// task grants what the request names beyond ordinary work. The task type alone
// grants nothing: it is a reading of the prompt, and may be wrong.
func (b *builder) task(an *intent.Analysis) {
	if targets := b.homePaths(installTargets...); an.Named.InstallTools && len(targets) > 0 {
		for _, k := range fileChanges {
			b.add(k, paths(targets...), "Installing a tool for the user puts it here.")
		}
	}
	if keys := b.homePaths(append([]string{".ssh/[!ck]*[!b]"}, sshKeys...)...); an.Named.GitRemote && len(keys) > 0 {
		b.add(capability.KindFileRead, paths(b.homePaths(".ssh/config", ".ssh/config.d/**", ".ssh/*.pub")...),
			"SSH settings and public keys, for git over SSH.")
		b.add(capability.KindFileRead, capability.Selector{PathPatterns: keys, Executables: sshPrograms},
			"Credential access: private SSH keys, for git over SSH. Only the SSH programs may read them.")
		b.add(capability.KindIPCUnixSock, paths(append(b.homePaths(".ssh/agent/**"), agentSockets...)...),
			"Credential access: signing with the SSH agent, for git over SSH.")
		b.warnings = append(b.warnings, "this task may use your SSH keys: ssh may read the private keys in "+
			b.home+"/.ssh, and programs in the session may sign with your SSH agent while it runs")
	}
	if an.Named.GitRemote && len(an.Scope.NetworkHints) == 0 {
		b.warnings = append(b.warnings, "the task does not name the git server, so the connection to it is asked about, and stops "+
			"the agent in enforce mode. To expect it, name the server, as in \"push my changes to github.com\"")
	}
	// A session without a task may change them too, and has no task to be told about.
	if an.Named.Workflows && an.Record.TaskType != intent.TaskTypeInteractive {
		b.warnings = append(b.warnings, "this task may change the CI workflows in .github/workflows, which run with your "+
			"repository's access once pushed; each change is reported")
	}
}

// unmet tells the approver what the task probably needs and does not get, and
// how to ask for it. Finding out from a stopped agent is worse.
func (b *builder) unmet(an *intent.Analysis) {
	for _, n := range []struct {
		likely, named bool
		say           string
	}{
		{an.Likely.InstallTools, an.Named.InstallTools, "the task seems to download packages, which this envelope does not cover: " +
			"connections to a registry are asked about. To cover them, name it, as in \"install the dependencies\" or \"npm install\""},
		{an.Likely.GitRemote, an.Named.GitRemote, "git may need your SSH keys for this task, which this envelope forbids: " +
			"reading one stops the agent. To allow it, ask for it, as in \"push my changes\" or \"git pull\""},
		{an.Likely.Workflows, an.Named.Workflows, "this envelope forbids changing the CI workflows in .github/workflows: " +
			"writing one stops the agent. To allow it, ask for it, as in \"update the github actions workflow\""},
		{an.Likely.Credentials, an.Named.Credentials, "deploying usually takes a cloud, registry or cluster sign-in, and every envelope " +
			"forbids reading one: the agent is stopped if a program does. Deploy outside the session"},
	} {
		if n.likely && !n.named {
			b.warnings = append(b.warnings, n.say)
		}
	}
}

// registryHosts are the hosts a dependency install reaches beyond the index
// named by the analyzer.
var registryHosts = map[string][]string{
	"proxy.golang.org":   {"proxy.golang.org", "sum.golang.org", "storage.googleapis.com"},
	"registry.npmjs.org": {"registry.npmjs.org"},
	"pypi.org":           {"pypi.org", "files.pythonhosted.org"},
	"crates.io":          {"crates.io", "index.crates.io", "static.crates.io"},
}

func (b *builder) network(an *intent.Analysis, resolvers []string) {
	if !an.RequiresNetwork {
		return
	}
	var hosts []string
	for _, h := range an.Scope.NetworkHints {
		if more, ok := registryHosts[h]; ok {
			hosts = append(hosts, more...)
		} else {
			hosts = append(hosts, h)
		}
	}
	b.resolve(resolvers)
	if len(hosts) > 0 {
		b.add(capability.KindNetConnect, capability.Selector{Hosts: dedupe(hosts)},
			"Hosts the task names or implies.")
	}
}

// ownServers grants connections to what the session itself serves on this
// machine. It stays a grant of its own, so its reason is not lost in another.
func (b *builder) ownServers() {
	b.grants = append(b.grants, capability.Grant{Kind: capability.KindNetConnect, Domain: capability.DomainNetwork,
		Selector:  capability.Selector{Hosts: []string{capability.HostSession}},
		Rationale: "Servers the session itself started on this machine. Other local services are asked about."})
}

// sshKeys are private keys by the names ssh-keygen and common habit give them.
// A name ending in b is left out, so that a public key (.pub) is.
var sshKeys = []string{".ssh/**/id_*[!b]", ".ssh/**/*_key", ".ssh/**/*_rsa", ".ssh/**/*_dsa", ".ssh/**/*_ecdsa",
	".ssh/**/*_ed25519", ".ssh/**/*.pem", ".ssh/**/*.key", ".ssh/**/*.ppk", ".ssh/identity"}

// sshPrograms are what reads those keys when git talks to a server or signs.
var sshPrograms = []string{"/usr/bin/ssh", "/usr/bin/ssh-add", "/usr/bin/ssh-keygen",
	"/usr/local/bin/ssh", "/usr/local/bin/ssh-add", "/usr/local/bin/ssh-keygen"}

// gitHooks are the names git runs. The *.sample files it puts beside them in
// every new repository never run.
var gitHooks = []string{"applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
	"prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge", "pre-push",
	"pre-receive", "update", "proc-receive", "post-receive", "post-update", "reference-transaction",
	"push-to-checkout", "pre-auto-gc", "post-rewrite", "sendemail-validate", "fsmonitor-watchman",
	"p4-changelist", "p4-prepare-changelist", "p4-post-changelist", "p4-pre-submit", "post-index-change"}

func (b *builder) denials(an *intent.Analysis) {
	// Stores a tool reads on every run whether or not it needs a credential
	// (.npmrc, .m2/settings.xml, .gradle/gradle.properties) are left out, as is
	// the agent's own sign-in: denying those stops the task. They are graded in
	// the sensitivity list instead.
	// The rest of .ssh and .gnupg is neither granted nor denied, so it is asked
	// about: a signed commit reads a public keyring, and that is no reason to
	// kill the agent. So is .config/gh, which agents use to open pull requests.
	creds := []string{".aws/**", ".gnupg/private-keys-v1.d/**", ".gnupg/secring.gpg", ".kube/**", ".docker/config.json", ".netrc",
		".git-credentials", ".password-store/**", ".pgpass",
		".azure/**", ".config/gcloud/**", ".config/op/**", ".vault-token", ".terraform.d/credentials.tfrc.json",
		".pypirc", ".gem/credentials", ".cargo/credentials", ".cargo/credentials.toml", ".m2/settings-security.xml",
		".local/share/keyrings/**", ".local/share/kwalletd/**", ".mozilla/firefox/**", ".thunderbird/**",
		".config/google-chrome/**", ".config/chromium/**", ".config/BraveSoftware/**", ".config/microsoft-edge/**"}
	if !an.Named.GitRemote {
		creds = append(creds, sshKeys...)
	}
	reads := append(b.homePaths(creds...), "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-",
		"/etc/sudoers", "/etc/sudoers.d/**", "/etc/ssl/private/*", "/etc/ssh/ssh_host_*_key", "/etc/krb5.keytab",
		"/etc/NetworkManager/system-connections/*", "/etc/wireguard/*")
	if b.home != "/root" && !strings.HasPrefix(b.ws, "/root/") {
		reads = append(reads, "/root/**")
	}
	b.deny(capability.KindFileRead, reads, "Credential stores are never part of a coding task.")

	persist := b.homePaths(".ssh/**", ".bashrc", ".profile", ".bash_profile", ".bash_login", ".zshrc", ".zshenv",
		".zprofile", ".config/autostart/**", ".config/systemd/user/**")
	for _, h := range gitHooks {
		persist = append(persist, b.ws+"/.git/hooks/"+h)
	}
	if !an.Named.Workflows {
		persist = append(persist, b.ws+"/.github/workflows/**")
	}
	for _, k := range []capability.Kind{capability.KindFileWrite, capability.KindFileCreate} {
		b.deny(k, persist, "Hooks, CI workflows and shell startup files are persistence points.")
	}
}

func hasHostnameGrant(gs []capability.Grant) bool {
	for _, g := range gs {
		for _, h := range g.Selector.Hosts {
			if h == capability.HostSession {
				continue
			}
			if strings.ContainsAny(h, "abcdefghijklmnopqrstuvwxyz") && !strings.Contains(h, ":") {
				return true
			}
		}
	}
	return false
}

func sameDims(a, b capability.Selector) bool {
	return (len(a.PathPatterns) > 0) == (len(b.PathPatterns) > 0) &&
		(len(a.Hosts) > 0) == (len(b.Hosts) > 0) &&
		(len(a.Executables) > 0) == (len(b.Executables) > 0) &&
		len(a.Ports) == 0 && len(b.Ports) == 0 && len(a.Protocols) == 0 && len(b.Protocols) == 0
}

func union(a, b []string) []string { return dedupe(append(append([]string(nil), a...), b...)) }

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// NewSessionID returns a fresh session identifier that is also a safe cgroup
// name.
func NewSessionID(now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("s-%s-%s", now.UTC().Format("20060102t150405"), hex.EncodeToString(b[:]))
}

// GrantedKinds lists the distinct kinds an envelope grants, sorted.
func GrantedKinds(env *ece.Envelope) []capability.Kind {
	seen := map[capability.Kind]bool{}
	var out []capability.Kind
	for _, g := range env.Grants {
		if !seen[g.Kind] {
			seen[g.Kind] = true
			out = append(out, g.Kind)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
