//go:build linux && ebpf

package telemetry

// The loader: eBPF object lifecycle over libbpfgo.
//
// This is the implementation the package doc names — "The kernel side is
// compiled from C (bpf/*.bpf.c) and loaded with libbpfgo" — behind the Loader
// interface, which exists "so libbpfgo can be swapped without touching the
// collector, and so tests can exercise collector logic without a kernel".
//
// # What it does not do
//
// It does not decode. Loader.RingBuffer is declared to return "the raw record
// stream", and that is what comes out of it: bytes, in the order the kernel
// wrote them, handed to whatever the caller chooses. Decoder is the only thing
// in this package that assigns meaning to those bytes, and putting a decode
// call in here would give the system two places where kernel bytes become Go
// values — which is the exact duplication internal/telemetry/abi exists to
// prevent.
//
// It also does not filter. That is in the kernel, in bpf/allseer.bpf.c, and the
// user-to-kernel half of it is UpdateMap. A loader that dropped events by
// cgroup after reading them would be paying the cost the map exists to avoid:
// "an untracked process should cost a lookup and a return, not a ring buffer
// reservation, a wakeup, a decode and a discard".
//
// It holds no session state, makes no policy decision, and knows nothing about
// capabilities. Collector owns all of that (M6).
//
// # Lifetime
//
// One BPFLoader owns one libbpf object. Load opens and loads it; Attach adds
// links; RingBuffer starts a poll goroutine per map; DetachAll drops the links
// but keeps the object loaded, so a session can be detached and re-attached
// without reloading; Close tears down everything and cannot be undone.
//
// Every method is safe to call concurrently. DetachAll and Close are idempotent,
// because a shutdown path that has to remember whether it already ran is a
// shutdown path that double-frees under a signal.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	bpf "github.com/aquasecurity/libbpfgo"

	"github.com/stringNameMahin/ALLSEER/internal/telemetry/abi"
)

const (
	// ringBufferPollMS is how long libbpf waits in epoll before checking
	// whether it has been asked to stop. It bounds shutdown latency and
	// nothing else: a record wakes the poll immediately.
	ringBufferPollMS = 300

	// rawEventChannelSize buffers records between the poll goroutine and the
	// consumer.
	//
	// Config.EventChannelSize is deliberately not used for this. It is
	// documented as bounding "the user-space buffer between decode and the
	// pipeline", which is the channel downstream of Decoder, not this one, and
	// borrowing it here would silently give one knob two meanings.
	//
	// Some buffering is required rather than merely nice: libbpfgo's poll
	// goroutine sends from inside the libbpf callback, so a full channel stalls
	// the drain of the kernel ring, and a stalled drain is how records are lost
	// — the loss pkg/event.Event.Dropped reports. That this is a compiled-in
	// constant and not configurable is a real gap; see the TODO at the end of
	// this file.
	rawEventChannelSize = 1024
)

// BPFLoader implements Loader over libbpfgo.
type BPFLoader struct {
	cfg     Config
	decoder Decoder

	mu       sync.Mutex
	module   *bpf.Module
	links    map[string]*bpf.BPFLink
	ringBufs map[string]*bpf.RingBuffer
	closed   bool

	// loaded is which programs the loaded object actually carries, recorded at
	// Load. A subset when the kernel refused a family.
	loaded map[string]bool

	// attachErrs is why an attach failed, kept because the failure is the
	// report. A probe that did not attach is a blind spot, and a blind spot
	// with no reason attached cannot be acted on.
	attachErrs map[string]string

	// disabled names programs this load left out of the kernel, with the
	// reason. Never a floor program: without the floor, Load fails.
	disabled map[string]string
}

var _ Loader = (*BPFLoader)(nil)

// NewLoader returns a loader for the given configuration.
//
// The decoder is taken rather than constructed so the startup layout check
// compares the object against the decoder that will actually read it. Passing
// nil uses this build's decoder, which is the same thing said differently, but
// a caller that has swapped the decoder should not get the check silently
// applied to a different one.
func NewLoader(cfg Config, decoder Decoder) *BPFLoader {
	if decoder == nil {
		decoder = NewDecoder()
	}
	return &BPFLoader{
		cfg:        cfg,
		decoder:    decoder,
		links:      make(map[string]*bpf.BPFLink),
		ringBufs:   make(map[string]*bpf.RingBuffer),
		loaded:     make(map[string]bool),
		attachErrs: make(map[string]string),
		disabled:   make(map[string]string),
	}
}

// Load reads a compiled eBPF object and prepares its programs.
//
// The order is deliberate and is the point of doing this here rather than in
// the collector. Both preconditions are established before anything reaches the
// kernel, because both describe a daemon that would otherwise run, attach
// cleanly, and observe nothing:
//
//  1. A cgroup2 hierarchy exists. The probes filter on
//     bpf_get_current_cgroup_id(), and without the unified hierarchy that value
//     names nothing user space can put in the filter map.
//
//  2. The object's record layout matches this binary's decoder, read out of the
//     object's BTF. internal/telemetry/abi calls the loader "the only point at
//     which a mismatch costs nothing — no probes are running and no events have
//     been believed".
//
//  3. The object was compiled against the same ALLSEER_ABI_VERSION this binary
//     decodes, read out of the read-only `allseer_abi_version` global in its
//     .rodata. The pair to (2) rather than a repeat of it: a size comparison
//     cannot see a layout that kept its size and changed meaning, which is the
//     case bpf/include/allseer_event.h says "decode[s] without complaint into
//     confident nonsense".
//
// All three happen before bpf.NewModuleFromFile, so an object that fails any of
// them is never opened, never loaded, and cannot be attached: Attach requires a
// module, and Load leaves none behind when it returns an error.
//
// The context is honoured at entry only. libbpf's open and load are synchronous
// C calls with no cancellation, and returning early while they run would leave
// an object nobody owns.
func (l *BPFLoader) Load(ctx context.Context, objectPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	switch {
	case l.closed:
		return ErrClosed
	case l.module != nil:
		return ErrAlreadyLoaded
	}

	if _, err := requireCgroupV2(); err != nil {
		return err
	}
	if err := checkRecordLayout(objectPath, l.decoder.EventSize()); err != nil {
		return err
	}
	if err := checkABIVersion(objectPath, abi.ABIVersion); err != nil {
		return err
	}
	if err := CheckRingBufferSize(l.cfg.RingBufferSize); err != nil {
		return err
	}

	module, err := l.openLocked(objectPath)
	if err != nil {
		return err
	}
	if err := module.BPFLoadObject(); err != nil {
		module.Close()

		// libbpf fails the whole object for one refused program, so a kernel
		// without the BTF for one fentry hook, or whose verifier refuses one
		// program, would govern nothing. Instead the families it refuses are
		// left out and reported, and the rest loads. The first error is what
		// gets reported when nothing loads: it is the reason, and a later
		// attempt must not replace it with a less informative one.
		degraded, left, rerr := l.loadDegraded(objectPath, err)
		if rerr != nil {
			return rerr
		}
		l.module = degraded
		for name, why := range left {
			l.disabled[name] = why
		}
		l.recordLoadedLocked()
		return nil
	}

	l.module = module
	l.recordLoadedLocked()
	return nil
}

// openLocked opens the object and applies everything that must happen before
// it loads.
func (l *BPFLoader) openLocked(objectPath string) (*bpf.Module, error) {
	module, err := bpf.NewModuleFromFile(objectPath)
	if err != nil {
		return nil, fmt.Errorf("telemetry: opening BPF object %s: %w", objectPath, err)
	}

	// Between open and load is the only window in which a map can be resized:
	// after load it exists in the kernel at whatever size it was created with.
	if err := resizeRingBuffer(module, l.cfg.RingBufferSize); err != nil {
		module.Close()
		return nil, err
	}

	// The same window, for the same reason. .rodata becomes a frozen map at
	// load, so a value written after it is a value written to something the
	// kernel will refuse, and one written before it is a constant the verifier
	// can fold.
	if err := applyForceWakeup(module, l.cfg.RingbufForceWakeup); err != nil {
		module.Close()
		return nil, err
	}
	return module, nil
}

// loadDegraded converges on the largest set of probe families the kernel
// loads, after the whole object failed with first. The unit is the family,
// never the program: half of an enter/exit pair fills scratch and emits
// nothing. The floor is never left out, so a kernel refusing it fails here.
// It returns the module and the programs it left out, with why.
func (l *BPFLoader) loadDegraded(objectPath string, first error) (*bpf.Module, map[string]string, error) {
	var units []string
	programs := map[string][]string{}
	for _, f := range AllProbeFamilies() {
		if f.Floor {
			continue
		}
		programs[f.Name] = f.Programs
		units = append(units, f.Name)
	}

	// Each attempt reopens the object: a module whose load failed cannot be
	// loaded again. The last one that loads is the one kept.
	var kept *bpf.Module
	load := func(out map[string]bool) error {
		module, err := l.openLocked(objectPath)
		if err != nil {
			// Not %w: an errno from reopening is not the kernel refusing a
			// family, and must not read as one.
			return fmt.Errorf("telemetry: reopening BPF object %s: %s", objectPath, err)
		}
		for f := range out {
			for _, name := range programs[f] {
				prog, err := module.GetProgram(name)
				if err != nil {
					continue
				}
				if err := prog.SetAutoload(false); err != nil {
					module.Close()
					return fmt.Errorf("telemetry: leaving %s unloaded: %s", name, err)
				}
			}
		}
		if err := module.BPFLoadObject(); err != nil {
			module.Close()
			return err
		}
		if kept != nil {
			kept.Close()
		}
		kept = module
		return nil
	}
	why, err := degradeFamilies(units, first, load)
	if err != nil {
		if kept != nil {
			kept.Close()
		}
		return nil, nil, fmt.Errorf("telemetry: loading BPF object %s: %w", objectPath, err)
	}
	left := map[string]string{}
	for f, e := range why {
		for _, name := range programs[f] {
			left[name] = "not loaded: the kernel refused the " + f + " family: " + e.Error()
		}
	}
	return kept, left, nil
}

// recordLoadedLocked notes which of the object's programs are present.
//
// Asked per known program rather than by iterating the module, so a program the
// object gained without this table hearing about it does not quietly become
// coverage. The staleness test is what keeps the table honest.
func (l *BPFLoader) recordLoadedLocked() {
	for _, d := range AllProbes() {
		if _, disabled := l.disabled[d.Name]; disabled {
			// Present in the object and absent from the kernel. GetProgram
			// still finds it, so the disabled set is the only thing that can
			// tell the difference.
			continue
		}
		if _, err := l.module.GetProgram(d.Name); err == nil {
			l.loaded[d.Name] = true
		}
	}
}

// resizeRingBuffer applies Config.RingBufferSize to the events map.
//
// A zero size keeps ALLSEER_RINGBUF_BYTES, the value compiled into the object.
// That is the documented default rather than a silent fallback: allseer_maps.h
// calls it "the compiled-in default and the loader is expected to override it
// from telemetry.Config.RingBufferSize before load, which is the only point at
// which a ring buffer can be resized".
//
// The size is validated by Load before anything is opened; this applies it.
func resizeRingBuffer(module *bpf.Module, size int) error {
	if size == 0 {
		return nil
	}

	m, err := module.GetMap(MapEvents)
	if err != nil {
		return fmt.Errorf("telemetry: map %q: %w", MapEvents, err)
	}
	if err := m.SetMaxEntries(uint32(size)); err != nil {
		return fmt.Errorf("telemetry: sizing map %q to %d bytes: %w", MapEvents, size, err)
	}
	return nil
}

// RODataForceWakeup is the read-only global bpf/allseer.bpf.c reads its
// notification policy from.
//
// Exported so a test can assert the name against the object rather than
// against a copy of it: a rename on the C side that this constant did not
// follow would otherwise be a silently ignored setting, which for an
// experimental control is the same failure the harness exists to avoid.
const RODataForceWakeup = "allseer_ringbuf_force_wakeup"

// applyForceWakeup writes Config.RingbufForceWakeup into the object's .rodata.
//
// False is not written at all. The object already declares zero, so writing it
// would be a no-op that could still fail — and failing to set a value equal to
// the one already there would refuse a load that had nothing wrong with it.
// Every production path leaves this false, so every production path skips this.
func applyForceWakeup(module *bpf.Module, force bool) error {
	if !force {
		return nil
	}
	if err := module.InitGlobalVariable(RODataForceWakeup, uint64(1)); err != nil {
		return fmt.Errorf("telemetry: setting %s=1: %w", RODataForceWakeup, err)
	}
	return nil
}

// Attach attaches a named program to its hook.
//
// The hook itself is not named here. libbpf derives it from the program's
// SEC(), so bpf/allseer.bpf.c stays the single place a probe's attach point is
// written down — which is what keeps ProbeInfo.AttachPoint describable from the
// object rather than from a table beside it.
func (l *BPFLoader) Attach(ctx context.Context, programName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if err := l.readyLocked(); err != nil {
		return err
	}
	if _, ok := l.links[programName]; ok {
		return fmt.Errorf("%w: %s", ErrAlreadyAttached, programName)
	}

	if reason, ok := l.disabled[programName]; ok {
		// GetProgram would succeed and the attach would fail with something
		// about a missing file descriptor, which says nothing about why.
		err := fmt.Errorf("telemetry: program %q was not loaded: %s", programName, reason)
		l.attachErrs[programName] = err.Error()
		return err
	}

	prog, err := l.module.GetProgram(programName)
	if err != nil {
		err = fmt.Errorf("telemetry: program %q: %w", programName, err)
		l.attachErrs[programName] = err.Error()
		return err
	}
	link, err := prog.AttachGeneric()
	if err != nil {
		err = fmt.Errorf("telemetry: attaching %q: %w", programName, err)
		l.attachErrs[programName] = err.Error()
		return err
	}

	delete(l.attachErrs, programName)
	l.links[programName] = link
	return nil
}

// Detach takes one program off its hook. The object stays loaded, so the program
// can be attached again.
func (l *BPFLoader) Detach(ctx context.Context, programName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.readyLocked(); err != nil {
		return err
	}
	link, ok := l.links[programName]
	if !ok {
		return nil
	}
	if err := link.Destroy(); err != nil {
		return fmt.Errorf("telemetry: detaching %q: %w", programName, err)
	}
	delete(l.links, programName)
	return nil
}

// SkippedRuns adds up how often the kernel left out a run of an attached program
// because the program was already running on that CPU. Kernels before 5.12 do
// not count it, and neither does this then.
func (l *BPFLoader) SkippedRuns() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.readyLocked() != nil {
		return 0
	}
	var total uint64
	for name := range l.links {
		prog, err := l.module.GetProgram(name)
		if err != nil {
			continue
		}
		total += recursionMisses(prog.FileDescriptor())
	}
	return total
}

// recursionMisses asks the kernel about one loaded program.
func recursionMisses(fd int) uint64 {
	const (
		objGetInfoByFD = 15
		// Where struct bpf_prog_info holds recursion_misses, and where it ends.
		offset, size = 208, 216
	)
	var info [size]byte
	attr := struct {
		fd, length uint32
		info       uint64
	}{uint32(fd), size, uint64(uintptr(unsafe.Pointer(&info[0])))}
	// The number of bpf(2), which package syscall does not know.
	number := uintptr(321)
	if runtime.GOARCH == "arm64" {
		number = 280
	}
	_, _, errno := syscall.Syscall(number, objGetInfoByFD, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	runtime.KeepAlive(&info)
	if errno != 0 {
		return 0
	}
	return binary.NativeEndian.Uint64(info[offset:])
}

// Probes reports per-program load and attach status, in declaration order.
//
// The loader owns this because the loader is what knows: which programs the
// object carried is a Load-time fact and which attached is an Attach-time one,
// and neither is recoverable afterwards from the kernel. Collector.Probes
// becomes a thin adapter over this rather than a second tally.
//
// Static fields come from the portable probe table, so a build without a kernel
// still knows what each probe would have observed.
func (l *BPFLoader) Probes() []ProbeInfo {
	l.mu.Lock()
	defer l.mu.Unlock()

	descs := AllProbes()
	out := make([]ProbeInfo, 0, len(descs))
	for _, d := range descs {
		_, attached := l.links[d.Name]
		out = append(out, ProbeInfo{
			Name:         d.Name,
			Family:       d.Family,
			Type:         d.Type,
			AttachPoint:  d.AttachPoint,
			Capabilities: capabilitiesFor([]ProbeDescriptor{d}),
			Loaded:       l.loaded[d.Name],
			Attached:     attached,
			Error:        l.probeErrorLocked(d.Name),
		})
	}
	return out
}

// Coverage reports what this loader's attached set can observe.
//
// The whole chain in one call: attached programs to complete families to
// observable capabilities. Pass the result to Coverage.Apply to record it on
// the catalog an envelope is validated against.
func (l *BPFLoader) Coverage() Coverage {
	return ComputeCoverage(l.Probes())
}

// RingBuffer returns the raw record stream for a named map.
//
// Raw is the contract. Each element is one ring buffer record exactly as the
// probe wrote it, which Decoder.Decode refuses unless it is EventSize() bytes.
// Nothing here inspects, reorders, or drops them.
//
// The channel is closed when the loader stops polling — DetachAll or Close — so
// a consumer ranging over it terminates rather than blocking on a stream that
// will never produce again.
func (l *BPFLoader) RingBuffer(ctx context.Context, mapName string) (<-chan []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if err := l.readyLocked(); err != nil {
		return nil, err
	}
	if _, ok := l.ringBufs[mapName]; ok {
		return nil, fmt.Errorf("%w: %s", ErrRingBufferExists, mapName)
	}

	records := make(chan []byte, rawEventChannelSize)
	rb, err := l.module.InitRingBuf(mapName, records)
	if err != nil {
		return nil, fmt.Errorf("telemetry: ring buffer %q: %w", mapName, err)
	}
	rb.Poll(ringBufferPollMS)

	l.ringBufs[mapName] = rb
	return records, nil
}

// UpdateMap writes a key/value into a BPF map.
//
// This is the user-to-kernel channel the Loader contract describes: it is how
// tracked_cgroups is populated, and so how kernel-side filtering is told what
// to let through. For that map the key is an allseer_cgroup_id_t — a
// little-endian __u64 on both supported targets, and the value is an
// allseer_tracked_t, the cgroup's count of lost records, which starts at zero.
// Presence of the key is what governs the cgroup.
//
// The widths are checked against what the loaded map declares, because that is
// the one check available: the signature is []byte on both sides and no
// compiler sees them together.
func (l *BPFLoader) UpdateMap(ctx context.Context, mapName string, key, value []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if err := l.readyLocked(); err != nil {
		return err
	}

	m, err := l.module.GetMap(mapName)
	if err != nil {
		return fmt.Errorf("telemetry: map %q: %w", mapName, err)
	}
	// The emptiness checks are not redundant with the width comparison. A ring
	// buffer map declares a zero-width key and value, so `events` satisfies
	// len(key) == m.KeySize() with an empty slice — and &key[0] on an empty
	// slice panics. Updating a ring buffer is meaningless in any case; this
	// refuses it with the error the caller can act on instead of a stack trace.
	if len(key) == 0 || len(value) == 0 || len(key) != m.KeySize() || len(value) != m.ValueSize() {
		return fmt.Errorf("%w: map %q takes a %d-byte key and a %d-byte value, got %d and %d",
			ErrMapValueSize, mapName, m.KeySize(), m.ValueSize(), len(key), len(value))
	}

	// The pointers are into Go byte slices holding no Go pointers, which is
	// what cgo permits to cross into C for the duration of the call.
	if err := m.Update(unsafe.Pointer(&key[0]), unsafe.Pointer(&value[0])); err != nil {
		return fmt.Errorf("telemetry: updating map %q: %w", mapName, err)
	}
	return nil
}

// DeleteMap removes a key from a BPF map.
//
// The other half of UpdateMap, and what DetachSession will be built on. The
// filter map's contract makes removal the only way to stop watching a cgroup:
// presence of the key is what governs it, so writing a zero over the entry
// would change nothing but its loss count.
//
// Deleting a key the map does not hold reports ErrMapKeyNotFound rather than
// nil. It is not an error the caller must treat as fatal — see the sentinel —
// but it is a different fact from a delete that removed something, and only the
// caller knows which of the two it expected.
//
// The key width is checked against the loaded map for the reason UpdateMap
// checks it: the signature is []byte, no compiler sees both sides, and a short
// key is read past by the kernel while a long one is truncated. A truncated
// cgroup ID names the wrong cgroup, and here that means un-tracking a session
// that is still running.
func (l *BPFLoader) DeleteMap(ctx context.Context, mapName string, key []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if err := l.readyLocked(); err != nil {
		return err
	}

	m, err := l.module.GetMap(mapName)
	if err != nil {
		return fmt.Errorf("telemetry: map %q: %w", mapName, err)
	}
	if len(key) == 0 || len(key) != m.KeySize() {
		return fmt.Errorf("%w: map %q takes a %d-byte key, got %d",
			ErrMapValueSize, mapName, m.KeySize(), len(key))
	}

	if err := m.DeleteKey(unsafe.Pointer(&key[0])); err != nil {
		// libbpfgo wraps the raw errno, so this is the one distinction worth
		// making here: the kernel says ENOENT for a key that was not in the
		// map, and that is a statement about the map rather than a failure of
		// the operation.
		if errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("%w: map %q", ErrMapKeyNotFound, mapName)
		}
		return fmt.Errorf("telemetry: deleting from map %q: %w", mapName, err)
	}
	return nil
}

// LookupMap returns the value a map holds for key, or ErrMapKeyNotFound.
func (l *BPFLoader) LookupMap(ctx context.Context, mapName string, key []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if err := l.readyLocked(); err != nil {
		return nil, err
	}
	m, err := l.module.GetMap(mapName)
	if err != nil {
		return nil, fmt.Errorf("telemetry: map %q: %w", mapName, err)
	}
	if len(key) == 0 || len(key) != m.KeySize() {
		return nil, fmt.Errorf("%w: map %q takes a %d-byte key, got %d",
			ErrMapValueSize, mapName, m.KeySize(), len(key))
	}
	v, err := m.GetValue(unsafe.Pointer(&key[0]))
	if errors.Is(err, syscall.ENOENT) {
		return nil, fmt.Errorf("%w: map %q", ErrMapKeyNotFound, mapName)
	}
	if err != nil {
		return nil, fmt.Errorf("telemetry: reading map %q: %w", mapName, err)
	}
	return v, nil
}

// ReadCounter returns a single-entry per-CPU counter map's value, summed across
// CPUs.
//
// This is the only way the loss of a record becomes visible. A record the ring
// buffer could not accept leaves nothing behind in the ring — the loss is the
// absence of a record — so the probe counts it where it happens and this reads
// the count. Nothing in RingBuffer can substitute: it reports what arrived, and
// what arrived is precisely the population that was not lost.
//
// # What it will read, and what it refuses
//
// The map must be a BPF_MAP_TYPE_PERCPU_ARRAY with one entry, a 4-byte key and
// an 8-byte value, which is what allseer_maps.h declares ringbuf_drops as.
// Anything else is refused with ErrNotACounter rather than read, because a
// per-CPU lookup against a map that is not per-CPU comes back the wrong length
// and would be summed into a number that looks like a drop count.
//
// The kernel returns one 8-byte slot per possible CPU. Summing them is undoing
// the per-CPU representation, which is a property of the map type and so
// belongs to the layer that knows map types; it is not interpretation of the
// value, and this function assigns the total no meaning beyond "what the map
// says". What a drop *is* remains stated in one place, allseer_maps.h.
//
// # No reset
//
// Deliberately absent, not omitted for later. The counter is monotonic for the
// lifetime of the loaded object, which is what both of its readers need:
// SourceStats.DroppedEvents is cumulative by definition, and the per-record
// delta Event.Dropped wants is current minus last-observed — a subtraction the
// caller can do, and one that a reader resetting the counter would silently
// break for every other reader on the host.
func (l *BPFLoader) ReadCounter(ctx context.Context, mapName string) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if err := l.readyLocked(); err != nil {
		return 0, err
	}

	m, err := l.module.GetMap(mapName)
	if err != nil {
		return 0, fmt.Errorf("telemetry: map %q: %w", mapName, err)
	}
	const (
		counterKeySize   = 4 // allseer_drop_key_t
		counterValueSize = 8 // allseer_drop_count_t
	)
	if m.Type() != bpf.MapTypePerCPUArray ||
		m.MaxEntries() != 1 ||
		m.KeySize() != counterKeySize ||
		m.ValueSize() != counterValueSize {
		return 0, fmt.Errorf("%w: map %q is a %s with %d entries, a %d-byte key and a %d-byte value",
			ErrNotACounter, mapName, m.Type(), m.MaxEntries(), m.KeySize(), m.ValueSize())
	}

	// ALLSEER_DROP_KEY_RINGBUF, the only index the map has, as a 4-byte
	// allseer_drop_key_t. Not a parameter: ReadCounter's contract is a
	// single-entry map, and a caller choosing an index would be choosing among
	// slots that do not exist.
	slot := make([]byte, counterKeySize)

	// GetValue sizes the buffer for a per-CPU map itself, at
	// round_up(value_size, 8) * num_possible_cpus.
	raw, err := m.GetValue(unsafe.Pointer(&slot[0]))
	if err != nil {
		return 0, fmt.Errorf("telemetry: reading counter %q: %w", mapName, err)
	}
	if len(raw) == 0 || len(raw)%counterValueSize != 0 {
		return 0, fmt.Errorf("%w: map %q returned %d bytes, which is not a whole number of %d-byte per-CPU slots",
			ErrNotACounter, mapName, len(raw), counterValueSize)
	}

	var total uint64
	for off := 0; off+counterValueSize <= len(raw); off += counterValueSize {
		total += binary.NativeEndian.Uint64(raw[off:])
	}
	return total, nil
}

// DetachAll detaches every attached program and stops every ring buffer reader.
//
// The ring buffers go with the links deliberately. A reader left polling a map
// no probe writes to is not harmless: it is a channel that never closes and a
// consumer that never returns, which is how a shutdown hangs. The object stays
// loaded and the maps keep their contents, so Attach can be called again
// without reloading.
//
// Idempotent: with nothing attached it does nothing and reports no error.
func (l *BPFLoader) DetachAll(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.detachLocked()
}

func (l *BPFLoader) detachLocked() error {
	// Ring buffers first. Stopping a reader after its programs are gone is
	// fine; destroying the programs while a poll goroutine is mid-callback is
	// the ordering worth avoiding.
	for name, rb := range l.ringBufs {
		rb.Close()
		delete(l.ringBufs, name)
	}

	var errs []error
	for name, link := range l.links {
		if err := link.Destroy(); err != nil {
			errs = append(errs, fmt.Errorf("detaching %q: %w", name, err))
		}
		delete(l.links, name)
	}
	if len(errs) > 0 {
		return fmt.Errorf("telemetry: %w", errors.Join(errs...))
	}
	return nil
}

// Close detaches everything and releases the object.
//
// Idempotent, and safe on a loader that was never loaded. libbpfgo's
// Module.Close is neither — it calls bpf_object__close unconditionally — so the
// guard is here, where a daemon closing on a signal path it may reach twice can
// rely on it.
func (l *BPFLoader) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}
	l.closed = true

	err := l.detachLocked()
	if l.module != nil {
		l.module.Close()
		l.module = nil
	}
	return err
}

// readyLocked reports whether the loader can serve an operation that needs a
// loaded object. Callers hold l.mu.
func (l *BPFLoader) readyLocked() error {
	switch {
	case l.closed:
		return ErrClosed
	case l.module == nil:
		return ErrNotLoaded
	}
	return nil
}

// TODO(telemetry): Config has no field for the raw record channel's capacity,
// so rawEventChannelSize is compiled in. EventChannelSize is not it — that one
// is documented as sitting between decode and the pipeline — and the two have
// different consequences when they fill: the downstream one backs up into the
// decoder, this one stalls the kernel ring drain and loses records. Adding the
// field belongs with the collector, which is what will have to react to the
// loss.

// probeErrorLocked reports why a program is not running: the attach error when
// one was recorded, otherwise the reason it was never loaded. A program left
// out of the kernel has no attach to fail, so without this it would read as a
// program nobody asked for.
func (l *BPFLoader) probeErrorLocked(name string) string {
	if err := l.attachErrs[name]; err != "" {
		return err
	}
	return l.disabled[name]
}
