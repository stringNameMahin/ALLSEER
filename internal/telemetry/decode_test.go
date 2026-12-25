package telemetry

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/telemetry/abi"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry/resolve"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// What these tests can and cannot prove.
//
// They prove that the decoder reads the layout the generated ABI describes,
// that every event type it accepts maps to a capability the M1 catalog knows,
// that the types it refuses are refused for a stated reason, and that a
// malformed, truncated, oversized, or adversarial record produces an error
// rather than a plausible event.
//
// They prove **nothing** about what a kernel writes. No probe exists, none can
// be compiled on this host, and every record below is a byte pattern this file
// constructed. The question asked of the decoder is only whether it interprets
// the bytes it claims to interpret — the same limit internal/telemetry/abi
// states about itself, and for the same reason.

// --- record construction -------------------------------------------------------------
//
// Byte-order helpers matching the generated decoder's. NativeEndian on both
// sides is correct rather than convenient: the probe writes these bytes on the
// machine that reads them.

func put16(b []byte, off int, v uint16) { binary.NativeEndian.PutUint16(b[off:], v) }
func put32(b []byte, off int, v uint32) { binary.NativeEndian.PutUint32(b[off:], v) }
func put64(b []byte, off int, v uint64) { binary.NativeEndian.PutUint64(b[off:], v) }

// Signed variants: a constant conversion of a negative value to an unsigned
// type does not compile, and the negative values are the ones that matter. A
// syscall return is -errno, and reading it unsigned turns every failure into a
// large success.
func putI32(b []byte, off int, v int32) { binary.NativeEndian.PutUint32(b[off:], uint32(v)) }
func putI64(b []byte, off int, v int64) { binary.NativeEndian.PutUint64(b[off:], uint64(v)) }

// putStr writes a NUL-terminated string into a fixed-size field. The record is
// zero-filled, so the terminator is already there.
func putStr(b []byte, off int, s string) { copy(b[off:], s) }

// fill writes n bytes with no NUL anywhere in them: the truncation case the
// header describes, where a value filled its field and the rest was lost.
func fill(b []byte, off, n int) {
	for i := range n {
		b[off+i] = 'a'
	}
}

// newRecord returns a zeroed record of exactly one event type, carrying this
// build's ABI version.
//
// The version is stamped because a probe stamps it: bpf/allseer.bpf.c writes
// `e->version = ALLSEER_ABI_VERSION` into every record it reserves, and a
// helper that left it zero would be building records no probe produces and
// testing the decoder against a population it never sees. The refusal of a
// record that carries a *different* version is its own test below, and is the
// only place a record should be built without this one.
func newRecord(typ abi.EventType) []byte {
	b := make([]byte, abi.RecordSize)
	put32(b, abi.OffsetEventType, uint32(typ))
	put32(b, abi.OffsetEventVersion, abi.ABIVersion)
	return b
}

// newDecodableRecord is newRecord plus whatever else the type needs before the
// decoder will accept it at all.
//
// Only ALLSEER_EVT_PRIV_CHANGE needs anything: its payload carries a second
// discriminator, `operation`, whose zero is ALLSEER_PRIV_OP_UNKNOWN and is
// refused for the same reason ALLSEER_EVT_UNKNOWN is. The whole-record property
// tests below iterate every event type and are about what a *decoded* event
// carries, so they need a record that decodes rather than one that exercises
// that refusal — which is TestDecodeMapsEveryPrivilegeOperation's job.
func newDecodableRecord(typ abi.EventType) []byte {
	b := newRecord(typ)
	if typ == abi.EvtPrivChange {
		put32(b, abi.OffsetEventPayload+abi.OffsetPrivPayloadOperation, uint32(abi.OpSetuid))
	}
	return b
}

// Payload field offsets are relative to the union, which starts at
// OffsetEventPayload. Naming them once keeps the tests from repeating the
// arithmetic and getting it subtly wrong in one place.
const (
	offFileInode  = abi.OffsetEventPayload + abi.OffsetFilePayloadInode
	offFileDevice = abi.OffsetEventPayload + abi.OffsetFilePayloadDevice
	offFileBytes  = abi.OffsetEventPayload + abi.OffsetFilePayloadBytes
	offFileFlags  = abi.OffsetEventPayload + abi.OffsetFilePayloadFlags
	offFileMode   = abi.OffsetEventPayload + abi.OffsetFilePayloadMode
	offFilePath   = abi.OffsetEventPayload + abi.OffsetFilePayloadPath
	offFileDirfd  = abi.OffsetEventPayload + abi.OffsetFilePayloadDirfd
	offFilePFlags = abi.OffsetEventPayload + abi.OffsetFilePayloadPathFlags
	offFileDir    = abi.OffsetEventPayload + abi.OffsetFilePayloadDir
	offExecFlags  = abi.OffsetEventPayload + abi.OffsetExecPayloadFlags

	offNetSaddr    = abi.OffsetEventPayload + abi.OffsetNetPayloadSaddr
	offNetDaddr    = abi.OffsetEventPayload + abi.OffsetNetPayloadDaddr
	offNetBytes    = abi.OffsetEventPayload + abi.OffsetNetPayloadBytes
	offNetSport    = abi.OffsetEventPayload + abi.OffsetNetPayloadSport
	offNetDport    = abi.OffsetEventPayload + abi.OffsetNetPayloadDport
	offNetFamily   = abi.OffsetEventPayload + abi.OffsetNetPayloadFamily
	offNetProtocol = abi.OffsetEventPayload + abi.OffsetNetPayloadProtocol
	offNetSockType = abi.OffsetEventPayload + abi.OffsetNetPayloadSockType

	offExecArgc     = abi.OffsetEventPayload + abi.OffsetExecPayloadArgc
	offExecFilename = abi.OffsetEventPayload + abi.OffsetExecPayloadFilename
	offExecArgv     = abi.OffsetEventPayload + abi.OffsetExecPayloadArgv
)

// offArgv returns the offset of one argv row.
func offArgv(i int) int { return offExecArgv + i*abi.ArgLen }

func decode(t *testing.T, raw []byte) *event.Event {
	t.Helper()
	e, err := NewDecoder().Decode(raw)
	if err != nil {
		t.Fatalf("Decode: unexpected error: %v", err)
	}
	return e
}

// --- EventSize -----------------------------------------------------------------------
//
// The startup layout check compares this number against the size the loaded
// object reports. If it were written down here by hand rather than derived, the
// check would be comparing this file against itself.

func TestEventSizeIsTheGeneratedRecordSize(t *testing.T) {
	got := NewDecoder().EventSize()

	if got != abi.RecordSize {
		t.Errorf("EventSize() = %d, want abi.RecordSize = %d", got, abi.RecordSize)
	}
	if got != abi.SizeofEvent {
		t.Errorf("EventSize() = %d, want abi.SizeofEvent = %d", got, abi.SizeofEvent)
	}

	// The exact value, and the arithmetic behind it, pinned independently of
	// the generator. abi has the same assertion; having it on both sides means
	// a generator bug producing self-consistent nonsense fails here too.
	//
	// 2152 = 8 timestamp + 4 type + 4 ret + 4 version + 4 pad + 56 proc
	//      + 2072 payload union (the link payload, two names of PathMax 1024
	//      since ABI v8), counting version and its pad.
	const want = 2152
	if got != want {
		t.Errorf("EventSize() = %d, want %d (8 + 4 + 4 + 4 + 4 + %d + %d)",
			got, want, abi.SizeofProc, abi.SizeofPayload)
	}
	if abi.OffsetEventPayload+abi.SizeofPayload != got {
		t.Errorf("payload offset %d + union size %d = %d, want EventSize() = %d",
			abi.OffsetEventPayload, abi.SizeofPayload, abi.OffsetEventPayload+abi.SizeofPayload, got)
	}

	// A record of exactly this size is accepted, and it is the only size that
	// is. The two properties together are what make EventSize meaningful as a
	// startup check rather than as documentation.
	if _, err := NewDecoder().Decode(newRecord(abi.EvtProcExit)); err != nil {
		t.Errorf("a record of exactly EventSize() bytes was refused: %v", err)
	}
}

// --- the type-to-capability map --------------------------------------------------------

// Every event type, in one table: what it decodes to, or why it does not.
//
// Driven from abi.AllEventTypes() rather than from a list written here, so a
// type added to the header and regenerated into the ABI fails this test until
// somebody decides what it means. A new event type silently decoding to nothing
// is the drift the generated layer exists to prevent, arriving one level up.
func TestEveryEventTypeIsMapped(t *testing.T) {
	want := map[abi.EventType]struct {
		kind   capability.Kind
		domain capability.Domain
		err    error
	}{
		abi.EvtUnknown:    {err: ErrUnsetEventType},
		abi.EvtFileOpen:   {kind: capability.KindFileRead, domain: capability.DomainFilesystem},
		abi.EvtFileWrite:  {kind: capability.KindFileWrite, domain: capability.DomainFilesystem},
		abi.EvtFileUnlink: {kind: capability.KindFileDelete, domain: capability.DomainFilesystem},
		abi.EvtFileRename: {kind: capability.KindFileRename, domain: capability.DomainFilesystem},
		abi.EvtFileChmod:  {kind: capability.KindFileChmod, domain: capability.DomainFilesystem},
		abi.EvtProcExec:   {kind: capability.KindProcessExec, domain: capability.DomainProcess},
		abi.EvtProcExit:   {kind: capability.KindProcessExit, domain: capability.DomainProcess},
		abi.EvtNetConnect: {kind: capability.KindNetConnect, domain: capability.DomainNetwork},
		abi.EvtNetBind:    {kind: capability.KindNetBind, domain: capability.DomainNetwork},
		abi.EvtNetSend:    {kind: capability.KindNetSend, domain: capability.DomainNetwork},
		// A bare record has operation ALLSEER_PRIV_OP_UNKNOWN, so the type is
		// mapped and the *operation* is what refuses it. Which of the four
		// privilege kinds a filled record decodes to is
		// TestDecodeMapsEveryPrivilegeOperation.
		abi.EvtPrivChange: {err: ErrUnsetPrivOp},
		abi.EvtPtrace:     {kind: capability.KindProcessPtrace, domain: capability.DomainProcess},
		abi.EvtFileLink:   {kind: capability.KindFileLink, domain: capability.DomainFilesystem},
		// Judged as the file it makes.
		abi.EvtFileSymlink: {kind: capability.KindFileCreate, domain: capability.DomainFilesystem},
	}

	all := abi.AllEventTypes()
	if len(all) != len(want) {
		t.Fatalf("the ABI declares %d event types and this table covers %d; a type was added to "+
			"bpf/include/allseer_event.h and nobody decided what capability it exercises", len(all), len(want))
	}

	for _, typ := range all {
		exp, ok := want[typ]
		if !ok {
			t.Fatalf("event type %s is not in the expectation table", typ)
		}
		t.Run(typ.String(), func(t *testing.T) {
			e, err := NewDecoder().Decode(newRecord(typ))

			if exp.err != nil {
				if !errors.Is(err, exp.err) {
					t.Fatalf("err = %v, want %v", err, exp.err)
				}
				if e != nil {
					t.Error("a refused record returned an event; a caller that ignores the error " +
						"would get a decision out of a record the decoder could not interpret")
				}
				return
			}

			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if e.Capability != exp.kind {
				t.Errorf("Capability = %q, want %q", e.Capability, exp.kind)
			}
			if e.Domain != exp.domain {
				t.Errorf("Domain = %q, want %q", e.Domain, exp.domain)
			}

			// Domain is a denormalized copy of a fact the catalog owns, and the
			// decoder must never be the second place it is decided.
			catalogDomain, known := capability.DomainOf(e.Capability)
			if !known {
				t.Fatalf("capability %q is not in the catalog", e.Capability)
			}
			if e.Domain != catalogDomain {
				t.Errorf("Domain = %q but the catalog says %q", e.Domain, catalogDomain)
			}
		})
	}
}

// Every kind the decoder can emit is in the M1 catalog, is in the domain the
// mapping claims, and is reachable from CapabilitiesFor.
//
// The last part is what makes CapabilitiesFor safe for the daemon's coverage
// report: a kind decode can produce but the coverage list omits would show as
// an unobservable grant that is in fact observed, and the reverse would show as
// a control that does not exist.
func TestEveryDecodableKindIsInTheCatalog(t *testing.T) {
	for _, typ := range abi.AllEventTypes() {
		for _, k := range CapabilitiesFor(typ) {
			if err := capability.ValidateKind(k); err != nil {
				t.Errorf("%s maps to %v", typ, err)
			}
		}
	}

	// The refused type advertises nothing. A probe emitting it cannot make any
	// capability look covered.
	if got := CapabilitiesFor(abi.EvtUnknown); got != nil {
		t.Errorf("CapabilitiesFor(%s) = %v, want nil: this build refuses the type", abi.EvtUnknown, got)
	}

	// ALLSEER_EVT_PRIV_CHANGE is the second type whose kind its payload decides,
	// so its coverage list has to be exactly the set kindForPrivOp can return —
	// no more, or a grant reads as observed when nothing observes it, and no
	// less, or an observed capability reads as a blind spot. Derived from
	// abi.AllPrivOps() rather than restated, so an operation appended to the
	// header cannot widen the decoder without widening the coverage report.
	privAdvertised := make(map[capability.Kind]bool)
	for _, k := range CapabilitiesFor(abi.EvtPrivChange) {
		privAdvertised[k] = true
	}
	privProduced := make(map[capability.Kind]bool)
	for _, op := range abi.AllPrivOps() {
		k, err := kindForPrivOp(op)
		if err != nil {
			continue // ALLSEER_PRIV_OP_UNKNOWN produces nothing
		}
		privProduced[k] = true
		if !privAdvertised[k] {
			t.Errorf("%s decodes to %q, which CapabilitiesFor(%s) does not advertise",
				op, k, abi.EvtPrivChange)
		}
	}
	for k := range privAdvertised {
		if !privProduced[k] {
			t.Errorf("CapabilitiesFor(%s) advertises %q, which no operation decodes to",
				abi.EvtPrivChange, k)
		}
	}
	// Nor does a type outside the enum.
	if got := CapabilitiesFor(abi.EventType(9999)); got != nil {
		t.Errorf("CapabilitiesFor(unknown) = %v, want nil", got)
	}

	// Both connect answers are advertised, and nothing else is. AF_UNIX is
	// ipc.unixsocket and every other family is net.connect, so the coverage
	// list has to name exactly those two — one more would report a capability
	// as observable that no record decodes to, one fewer would hide one that
	// does.
	connAdvertised := make(map[capability.Kind]bool)
	for _, k := range CapabilitiesFor(abi.EvtNetConnect) {
		connAdvertised[k] = true
	}
	for _, family := range []uint16{0, 1, 2, 10, 17, 40, math.MaxUint16} {
		if got := kindForConnectFamily(family); !connAdvertised[got] {
			t.Errorf("family %d decodes to %q, which CapabilitiesFor(%s) does not advertise",
				family, got, abi.EvtNetConnect)
		}
	}
	for k := range connAdvertised {
		if k != capability.KindNetConnect && k != capability.KindIPCUnixSock {
			t.Errorf("CapabilitiesFor(%s) advertises %q, which no family decodes to",
				abi.EvtNetConnect, k)
		}
	}

	// Every open-flag combination the decoder can see resolves to a kind
	// CapabilitiesFor(EvtFileOpen) advertises. Exhaustive over the bits that
	// participate: the two access-mode bits and O_CREAT.
	advertised := map[capability.Kind]bool{}
	for _, k := range CapabilitiesFor(abi.EvtFileOpen) {
		advertised[k] = true
	}
	for flags := range uint32(0x80) {
		if got := kindForOpenFlags(flags); !advertised[got] {
			t.Fatalf("open flags %#x decode to %q, which CapabilitiesFor(EvtFileOpen) does not list", flags, got)
		}
	}
}

// --- filesystem events -----------------------------------------------------------------

func TestDecodeFileEventReadsEveryField(t *testing.T) {
	raw := newRecord(abi.EvtFileOpen)
	put64(raw, offFileInode, 710120)
	put64(raw, offFileDevice, 2049)
	putI64(raw, offFileBytes, 2410)
	put32(raw, offFileFlags, 0x241) // O_WRONLY|O_CREAT|O_TRUNC, carried verbatim
	put32(raw, offFileMode, 0o644)
	put32(raw, offFilePFlags, uint32(abi.AllseerPathInfo))
	put32(raw, offFileDirfd, uint32(0xFFFFFF9C)) // AT_FDCWD; ignored for an absolute path
	putStr(raw, offFileDir, "ignored/")
	putStr(raw, offFilePath, "/home/dev/project/src/index.js")

	e := decode(t, raw)

	if e.File == nil {
		t.Fatal("no file payload")
	}
	got := *e.File
	want := event.FilePayload{
		Path:             "/home/dev/project/src/index.js",
		Flags:            0x241,
		Mode:             0o644,
		Inode:            710120,
		Device:           2049,
		BytesTransferred: 2410,
	}
	if got != want {
		t.Errorf("file payload =\n  %+v\nwant\n  %+v", got, want)
	}

	// Resolution is enrichment. resolve.Observe refuses to fall back from
	// ResolvedPath to Path precisely so a pre-resolution path cannot reach
	// selector matching, and the decoder must not defeat that by filling it in.
	if e.File.ResolvedPath != "" {
		t.Errorf("ResolvedPath = %q; the decoder must not resolve paths", e.File.ResolvedPath)
	}
	if e.Network != nil || e.Exec != nil || e.Privil != nil {
		t.Error("a filesystem event carries a payload from another domain")
	}
}

// Opening with O_TRUNC empties the file, read-only or not.
func TestTruncatingOpenIsAWrite(t *testing.T) {
	const trunc, creat = 0x200, 0x40
	for flags, want := range map[uint32]capability.Kind{
		0: capability.KindFileRead, trunc: capability.KindFileWrite, trunc | creat: capability.KindFileCreate,
	} {
		raw := newRecord(abi.EvtFileOpen)
		put32(raw, offFileFlags, flags)
		putStr(raw, offFilePath, "/ws/a")
		e := decode(t, raw)
		if e.Capability != want {
			t.Errorf("open with flags %#x = %s, want %s", flags, e.Capability, want)
		}
		if got := slices.Contains(e.File.ExercisedKinds(), capability.KindFileWrite); got != (flags != 0) {
			t.Errorf("open with flags %#x exercises a write: %v", flags, got)
		}
	}
}

// What one process reached into is the process, by the identity a reused pid
// does not share.
func TestReachingIntoAProcessNamesIt(t *testing.T) {
	raw := newRecord(abi.EvtPtrace)
	put32(raw, abi.OffsetEventPayload+abi.OffsetPtracePayloadPID, 4242)
	put64(raw, abi.OffsetEventPayload+abi.OffsetPtracePayloadStartTime, 77)
	put64(raw, abi.OffsetEventPayload+abi.OffsetPtracePayloadCgroupID, 9001)
	putStr(raw, abi.OffsetEventPayload+abi.OffsetPtracePayloadComm, "zsh")
	e := decode(t, raw)
	want := event.TargetProcess{PID: 4242, StartTime: 77, CgroupID: 9001, Comm: "zsh"}
	if e.Capability != capability.KindProcessPtrace || e.Target == nil || *e.Target != want {
		t.Errorf("%s into %+v, want %+v", e.Capability, e.Target, want)
	}
}

// A record about one name carries it as the kernel walked it and ends there,
// because removing a directory tree makes one of these per file.
func TestNamedRecordsEndWithTheName(t *testing.T) {
	const at = abi.OffsetEventPayload + abi.OffsetFilePayloadPath
	record := func(typ abi.EventType, name string, flags abi.PathFlag) []byte {
		raw := newRecord(typ)
		put64(raw, offFileInode, 77)
		put64(raw, offFileDevice, 2049)
		put32(raw, offFileMode, 0o755)
		put32(raw, offFilePFlags, uint32(abi.AllseerPathInfo|abi.AllseerPathKernel|flags))
		putStr(raw, offFilePath, name)
		return raw[:at+len(name)+1]
	}
	long := strings.Repeat("d", abi.PathMax-2) + "/"
	for typ, kind := range map[abi.EventType]capability.Kind{
		abi.EvtFileUnlink: capability.KindFileDelete, abi.EvtFileChmod: capability.KindFileChmod,
		abi.EvtFileWrite: capability.KindFileWrite,
	} {
		for name, want := range map[string]event.FilePayload{
			"b/a/": {Path: "/a/b"},
			long:   {Path: "/" + strings.TrimSuffix(long, "/")},
		} {
			want.KernelPath, want.Inode, want.Device, want.Mode = true, 77, 2049, 0o755
			raw := record(typ, name, abi.AllseerDirComplete)
			if e := decode(t, raw); e.Capability != kind || *e.File != want {
				t.Errorf("%s of %d bytes = %s %+v, want %s %+v", typ, len(raw), e.Capability, e.File, kind, want)
			}
		}
		for _, flags := range []abi.PathFlag{0, abi.AllseerDirTruncated, abi.AllseerDirUnavailable,
			abi.AllseerDirComplete | abi.AllseerDirDeleted} {
			if e := decode(t, record(typ, "b/a/", flags)); e.File.Path != "" || !e.File.Truncated {
				t.Errorf("%s with an unfinished name (flags %d) = %+v, want no name", typ, flags, e.File)
			}
		}
		full := newRecord(typ)
		put32(full, offFilePFlags, uint32(abi.AllseerDirComplete))
		fill(full, offFilePath, abi.PathMax)
		if e := decode(t, full); e.File.Path != "" || !e.File.Truncated {
			t.Errorf("%s with a name that does not end = %+v, want no name", typ, e.File)
		}
		// Whatever does not end with its name is a record cut short.
		whole := record(typ, "b/a/", abi.AllseerDirComplete)
		for _, raw := range [][]byte{whole[:len(whole)-1], whole[:at], newRecord(typ)[:at+abi.PathMax+1]} {
			if _, err := NewDecoder().Decode(raw); !errors.Is(err, abi.ErrShortRecord) {
				t.Errorf("%s cut to %d bytes: %v, want it refused", typ, len(raw), err)
			}
		}
	}
	for _, typ := range []abi.EventType{abi.EvtFileOpen, abi.EvtFileRename, abi.EvtProcExec, abi.EvtFileSymlink} {
		if _, err := NewDecoder().Decode(record(typ, "b/a/", abi.AllseerDirComplete)); !errors.Is(err, abi.ErrShortRecord) {
			t.Errorf("%s is accepted without its end: %v", typ, err)
		}
	}
}

// A symbolic link is judged as the file it makes. What it points at is kept as
// it was given.
func TestSymlinkRecordsNameTheLink(t *testing.T) {
	raw := newRecord(abi.EvtFileSymlink)
	at := abi.OffsetEventPayload
	put32(raw, at+abi.OffsetLinkPayloadSrcFlags, uint32(abi.AllseerPathInfo))
	putStr(raw, at+abi.OffsetLinkPayloadSrc, "../../ws/job")
	put32(raw, at+abi.OffsetLinkPayloadDstFlags, uint32(abi.AllseerDirComplete))
	putStr(raw, at+abi.OffsetLinkPayloadDst, "x.desktop/autostart/")
	e := decode(t, raw)
	if e.Capability != capability.KindFileCreate || e.File.Path != "/autostart/x.desktop" || e.File.LinkTarget != "../../ws/job" ||
		!e.File.KernelPath || e.File.Truncated {
		t.Errorf("symlink = %s %+v", e.Capability, e.File)
	}
	if e.File.OpenedReadable() || e.File.Flags != openWriteCreate {
		t.Errorf("a new link has flags %#x, want those of a file being made", e.File.Flags)
	}
	put32(raw, at+abi.OffsetLinkPayloadDstFlags, uint32(abi.AllseerDirTruncated))
	if e := decode(t, raw); e.File.Path != "" || !e.File.Truncated {
		t.Errorf("symlink with an unfinished name = %+v, want no name", e.File)
	}
}

// A rename and a link carry the same two names, each the kernel's own walk.
func TestTwoNameRecordsCarryBothNames(t *testing.T) {
	put := func(raw []byte, off int, name string, flagsOff int, flags abi.PathFlag) {
		putStr(raw, abi.OffsetEventPayload+off, name)
		put32(raw, abi.OffsetEventPayload+flagsOff, uint32(flags))
	}
	for typ, kind := range map[abi.EventType]capability.Kind{
		abi.EvtFileRename: capability.KindFileRename, abi.EvtFileLink: capability.KindFileLink,
	} {
		raw := newRecord(typ)
		put(raw, abi.OffsetLinkPayloadSrc, "payload/ws/", abi.OffsetLinkPayloadSrcFlags, abi.AllseerDirComplete)
		put(raw, abi.OffsetLinkPayloadDst, "job/cron.d/etc/", abi.OffsetLinkPayloadDstFlags, abi.AllseerDirComplete)
		e := decode(t, raw)
		if e.Capability != kind || e.File.Path != "/ws/payload" || e.File.NewPath != "/etc/cron.d/job" ||
			!e.File.KernelPath || e.File.Truncated || e.File.Exchanged {
			t.Errorf("%s = %s %+v", typ, e.Capability, e.File)
		}

		put(raw, abi.OffsetLinkPayloadSrc, "payload/ws/", abi.OffsetLinkPayloadSrcFlags,
			abi.AllseerDirComplete|abi.AllseerPathExchanged)
		put(raw, abi.OffsetLinkPayloadDst, "job/cron.d/etc/", abi.OffsetLinkPayloadDstFlags, abi.AllseerDirTruncated)
		if e := decode(t, raw); !e.File.Exchanged || e.File.Path != "/ws/payload" || e.File.NewPath != "" {
			t.Errorf("%s exchanged with an unfinished destination = %+v, want no destination", typ, e.File)
		}
	}
}

// An open is the one type whose capability the flags decide, and the two
// documents that decide it are the catalog ("open, openat, and openat2 all
// resolve to FileRead or FileWrite") and devdocs/dataflow.md, which traces
// openat(..., O_WRONLY) through the pipeline as fs.write.
func TestOpenFlagsSelectTheCapability(t *testing.T) {
	const (
		rdonly  = 0x0
		wronly  = 0x1
		rdwr    = 0x2
		creat   = 0x40
		trunc   = 0x200
		oappend = 0x400
		cloexec = 0x80000
	)
	cases := []struct {
		name  string
		flags uint32
		want  capability.Kind
	}{
		{"O_RDONLY", rdonly, capability.KindFileRead},
		{"O_RDONLY|O_CLOEXEC", rdonly | cloexec, capability.KindFileRead},
		{"O_WRONLY", wronly, capability.KindFileWrite},
		{"O_RDWR", rdwr, capability.KindFileWrite},
		{"O_WRONLY|O_TRUNC", wronly | trunc, capability.KindFileWrite},
		{"O_WRONLY|O_APPEND", wronly | oappend, capability.KindFileWrite},
		{"O_WRONLY|O_CREAT", wronly | creat, capability.KindFileCreate},
		{"O_RDONLY|O_CREAT", rdonly | creat, capability.KindFileCreate},
		{"O_RDWR|O_CREAT|O_TRUNC", rdwr | creat | trunc, capability.KindFileCreate},
		// The fourth access-mode encoding has no O_ name and is what an O_PATH
		// open reports. Write is the deliberate answer: reporting a write that
		// was a read raises scrutiny, the reverse lowers it.
		{"O_ACCMODE undefined encoding", 0x3, capability.KindFileWrite},
		// Every bit set. Interesting because O_CREAT is among them, so the
		// precedence rule is what decides, and because it is the boundary
		// value a flags field can hold.
		{"all bits", math.MaxUint32, capability.KindFileCreate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := newRecord(abi.EvtFileOpen)
			put32(raw, offFileFlags, tc.flags)
			putStr(raw, offFilePath, "/etc/passwd")

			e := decode(t, raw)
			if e.Capability != tc.want {
				t.Errorf("flags %#x → %q, want %q", tc.flags, e.Capability, tc.want)
			}
			if e.Domain != capability.DomainFilesystem {
				t.Errorf("Domain = %q", e.Domain)
			}
			// The flags are carried verbatim regardless of which kind they
			// selected, so the audit record shows what the syscall was given.
			if uint32(e.File.Flags) != tc.flags {
				t.Errorf("Flags = %#x, want %#x", uint32(e.File.Flags), tc.flags)
			}
		})
	}
}

// --- exec ------------------------------------------------------------------------------

func TestDecodeExecEvent(t *testing.T) {
	raw := newRecord(abi.EvtProcExec)
	put32(raw, offExecArgc, 3)
	putStr(raw, offExecFilename, "/usr/bin/git")
	putStr(raw, offArgv(0), "git")
	putStr(raw, offArgv(1), "push")
	putStr(raw, offArgv(2), "origin")
	// A row past argc, which must not be read: argc is what says how many of
	// the eight rows the probe filled.
	putStr(raw, offArgv(3), "--force")

	e := decode(t, raw)

	if e.Exec == nil {
		t.Fatal("no exec payload")
	}
	if e.Exec.Filename != "/usr/bin/git" {
		t.Errorf("Filename = %q", e.Exec.Filename)
	}
	if want := []string{"git", "push", "origin"}; !reflect.DeepEqual(e.Exec.Argv, want) {
		t.Errorf("Argv = %q, want %q", e.Exec.Argv, want)
	}
	// Enrichment fields the decoder must leave alone. EnvKeys in particular:
	// the header states environment values are never captured, and the record
	// carries no environment field at all.
	if e.Exec.Interpreter != "" || e.Exec.BinaryHash != "" || e.Exec.EnvKeys != nil {
		t.Errorf("decoder filled an enrichment field: %+v", *e.Exec)
	}
	if e.Process.Executable != "" {
		t.Errorf("Process.Executable = %q; that is enrichment", e.Process.Executable)
	}
}

// argc against the fixed eight rows, including the boundary and the overflow.
func TestExecArgcBounds(t *testing.T) {
	cases := []struct {
		name string
		argc uint32
		want int
	}{
		{"no arguments", 0, 0},
		{"one", 1, 1},
		{"full array", abi.ArgvMax, abi.ArgvMax},
		{"more arguments than fit", abi.ArgvMax + 1, abi.ArgvMax},
		// A compiler invocation with a dozen flags is ordinary, and refusing it
		// would delete the record of a real exec over an abbreviated argument
		// list. The maximum value is included because argc is attacker-adjacent
		// once a probe exists: it must clamp, never index.
		{"absurd", 4096, abi.ArgvMax},
		{"maximum", math.MaxUint32, abi.ArgvMax},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := newRecord(abi.EvtProcExec)
			put32(raw, offExecArgc, tc.argc)
			putStr(raw, offExecFilename, "/usr/bin/cc")
			for i := range abi.ArgvMax {
				putStr(raw, offArgv(i), "arg")
			}

			e := decode(t, raw)
			if len(e.Exec.Argv) != tc.want {
				t.Fatalf("len(Argv) = %d, want %d", len(e.Exec.Argv), tc.want)
			}
			for i, a := range e.Exec.Argv {
				if a != "arg" {
					t.Errorf("Argv[%d] = %q, want %q", i, a, "arg")
				}
			}
		})
	}
}

// Each argv row is read at its own stride. A row-stride mistake shows up as
// arguments bleeding into one another, which is the kind of defect that reads
// as plausible in an audit log.
func TestExecArgvRowsDoNotBleed(t *testing.T) {
	raw := newRecord(abi.EvtProcExec)
	put32(raw, offExecArgc, abi.ArgvMax)
	putStr(raw, offExecFilename, "/bin/sh")
	want := make([]string, abi.ArgvMax)
	for i := range abi.ArgvMax {
		// 63 bytes plus the terminator: the longest argument a row can hold,
		// so any read past the row picks up the next one.
		want[i] = strings.Repeat(string(rune('a'+i)), abi.ArgLen-1)
		putStr(raw, offArgv(i), want[i])
	}

	e := decode(t, raw)
	if !reflect.DeepEqual(e.Exec.Argv, want) {
		for i := range want {
			if e.Exec.Argv[i] != want[i] {
				t.Errorf("Argv[%d] = %q (len %d), want len %d", i, e.Exec.Argv[i], len(e.Exec.Argv[i]), len(want[i]))
			}
		}
	}
}

// --- network ---------------------------------------------------------------------------

func TestDecodeNetworkEvents(t *testing.T) {
	cases := []struct {
		name   string
		typ    abi.EventType
		family uint16
		proto  uint16
		sock   uint16
		saddr  []byte
		daddr  []byte
		sport  uint16
		dport  uint16
		bytes  int64
		want   event.NetworkPayload
	}{
		{
			name: "IPv4 TCP connect", typ: abi.EvtNetConnect,
			family: 2, proto: 6, sock: 1,
			saddr: []byte{10, 0, 2, 15}, daddr: []byte{192, 0, 2, 55},
			sport: 51000, dport: 443,
			// bytes is set on a connect, where the header gives the field no
			// direction. It must not surface as sent or received: assigning one
			// would invent the volume evidence net.send is scored on.
			bytes: 999,
			want: event.NetworkPayload{
				Protocol: "tcp", SourceAddr: "10.0.2.15", SourcePort: 51000,
				DestAddr: "192.0.2.55", DestPort: 443,
				AddressFamily: "AF_INET", SocketType: "SOCK_STREAM",
			},
		},
		{
			name: "IPv4 UDP send carries bytes", typ: abi.EvtNetSend,
			family: 2, proto: 17, sock: 2,
			daddr: []byte{198, 51, 100, 7}, dport: 53, bytes: 4096,
			want: event.NetworkPayload{
				Protocol: "udp", SourceAddr: "0.0.0.0",
				DestAddr: "198.51.100.7", DestPort: 53,
				AddressFamily: "AF_INET", SocketType: "SOCK_DGRAM",
				BytesSent: 4096,
			},
		},
		{
			name: "IPv6", typ: abi.EvtNetConnect,
			family: 10, proto: 6, sock: 1,
			daddr: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
			dport: 8443,
			want: event.NetworkPayload{
				Protocol: "tcp", SourceAddr: "::", DestAddr: "2001:db8::1", DestPort: 8443,
				AddressFamily: "AF_INET6", SocketType: "SOCK_STREAM",
			},
		},
		{
			// Left mapped rather than normalized. The validator unmaps at
			// comparison time with its reasoning recorded, and normalizing here
			// too would mean the record no longer shows what the socket said.
			name: "IPv4-mapped IPv6 is not normalized", typ: abi.EvtNetConnect,
			family: 10, proto: 6, sock: 1,
			daddr: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 93, 184, 216, 34},
			dport: 443,
			want: event.NetworkPayload{
				Protocol: "tcp", SourceAddr: "::", DestAddr: "::ffff:93.184.216.34", DestPort: 443,
				AddressFamily: "AF_INET6", SocketType: "SOCK_STREAM",
			},
		},
		{
			// A unix socket path is not an address and does not fit the field,
			// so no address is reported. The family still is, so the record is
			// not silently emptied.
			name: "AF_UNIX has no address", typ: abi.EvtNetConnect,
			family: 1, sock: 1,
			daddr: []byte{0x2f, 0x74, 0x6d, 0x70}, // "/tmp", which must not be read as 47.116.109.112
			want: event.NetworkPayload{
				AddressFamily: "AF_UNIX", SocketType: "SOCK_STREAM",
			},
		},
		{
			name: "unknown family renders rather than hides", typ: abi.EvtNetConnect,
			family: 40, proto: 132, sock: 5, dport: 1,
			daddr: []byte{1, 2, 3, 4},
			want: event.NetworkPayload{
				Protocol: "IPPROTO(132)", DestPort: 1,
				AddressFamily: "AddressFamily(40)", SocketType: "SOCK_SEQPACKET",
			},
		},
		{
			name: "bind to the wildcard address", typ: abi.EvtNetBind,
			family: 2, proto: 6, sock: 1, sport: 8080,
			want: event.NetworkPayload{
				Protocol: "tcp", SourceAddr: "0.0.0.0", DestAddr: "0.0.0.0", SourcePort: 8080,
				AddressFamily: "AF_INET", SocketType: "SOCK_STREAM",
			},
		},
		{
			// Every numeric field at its maximum. A port is __u16 and the Go
			// field is an int, so 65535 must survive rather than wrap.
			name: "boundary values", typ: abi.EvtNetSend,
			family: 2, proto: 6, sock: 3,
			daddr: []byte{255, 255, 255, 255},
			sport: math.MaxUint16, dport: math.MaxUint16, bytes: math.MaxInt64,
			want: event.NetworkPayload{
				Protocol: "tcp", SourceAddr: "0.0.0.0", DestAddr: "255.255.255.255",
				SourcePort: math.MaxUint16, DestPort: math.MaxUint16,
				AddressFamily: "AF_INET", SocketType: "SOCK_RAW",
				BytesSent: math.MaxInt64,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := newRecord(tc.typ)
			put16(raw, offNetFamily, tc.family)
			put16(raw, offNetProtocol, tc.proto)
			put16(raw, offNetSockType, tc.sock)
			put16(raw, offNetSport, tc.sport)
			put16(raw, offNetDport, tc.dport)
			putI64(raw, offNetBytes, tc.bytes)
			copy(raw[offNetSaddr:], tc.saddr)
			copy(raw[offNetDaddr:], tc.daddr)

			e := decode(t, raw)
			if e.Network == nil {
				t.Fatal("no network payload")
			}
			if *e.Network != tc.want {
				t.Errorf("network payload =\n  %+v\nwant\n  %+v", *e.Network, tc.want)
			}
			// Correlation is best-effort and belongs to DNSCorrelator. A
			// hostname invented here would let a grant written for a name match
			// a connection nobody resolved.
			if e.Network.Hostname != "" {
				t.Errorf("Hostname = %q; the decoder must not correlate", e.Network.Hostname)
			}
			if e.File != nil || e.Exec != nil || e.Privil != nil {
				t.Error("a network event carries a payload from another domain")
			}
		})
	}
}

// A port is a plain __u16 in the header, not a __be16. Reading it as network
// order would turn 443 into 47873 and nothing downstream would notice, so the
// reading is pinned rather than left to a comment.
func TestPortsAreReadInTheRecordsOwnByteOrder(t *testing.T) {
	raw := newRecord(abi.EvtNetConnect)
	put16(raw, offNetFamily, 2)
	put16(raw, offNetProtocol, 6)
	put16(raw, offNetDport, 443)

	e := decode(t, raw)
	if e.Network.DestPort != 443 {
		t.Errorf("DestPort = %d, want 443", e.Network.DestPort)
	}
	const byteSwapped = 47873 // 443 read the other way round
	if e.Network.DestPort == byteSwapped {
		t.Error("the port was byte-swapped")
	}
}

// --- process identity, results, and errno ------------------------------------------------

func TestDecodeProcessIdentity(t *testing.T) {
	raw := newRecord(abi.EvtProcExit)
	put64(raw, abi.OffsetEventTimestamp, 1_234_567_890)
	putI32(raw, abi.OffsetEventRet, 0)
	put64(raw, abi.OffsetEventProc+abi.OffsetProcCgroupID, 9101)
	put64(raw, abi.OffsetEventProc+abi.OffsetProcStartTime, 120_400_000)
	put32(raw, abi.OffsetEventProc+abi.OffsetProcPID, 7100)
	put32(raw, abi.OffsetEventProc+abi.OffsetProcTID, 7101)
	put32(raw, abi.OffsetEventProc+abi.OffsetProcPPID, 7099)
	put32(raw, abi.OffsetEventProc+abi.OffsetProcUID, 1000)
	put32(raw, abi.OffsetEventProc+abi.OffsetProcGID, 1000)
	putStr(raw, abi.OffsetEventProc+abi.OffsetProcComm, "node")

	e := decode(t, raw)

	want := event.Process{
		PID: 7100, TID: 7101, PPID: 7099, UID: 1000, GID: 1000,
		Comm: "node", CgroupID: 9101, StartTime: 120_400_000,
	}
	if e.Process != want {
		t.Errorf("Process =\n  %+v\nwant\n  %+v", e.Process, want)
	}
	if e.KernelTimestamp != 1_234_567_890 {
		t.Errorf("KernelTimestamp = %d", e.KernelTimestamp)
	}
}

// The unsigned-to-signed conversion, at the value where it matters.
//
// (uid_t)-1 is the kernel's "leave this unchanged" marker in the setres*id
// family and arrives as 0xFFFFFFFF. It must survive as -1 rather than being
// clamped, because clamping erases the distinction between "unchanged" and
// "changed to something".
func TestProcessIdentityBoundaryValues(t *testing.T) {
	raw := newRecord(abi.EvtProcExit)
	for _, off := range []int{
		abi.OffsetProcPID, abi.OffsetProcTID, abi.OffsetProcPPID,
		abi.OffsetProcUID, abi.OffsetProcGID,
	} {
		put32(raw, abi.OffsetEventProc+off, math.MaxUint32)
	}
	put64(raw, abi.OffsetEventProc+abi.OffsetProcCgroupID, math.MaxUint64)
	put64(raw, abi.OffsetEventProc+abi.OffsetProcStartTime, math.MaxUint64)
	put64(raw, abi.OffsetEventTimestamp, math.MaxUint64)

	e := decode(t, raw)
	want := event.Process{
		PID: -1, TID: -1, PPID: -1, UID: -1, GID: -1,
		CgroupID: math.MaxUint64, StartTime: math.MaxUint64,
	}
	if e.Process != want {
		t.Errorf("Process =\n  %+v\nwant\n  %+v", e.Process, want)
	}
	if e.KernelTimestamp != math.MaxUint64 {
		t.Errorf("KernelTimestamp = %d, want %d", e.KernelTimestamp, uint64(math.MaxUint64))
	}
}

// comm fills its 16 bytes exactly at 15 characters plus the terminator, which
// is the kernel's own limit. One character more has no terminator and is
// refused with everything else that filled its field.
func TestCommAtTheFieldBoundary(t *testing.T) {
	raw := newRecord(abi.EvtProcExit)
	want := strings.Repeat("c", abi.CommLen-1)
	putStr(raw, abi.OffsetEventProc+abi.OffsetProcComm, want)

	if got := decode(t, raw).Process.Comm; got != want {
		t.Errorf("Comm = %q, want %q", got, want)
	}
}

func TestResultAndErrno(t *testing.T) {
	cases := []struct {
		name string
		ret  int32
		want event.Result
	}{
		{"success with zero", 0, event.Result{ReturnCode: 0, Succeeded: true}},
		{"a file descriptor", 3, event.Result{ReturnCode: 3, Succeeded: true}},
		{"ENOENT", -2, event.Result{ReturnCode: -2, Errno: "ENOENT", Succeeded: false}},
		{"EACCES", -13, event.Result{ReturnCode: -13, Errno: "EACCES", Succeeded: false}},
		{"EPERM", -1, event.Result{ReturnCode: -1, Errno: "EPERM", Succeeded: false}},
		{"ECONNREFUSED", -111, event.Result{ReturnCode: -111, Errno: "ECONNREFUSED", Succeeded: false}},
		{"the last named value", -133, event.Result{ReturnCode: -133, Errno: "EHWPOISON", Succeeded: false}},
		// 41 and 58 are unassigned on Linux. An invented name would read as
		// fact; the number is still there.
		{"unassigned in the range", -41, event.Result{ReturnCode: -41, Succeeded: false}},
		{"past the table", -134, event.Result{ReturnCode: -134, Succeeded: false}},
		// ERESTARTSYS never reaches user space. One appearing in a record means
		// the probe reported something no syscall returned, and naming it would
		// disguise that.
		{"kernel-internal", -512, event.Result{ReturnCode: -512, Succeeded: false}},
		{"the value int32 cannot negate", math.MinInt32,
			event.Result{ReturnCode: math.MinInt32, Succeeded: false}},
		{"largest success", math.MaxInt32, event.Result{ReturnCode: math.MaxInt32, Succeeded: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := newRecord(abi.EvtFileOpen)
			putI32(raw, abi.OffsetEventRet, tc.ret)

			if got := decode(t, raw).Result; got != tc.want {
				t.Errorf("Result = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// The table is data, and data that encodes an ABI gets a shape test.
func TestErrnoTableShape(t *testing.T) {
	if got := errnoNames[0]; got != "" {
		t.Errorf("errno 0 is success and has no name, got %q", got)
	}
	for _, unassigned := range []int64{41, 58} {
		if got := errnoName(unassigned); got != "" {
			t.Errorf("errno %d is unassigned on Linux, got %q", unassigned, got)
		}
	}
	for _, out := range []int64{-1, 134, 512, math.MaxInt64} {
		if got := errnoName(out); got != "" {
			t.Errorf("errnoName(%d) = %q, want \"\"", out, got)
		}
	}

	seen := map[string]int{}
	for i, name := range errnoNames {
		if name == "" {
			continue
		}
		if !strings.HasPrefix(name, "E") {
			t.Errorf("errno %d = %q, which is not an errno name", i, name)
		}
		if prev, dup := seen[name]; dup {
			t.Errorf("%q appears at both %d and %d; the table has an alias where it needs a value", name, prev, i)
		}
		seen[name] = i
	}
	// Spot checks against errno-base.h, at both ends and at the boundary
	// between the base list and the extended one.
	for value, want := range map[int64]string{1: "EPERM", 34: "ERANGE", 35: "EDEADLK", 133: "EHWPOISON"} {
		if got := errnoName(value); got != want {
			t.Errorf("errnoName(%d) = %q, want %q", value, got, want)
		}
	}
}

// --- rejection -----------------------------------------------------------------------

// A record of the wrong length is refused in both directions, and the sentinel
// survives the decoder's wrapping so a caller can still tell a truncated read
// from layout drift.
func TestDecodeRefusesTheWrongSize(t *testing.T) {
	cases := []struct {
		name string
		size int
		want error
	}{
		{"nil", 0, abi.ErrShortRecord},
		{"one byte short", abi.RecordSize - 1, abi.ErrShortRecord},
		{"header only", abi.OffsetEventPayload, abi.ErrShortRecord},
		{"one byte long", abi.RecordSize + 1, abi.ErrLongRecord},
		{"two records", abi.RecordSize * 2, abi.ErrLongRecord},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := make([]byte, tc.size)
			if tc.size >= 12 {
				put32(raw, abi.OffsetEventType, uint32(abi.EvtProcExec))
			}
			e, err := NewDecoder().Decode(raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if e != nil {
				t.Error("a refused record returned an event")
			}
		})
	}

	if _, err := NewDecoder().Decode(nil); !errors.Is(err, abi.ErrShortRecord) {
		t.Errorf("Decode(nil) = %v, want %v", err, abi.ErrShortRecord)
	}
}

// An event type outside the enum means the loaded object is newer than this
// binary. That is layout drift, and the value is reported rather than hidden.
func TestDecodeRefusesUnknownEventType(t *testing.T) {
	for _, typ := range []uint32{15, 16, 99, math.MaxUint32} {
		raw := newRecord(abi.EventType(typ))
		e, err := NewDecoder().Decode(raw)
		if !errors.Is(err, ErrUnknownEventType) {
			t.Errorf("type %d: err = %v, want %v", typ, err, ErrUnknownEventType)
		}
		if e != nil {
			t.Errorf("type %d: a refused record returned an event", typ)
		}
		if !strings.Contains(err.Error(), "EventType") {
			t.Errorf("type %d: the error does not name the value: %v", typ, err)
		}
	}
}

// ALLSEER_EVT_UNKNOWN is a declared enumerator, so this is not drift: it is a
// record whose type was never set. It gets its own sentinel because the two
// mean different things about the system.
func TestDecodeRefusesUnsetEventType(t *testing.T) {
	// newRecord rather than a bare zeroed slice: a zeroed record also carries
	// version 0, and the version is checked first, so the wrong refusal would
	// pass a test written against the right one.
	_, err := NewDecoder().Decode(newRecord(abi.EvtUnknown))
	if !errors.Is(err, ErrUnsetEventType) {
		t.Fatalf("err = %v, want %v", err, ErrUnsetEventType)
	}
	if errors.Is(err, ErrUnknownEventType) {
		t.Error("an unset type was reported as an unknown one; the first is a probe that did not " +
			"fill its reservation, the second is layout drift")
	}
}

// --- the ABI version ---------------------------------------------------------
//
// The per-record half of drift detection. internal/telemetry/abi names two
// enforcement points and this is the second: the loader compares
// sizeof(struct allseer_event) out of the object's BTF before it attaches
// anything, and that check cannot see "a layout that kept its size and changed
// meaning". Only the version field can, and only one record at a time.
//
// TestCompiledObjectMatchesDecoderLayout covers the loader's half against the
// object this repository builds, and the runtime test in loader_linux_test.go
// asserts that a record a real probe emitted carries abi.ABIVersion. What is
// left for here is the refusal, which no compiled object on this host can
// produce: every record it writes carries the version this build expects.
func TestDecodeEnforcesTheABIVersion(t *testing.T) {
	// The version this build decodes is accepted, which is what makes every
	// rejection below evidence about the version rather than about the record.
	t.Run("current", func(t *testing.T) {
		raw := newRecord(abi.EvtProcExec)
		putStr(raw, offExecFilename, "/usr/bin/git")
		e, err := NewDecoder().Decode(raw)
		if err != nil {
			t.Fatalf("a record carrying version %d was refused: %v", abi.ABIVersion, err)
		}
		if e.Capability != capability.KindProcessExec {
			t.Errorf("capability = %s, want %s", e.Capability, capability.KindProcessExec)
		}
	})

	for _, tc := range []struct {
		name    string
		version uint32
		why     string
	}{
		{
			name:    "zero",
			version: 0,
			why: "an unstamped record. A reservation the probe filled without writing the " +
				"prologue, or bytes that were never a record at all.",
		},
		{
			name:    "future",
			version: abi.ABIVersion + 1,
			why: "the near miss an actual ABI bump produces: an object built from a newer " +
				"header, loaded by a binary that was not rebuilt.",
		},
		{
			name:    "superseded",
			version: 1,
			why: "the layout this repository shipped before ALLSEER_ABI_VERSION 2 reshaped " +
				"struct allseer_priv_payload. It is the one rejected version that was once " +
				"correct, so it is the one an old object on a host actually carries.",
		},
		{
			name:    "max",
			version: math.MaxUint32,
			why:     "uninitialised memory read as a version.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := newRecord(abi.EvtProcExec)
			putStr(raw, offExecFilename, "/usr/bin/git")
			put32(raw, abi.OffsetEventVersion, tc.version)

			e, err := NewDecoder().Decode(raw)
			if !errors.Is(err, ErrABIVersionMismatch) {
				t.Fatalf("version %d (%s): err = %v, want ErrABIVersionMismatch", tc.version, tc.why, err)
			}
			if e != nil {
				t.Error("an event was returned alongside the error; a caller checking only one " +
					"of the two would act on a record from an ABI this build cannot read")
			}
			// The numbers are in the message because the operator's next
			// question is which two ABIs disagreed, and an error that says only
			// "version mismatch" sends them to the source to find out.
			if !strings.Contains(err.Error(), fmt.Sprint(tc.version)) ||
				!strings.Contains(err.Error(), fmt.Sprint(abi.ABIVersion)) {
				t.Errorf("the error names neither the record's version nor this build's: %v", err)
			}
		})
	}
}

// A wrong version is refused before anything else in the record is believed.
//
// The ordering is the point rather than an implementation detail. Every offset
// in the record is correct only under this build's ABI, so a record that also
// carries an unset event type, or a comm with no terminator, must still be
// refused *as a version mismatch*: reporting either of the others would be
// reporting a conclusion drawn by reading bytes whose meaning is exactly what
// is in doubt.
func TestABIVersionIsCheckedBeforeAnythingElseIsBelieved(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func() []byte
		other error
	}{
		{
			name: "unset event type",
			build: func() []byte {
				raw := newRecord(abi.EvtUnknown)
				put32(raw, abi.OffsetEventVersion, abi.ABIVersion+1)
				return raw
			},
			other: ErrUnsetEventType,
		},
		{
			name: "type outside the enum",
			build: func() []byte {
				raw := newRecord(abi.EventType(math.MaxUint32))
				put32(raw, abi.OffsetEventVersion, abi.ABIVersion+1)
				return raw
			},
			other: ErrUnknownEventType,
		},
		{
			name: "unterminated comm",
			build: func() []byte {
				raw := newRecord(abi.EvtProcExec)
				fill(raw, abi.OffsetEventProc+abi.OffsetProcComm, abi.CommLen)
				put32(raw, abi.OffsetEventVersion, abi.ABIVersion+1)
				return raw
			},
			other: ErrTruncatedString,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewDecoder().Decode(tc.build())
			if !errors.Is(err, ErrABIVersionMismatch) {
				t.Fatalf("err = %v, want ErrABIVersionMismatch", err)
			}
			if errors.Is(err, tc.other) {
				t.Errorf("the record was refused as %v, which is a conclusion drawn from "+
					"fields this build cannot claim to be reading correctly", tc.other)
			}
		})
	}
}

// --- the privilege contract ----------------------------------------------------------
//
// ALLSEER_ABI_VERSION 2 is what made this event type decodable: before it,
// struct allseer_priv_payload carried a `__u32 operation` with no enumerators
// and the decoder refused the whole type rather than guess which of five
// catalog kinds a record exercised. These tests pin the contract that replaced
// that refusal — the operation selects the kind, fields_present decides which
// values may be read, and neither is allowed to be inferred.

// privOffsets are the payload-relative offsets of one snapshot, resolved
// against `before` or `after`.
func privBefore(off int) int { return abi.OffsetEventPayload + abi.OffsetPrivPayloadBefore + off }
func privAfter(off int) int  { return abi.OffsetEventPayload + abi.OffsetPrivPayloadAfter + off }

// newPrivRecord builds a privilege record whose operation is set and whose
// snapshots are both declared observed.
//
// Both CRED bits are set by default because that is the ordinary case — a probe
// that read task->cred on the way in and on the way out — and because a test
// that had to opt in to it every time would make the fields_present tests below
// harder to read rather than easier.
func newPrivRecord(op abi.PrivOp) []byte {
	raw := newRecord(abi.EvtPrivChange)
	put32(raw, abi.OffsetEventPayload+abi.OffsetPrivPayloadOperation, uint32(op))
	put32(raw, abi.OffsetEventPayload+abi.OffsetPrivPayloadFieldsPresent,
		uint32(abi.FieldBeforeCred)|uint32(abi.FieldAfterCred))
	return raw
}

func privFields(raw []byte, fields ...abi.PrivField) {
	var v uint32
	for _, f := range fields {
		v |= uint32(f)
	}
	put32(raw, abi.OffsetEventPayload+abi.OffsetPrivPayloadFieldsPresent, v)
}

// Every operation the ABI declares maps to a capability, and the mapping is
// driven from abi.AllPrivOps() rather than from a list written here — so an
// operation appended to the header and regenerated fails this test until
// somebody decides which capability it exercises. That is the same discipline
// TestEveryEventTypeIsMapped applies one level up, and it exists for the same
// reason: an operation silently decoding to nothing is drift that reads as
// coverage.
func TestDecodeMapsEveryPrivilegeOperation(t *testing.T) {
	want := map[abi.PrivOp]struct {
		kind capability.Kind
		name string
		err  error
	}{
		abi.OpUnknown:   {err: ErrUnsetPrivOp},
		abi.OpSetuid:    {kind: capability.KindPrivSetuid, name: "setuid"},
		abi.OpSetreuid:  {kind: capability.KindPrivSetuid, name: "setreuid"},
		abi.OpSetresuid: {kind: capability.KindPrivSetuid, name: "setresuid"},
		abi.OpSetgid:    {kind: capability.KindPrivSetuid, name: "setgid"},
		abi.OpSetregid:  {kind: capability.KindPrivSetuid, name: "setregid"},
		abi.OpSetresgid: {kind: capability.KindPrivSetuid, name: "setresgid"},
		abi.OpSetgroups: {kind: capability.KindPrivSetuid, name: "setgroups"},
		abi.OpCapset:    {kind: capability.KindPrivCapSet, name: "capset"},
		abi.OpUnshare:   {kind: capability.KindPrivNamespace, name: "unshare"},
		abi.OpSetns:     {kind: capability.KindPrivNamespace, name: "setns"},
		abi.OpSeccomp:   {kind: capability.KindPrivSeccomp, name: "seccomp"},
		abi.OpClone:     {kind: capability.KindPrivNamespace, name: "clone"},
		abi.OpExec:      {kind: capability.KindPrivEscalate, name: "execve"},
		abi.OpCommit:    {kind: capability.KindPrivEscalate, name: "commit_creds"},
	}

	all := abi.AllPrivOps()
	if len(all) != len(want) {
		t.Fatalf("the ABI declares %d privilege operations and this table covers %d; an operation "+
			"was added to bpf/include/allseer_event.h and nobody decided what capability it "+
			"exercises", len(all), len(want))
	}

	for _, op := range all {
		exp, ok := want[op]
		if !ok {
			t.Fatalf("privilege operation %s is not in the expectation table", op)
		}
		t.Run(op.String(), func(t *testing.T) {
			e, err := NewDecoder().Decode(newPrivRecord(op))
			if exp.err != nil {
				if !errors.Is(err, exp.err) {
					t.Fatalf("err = %v, want %v", err, exp.err)
				}
				if e != nil {
					t.Fatal("a refused record returned an event")
				}
				return
			}
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if e.Capability != exp.kind {
				t.Errorf("Capability = %q, want %q", e.Capability, exp.kind)
			}
			// The domain comes from the M1 catalog and never from a second
			// table, so every one of these has to land in the privilege domain
			// without this test asserting it per row.
			if e.Domain != capability.DomainPrivilege {
				t.Errorf("Domain = %q, want %q", e.Domain, capability.DomainPrivilege)
			}
			if e.Privil == nil {
				t.Fatal("a privilege event carried no privilege payload")
			}
			if e.Privil.Operation != exp.name {
				t.Errorf("Operation = %q, want %q", e.Privil.Operation, exp.name)
			}
		})
	}
}

// Only the two operations that are no syscall say a privilege was gained. A
// call that sets one names itself, and its effect says whether it gave anything.
func TestOnlyGainsDecodeToPrivEscalate(t *testing.T) {
	for _, op := range abi.AllPrivOps() {
		if op == abi.OpUnknown {
			continue
		}
		want := op == abi.OpExec || op == abi.OpCommit
		if e := decode(t, newPrivRecord(op)); (e.Capability == capability.KindPrivEscalate) != want {
			t.Errorf("%s decoded to %q", op, e.Capability)
		}
	}
	// In a user namespace of its own a process holds every capability, and none
	// outside. That is the namespace's rule to judge.
	raw := newPrivRecord(abi.OpCommit)
	privFields(raw, abi.FieldBeforeCred, abi.FieldAfterCred, abi.FieldBeforeUserns, abi.FieldAfterUserns)
	put32(raw, privBefore(abi.OffsetPrivStateUsernsInum), initialUserns)
	put32(raw, privAfter(abi.OffsetPrivStateUsernsInum), 0xF0000001)
	if e := decode(t, raw); e.Capability != capability.KindPrivNamespace || e.Privil.Effect != event.PrivUnknown || e.Privil.NamespaceType != "user" {
		t.Errorf("a new user namespace decoded to %q with %+v", e.Capability, e.Privil)
	}
	put32(raw, privAfter(abi.OffsetPrivStateUsernsInum), initialUserns)
	if e := decode(t, raw); e.Capability != capability.KindPrivEscalate {
		t.Errorf("the same user namespace decoded to %q", e.Capability)
	}
}

// An operation outside this build's enum is refused rather than defaulted.
//
// It means the loaded object is newer than this binary, which is layout drift —
// and the operation selects the capability, which selects the action, so there
// is no safe default to fall back to.
func TestDecodeRefusesUnknownPrivilegeOperation(t *testing.T) {
	for _, op := range []uint32{15, 99, 0xFFFFFFFF} {
		raw := newPrivRecord(abi.PrivOp(op))
		e, err := NewDecoder().Decode(raw)
		if !errors.Is(err, ErrUnknownPrivOp) {
			t.Fatalf("operation %d: err = %v, want ErrUnknownPrivOp", op, err)
		}
		if e != nil {
			t.Fatal("a refused record returned an event")
		}
		if !strings.Contains(err.Error(), fmt.Sprint(op)) {
			t.Errorf("the error hides the offending value: %v", err)
		}
	}
}

// fields_present decides what may be read, and a bit that is clear withholds
// the field rather than letting its zero be reported as an observation.
//
// This is the whole reason the bitmap is on the wire. The header states it at
// enum allseer_priv_field: uid 0 is root and is also what an unwritten field
// holds, so a decoder that read the snapshots unconditionally would launder a
// cleared struct into a claim that a process reached uid 0.
func TestDecodePrivilegeHonoursFieldsPresent(t *testing.T) {
	// A record whose *bytes* say uid 1000 became uid 0 — the most consequential
	// transition this event can carry — and whose fields_present says neither
	// snapshot was observed.
	build := func(fields ...abi.PrivField) []byte {
		raw := newPrivRecord(abi.OpSetuid)
		put32(raw, privBefore(abi.OffsetPrivStateUIDEffective), 1000)
		put32(raw, privAfter(abi.OffsetPrivStateUIDEffective), 0)
		privFields(raw, fields...)
		return raw
	}

	t.Run("no bits: neither uid is reported", func(t *testing.T) {
		e, err := NewDecoder().Decode(build())
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if e.Privil.OldUID != nil || e.Privil.NewUID != nil {
			t.Error("a uid was reported although neither snapshot was observed")
		}
	})

	t.Run("before only", func(t *testing.T) {
		e, err := NewDecoder().Decode(build(abi.FieldBeforeCred))
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if e.Privil.OldUID == nil || *e.Privil.OldUID != 1000 {
			t.Errorf("OldUID = %v, want 1000", e.Privil.OldUID)
		}
		if e.Privil.NewUID != nil {
			t.Errorf("NewUID = %d; the after snapshot was not observed", *e.Privil.NewUID)
		}
	})

	t.Run("both", func(t *testing.T) {
		e, err := NewDecoder().Decode(build(abi.FieldBeforeCred, abi.FieldAfterCred))
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if got := uids(e); got != "1000 -> 0" {
			t.Errorf("uids = %s, want 1000 -> 0", got)
		}
	})
}

func uids(e *event.Event) string {
	if e.Privil.OldUID == nil || e.Privil.NewUID == nil {
		return "not observed"
	}
	return fmt.Sprintf("%d -> %d", *e.Privil.OldUID, *e.Privil.NewUID)
}

// The uid pair is the *effective* uid, not the real one.
//
// The payload carries four views of each identity and event.PrivPayload has
// room for one pair, so this is a choice the decoder makes and a test is where
// it is written down: euid governs what a process may do, which is what a
// privilege record is about.
func TestDecodePrivilegeReportsEffectiveUID(t *testing.T) {
	raw := newPrivRecord(abi.OpSetresuid)
	put32(raw, privBefore(abi.OffsetPrivStateUIDReal), 1000)
	put32(raw, privBefore(abi.OffsetPrivStateUIDEffective), 1001)
	put32(raw, privBefore(abi.OffsetPrivStateUIDSaved), 1002)
	put32(raw, privAfter(abi.OffsetPrivStateUIDReal), 2000)
	put32(raw, privAfter(abi.OffsetPrivStateUIDEffective), 2001)
	put32(raw, privAfter(abi.OffsetPrivStateUIDSaved), 2002)

	e, err := NewDecoder().Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got := uids(e); got != "1001 -> 2001" {
		t.Errorf("uids = %s, want the effective pair 1001 -> 2001", got)
	}
}

// Programs that hold a privilege make these calls to give it up. Only a call
// that leaves the process with more than its user had is a gain.
func TestPrivilegeCallsSayWhetherTheyGained(t *testing.T) {
	const netRaw, sysAdmin, elsewhere = 1 << 13, 1 << 21, 4026532999
	type st = abi.PrivState
	host := func(s st) st { s.UsernsInum = initialUserns; return s }
	user := func(s st) st {
		s.UIDReal, s.UIDEffective, s.UIDSaved, s.UIDFs = 1000, 1000, 1000, 1000
		s.GIDReal, s.GIDEffective, s.GIDSaved, s.GIDFs = 1000, 1000, 1000, 1000
		return host(s)
	}
	setUserID := func(s st) st { s = user(s); s.UIDEffective, s.UIDSaved, s.UIDFs = 0, 0, 0; return s }
	with := func(s st, change func(*st)) st { change(&s); return s }
	for _, tc := range []struct {
		name          string
		op            abi.PrivOp
		before, after st
		ok            bool
		want          event.PrivEffect
	}{
		{"ping lowers what its file gave it", abi.OpCapset, user(st{CapPermitted: netRaw, CapEffective: netRaw}), user(st{CapPermitted: netRaw}), true, event.PrivNoGain},
		{"ping raises it again", abi.OpCapset, user(st{CapPermitted: netRaw}), user(st{CapPermitted: netRaw, CapEffective: netRaw}), true, event.PrivNoGain},
		{"a capability from nowhere", abi.OpCapset, user(st{}), user(st{CapEffective: sysAdmin}), true, event.PrivGained},
		{"one to raise later", abi.OpCapset, user(st{}), user(st{CapPermitted: sysAdmin}), true, event.PrivGained},
		{"an ambient one", abi.OpCapset, user(st{}), user(st{CapAmbient: netRaw}), true, event.PrivGained},
		{"one to pass on", abi.OpCapset, user(st{}), user(st{CapInheritable: netRaw}), true, event.PrivGained},
		{"passing on one it holds", abi.OpCapset, user(st{CapPermitted: netRaw}), user(st{CapPermitted: netRaw, CapInheritable: netRaw}), true, event.PrivNoGain},
		{"a wider bounding set", abi.OpCapset, user(st{}), user(st{CapBounding: netRaw}), true, event.PrivGained},
		{"setuid to itself", abi.OpSetuid, user(st{}), user(st{}), true, event.PrivNoGain},
		{"a set-user-ID program steps down", abi.OpSetreuid, setUserID(st{}), with(setUserID(st{}), func(s *st) { s.UIDEffective, s.UIDFs = 1000, 1000 }), true, event.PrivNoGain},
		{"and back up", abi.OpSetreuid, with(setUserID(st{}), func(s *st) { s.UIDEffective, s.UIDFs = 1000, 1000 }), setUserID(st{}), true, event.PrivNoGain},
		{"its files as the user", abi.OpCommit, setUserID(st{}), with(setUserID(st{}), func(s *st) { s.UIDFs = 1000 }), true, event.PrivNoGain},
		{"a set-user-ID program starts", abi.OpExec, user(st{}), setUserID(st{CapPermitted: sysAdmin}), true, event.PrivGained},
		{"a set-group-ID program starts", abi.OpExec, user(st{}), with(user(st{}), func(s *st) { s.GIDEffective, s.GIDSaved, s.GIDFs = 42, 42, 42 }), true, event.PrivGained},
		{"and becomes that group", abi.OpSetgid, with(user(st{}), func(s *st) { s.GIDEffective, s.GIDSaved, s.GIDFs = 42, 42, 42 }), with(user(st{}), func(s *st) { s.GIDReal, s.GIDEffective, s.GIDSaved, s.GIDFs = 42, 42, 42, 42 }), true, event.PrivGained},
		{"an exploit", abi.OpCommit, user(st{}), host(st{CapPermitted: sysAdmin}), true, event.PrivGained},
		{"sudo becomes root", abi.OpSetresuid, setUserID(st{}), with(setUserID(st{}), func(s *st) { s.UIDReal = 0 }), true, event.PrivGained},
		{"su becomes another user", abi.OpSetuid, setUserID(st{}), with(setUserID(st{}), func(s *st) { s.UIDReal, s.UIDEffective, s.UIDSaved, s.UIDFs = 1001, 1001, 1001, 1001 }), true, event.PrivGained},
		{"another group", abi.OpSetgid, user(st{}), with(user(st{}), func(s *st) { s.GIDEffective = 42 }), true, event.PrivGained},
		{"files as another user", abi.OpSetresuid, user(st{}), with(user(st{}), func(s *st) { s.UIDFs = 1001 }), true, event.PrivGained},
		{"other groups", abi.OpSetgroups, user(st{Ngroups: 3}), user(st{Ngroups: 3}), true, event.PrivUnknown},
		{"no other groups", abi.OpSetgroups, user(st{Ngroups: 3}), user(st{}), true, event.PrivNoGain},
		{"root steps down", abi.OpSetresuid, host(st{CapPermitted: sysAdmin}), user(st{}), true, event.PrivNoGain},
		{"root sets groups", abi.OpSetgroups, host(st{}), host(st{Ngroups: 5}), true, event.PrivNoGain},
		{"a container's other user", abi.OpSetresuid, with(user(st{}), func(s *st) { s.UsernsInum = elsewhere }), with(user(st{}), func(s *st) { s.UsernsInum, s.UIDReal = elsewhere, 100999 }), true, event.PrivNoGain},
		{"root on the host from a container", abi.OpSetresuid, with(user(st{}), func(s *st) { s.UsernsInum = elsewhere }), with(user(st{}), func(s *st) { s.UsernsInum, s.UIDReal = elsewhere, 0 }), true, event.PrivGained},
		{"another namespace meanwhile", abi.OpCapset, user(st{}), with(user(st{}), func(s *st) { s.UsernsInum = elsewhere }), true, event.PrivUnknown},
		{"refused", abi.OpSetuid, user(st{}), user(st{}), false, event.PrivRefused},
		{"a seccomp filter", abi.OpSeccomp, user(st{}), user(st{}), true, event.PrivNoGain},
	} {
		p := abi.PrivPayload{Before: tc.before, After: tc.after, Operation: uint32(tc.op), FieldsPresent: uint32(
			abi.FieldBeforeCred | abi.FieldAfterCred | abi.FieldBeforeUserns | abi.FieldAfterUserns)}
		if got := privEffect(&p, tc.ok); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if p.FieldsPresent = 0; tc.ok && tc.op != abi.OpSeccomp && privEffect(&p, true) != event.PrivUnknown {
			t.Errorf("%s: judged without credentials to compare", tc.name)
		}
	}
	const filesystem, mounts = 0x200, 0x20000
	for _, tc := range []struct {
		op    abi.PrivOp
		flags uint32
		ret   int32
		want  event.PrivEffect
	}{
		{abi.OpUnshare, mounts, 0, event.PrivUnknown},
		{abi.OpUnshare, mounts | filesystem, 0, event.PrivUnknown},
		{abi.OpUnshare, filesystem, 0, event.PrivNoGain},
		{abi.OpUnshare, mounts, -1, event.PrivRefused},
		{abi.OpSetns, 0, 0, event.PrivUnknown},
		{abi.OpSetns, 0, -1, event.PrivRefused},
		{abi.OpClone, mounts, 0, event.PrivUnknown},
		{abi.OpSetuid, 0, -1, event.PrivRefused},
	} {
		raw := newPrivRecord(tc.op)
		privFields(raw, abi.FieldBeforeCred, abi.FieldAfterCred, abi.FieldBeforeUserns, abi.FieldAfterUserns, abi.FieldNsFlags)
		put32(raw, abi.OffsetEventPayload+abi.OffsetPrivPayloadNsFlags, tc.flags)
		putI32(raw, abi.OffsetEventRet, tc.ret)
		if e := decode(t, raw); e.Privil.Effect != tc.want {
			t.Errorf("%s with flags %#x returning %d: %q, want %q", tc.op, tc.flags, tc.ret, e.Privil.Effect, tc.want)
		}
	}
	raw := newPrivRecord(abi.OpUnshare)
	if e := decode(t, raw); e.Privil.Effect != event.PrivUnknown {
		t.Errorf("an unshare with unread flags has effect %q", e.Privil.Effect)
	}
}

// The capability delta is the thing two snapshots were added to make
// computable. internal/risk/privilege.go names the defect it closes: "A delta
// needs a before and an after. The repository has neither."
func TestDecodePrivilegeComputesCapabilityDelta(t *testing.T) {
	const (
		capChown    = 1 << 0
		capNetRaw   = 1 << 13
		capSysAdmin = 1 << 21
	)

	t.Run("gained capabilities are named", func(t *testing.T) {
		raw := newPrivRecord(abi.OpCapset)
		privFields(raw, abi.FieldBeforeCred, abi.FieldAfterCred,
			abi.FieldBeforeUserns, abi.FieldAfterUserns)
		put64(raw, privBefore(abi.OffsetPrivStateCapEffective), capChown)
		put64(raw, privAfter(abi.OffsetPrivStateCapEffective), capChown|capSysAdmin|capNetRaw)

		e, err := NewDecoder().Decode(raw)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		want := []string{"CAP_NET_RAW", "CAP_SYS_ADMIN"}
		if !reflect.DeepEqual(e.Privil.CapabilitiesAdded, want) {
			t.Errorf("CapabilitiesAdded = %v, want %v", e.Privil.CapabilitiesAdded, want)
		}
	})

	t.Run("dropped capabilities are not reported as added", func(t *testing.T) {
		raw := newPrivRecord(abi.OpCapset)
		privFields(raw, abi.FieldBeforeCred, abi.FieldAfterCred,
			abi.FieldBeforeUserns, abi.FieldAfterUserns)
		put64(raw, privBefore(abi.OffsetPrivStateCapEffective), capChown|capSysAdmin)
		put64(raw, privAfter(abi.OffsetPrivStateCapEffective), capChown)

		e, err := NewDecoder().Decode(raw)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if e.Privil.CapabilitiesAdded != nil {
			t.Errorf("CapabilitiesAdded = %v; the field holds additions only",
				e.Privil.CapabilitiesAdded)
		}
	})

	// The guard the whole design turns on. unshare(CLONE_NEWUSER) hands the
	// caller a full capability set inside the namespace it just created, so
	// subtracting one snapshot from the other across such a call reports a gain
	// of nearly every capability in Linux — and configs/rules.default.yaml
	// blocks priv.escalate terminally, which would hard-block every
	// containerized build step on the host. Sets from two user namespaces are
	// not the same quantity.
	t.Run("a user namespace change withholds the delta", func(t *testing.T) {
		raw := newPrivRecord(abi.OpUnshare)
		privFields(raw, abi.FieldBeforeCred, abi.FieldAfterCred,
			abi.FieldBeforeUserns, abi.FieldAfterUserns, abi.FieldNsFlags)
		put64(raw, privBefore(abi.OffsetPrivStateCapEffective), 0)
		put64(raw, privAfter(abi.OffsetPrivStateCapEffective), 0x1FFFFFFFFFF)
		put32(raw, privBefore(abi.OffsetPrivStateUsernsInum), 4026531837)
		put32(raw, privAfter(abi.OffsetPrivStateUsernsInum), 4026532999)
		put32(raw, abi.OffsetEventPayload+abi.OffsetPrivPayloadNsFlags, 0x10000000)

		e, err := NewDecoder().Decode(raw)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if e.Privil.CapabilitiesAdded != nil {
			t.Errorf("CapabilitiesAdded = %v; capability sets from two user namespaces are not "+
				"comparable", e.Privil.CapabilitiesAdded)
		}
		if e.Capability != capability.KindPrivNamespace {
			t.Errorf("Capability = %q, want %q", e.Capability, capability.KindPrivNamespace)
		}
	})

	// Unknown is not unchanged. Without both userns bits the namespaces cannot
	// be compared, so the delta is withheld on the same grounds as an outright
	// change.
	t.Run("an unobserved user namespace withholds the delta", func(t *testing.T) {
		raw := newPrivRecord(abi.OpCapset)
		privFields(raw, abi.FieldBeforeCred, abi.FieldAfterCred)
		put64(raw, privAfter(abi.OffsetPrivStateCapEffective), capSysAdmin)

		e, err := NewDecoder().Decode(raw)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if e.Privil.CapabilitiesAdded != nil {
			t.Errorf("CapabilitiesAdded = %v; the user namespace was not observed",
				e.Privil.CapabilitiesAdded)
		}
	})

	// A capability this build has no name for is still one that was gained.
	// Rendering it numerically keeps it in the audit record; dropping it would
	// lose the one direction that matters.
	t.Run("a capability past the end of the name table is rendered numerically", func(t *testing.T) {
		raw := newPrivRecord(abi.OpCapset)
		privFields(raw, abi.FieldBeforeCred, abi.FieldAfterCred,
			abi.FieldBeforeUserns, abi.FieldAfterUserns)
		put64(raw, privAfter(abi.OffsetPrivStateCapEffective), 1<<62)

		e, err := NewDecoder().Decode(raw)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if !reflect.DeepEqual(e.Privil.CapabilitiesAdded, []string{"CAP_62"}) {
			t.Errorf("CapabilitiesAdded = %v, want [CAP_62]", e.Privil.CapabilitiesAdded)
		}
	})
}

// ns_flags renders as NamespaceType, and only when its bit says it was captured.
//
// The user namespace wins when several bits are set, because unshare takes a
// mask and NamespaceType is one string: it is the namespace that lives in
// struct cred and the one that changes what a process may do rather than what
// it can see.
func TestDecodePrivilegeNamespaceType(t *testing.T) {
	const (
		newNS   = 0x00020000
		newUser = 0x10000000
		newNet  = 0x40000000
		newFS   = 0x00000200 // CLONE_FS: legal for unshare, not a namespace
	)
	cases := []struct {
		name  string
		flags uint32
		set   bool
		want  string
	}{
		{"user", newUser, true, "user"},
		{"net", newNet, true, "net"},
		{"mount", newNS, true, "mount"},
		{"user wins over mount", newUser | newNS, true, "user"},
		{"a non-namespace clone bit names nothing", newFS, true, ""},
		{"setns naming no type", 0, true, ""},
		{"bit clear: not captured", newUser, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := newPrivRecord(abi.OpUnshare)
			if c.set {
				privFields(raw, abi.FieldBeforeCred, abi.FieldAfterCred, abi.FieldNsFlags)
			}
			put32(raw, abi.OffsetEventPayload+abi.OffsetPrivPayloadNsFlags, c.flags)

			e, err := NewDecoder().Decode(raw)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if e.Privil.NamespaceType != c.want {
				t.Errorf("NamespaceType = %q, want %q", e.Privil.NamespaceType, c.want)
			}
		})
	}
}

// A failed privilege change decodes as an attempt, not as a change.
//
// The header defines `ret` as the syscall return and this event needs no
// special case: a negative return means the kernel committed nothing, so both
// snapshots hold the same values and Result says the call failed. Both are
// emitted, because an agent that repeatedly fails to reach uid 0 has said
// something about itself.
func TestDecodePrivilegeReportsAttemptedChange(t *testing.T) {
	raw := newPrivRecord(abi.OpSetuid)
	putI32(raw, abi.OffsetEventRet, -1) // -EPERM
	put32(raw, privBefore(abi.OffsetPrivStateUIDEffective), 1000)
	put32(raw, privAfter(abi.OffsetPrivStateUIDEffective), 1000)

	e, err := NewDecoder().Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if e.Result.Succeeded {
		t.Error("Succeeded = true on a call the kernel refused")
	}
	if e.Result.Errno != "EPERM" {
		t.Errorf("Errno = %q, want EPERM", e.Result.Errno)
	}
	if got := uids(e); got != "1000 -> 1000" {
		t.Errorf("uids = %s; a refused call commits nothing", got)
	}
	// The capability the record claims is the one it attempted, not a weaker
	// one chosen because the attempt failed. A failed action is a governance
	// signal in its own right.
	if e.Capability != capability.KindPrivSetuid {
		t.Errorf("Capability = %q, want %q", e.Capability, capability.KindPrivSetuid)
	}
}

// A record in the ABI v1 privilege layout is refused on its version, and is
// refused before any of its fields is believed.
//
// This is the case the version bump exists for. Version 1 and version 2 both
// describe an 856-byte record — the payload union is sized by
// struct allseer_exec_payload and the privilege payload grew from 32 bytes to
// 208 inside it — so the loader's BTF size comparison cannot tell them apart,
// and neither can a length check. Only the version field can. The header calls
// this exactly: a version catches "a layout that stayed the same size and
// changed meaning".
//
// The bytes below are laid out where ABI v1 put them: caps_effective at payload
// offset 0, old_uid at 16, new_uid at 20, operation at 24. Under v2 those same
// offsets fall inside `before` — a capability set, then uid_effective and
// uid_saved. So a decoder that skipped the version check would not error; it
// would report a plausible privilege event with the wrong uids, which is the
// failure the header's preamble names as "plausible garbage that flows straight
// into governance decisions".
//
// No compatibility shim exists for these records and none should: no probe ever
// emitted ALLSEER_EVT_PRIV_CHANGE under version 1, so there is no v1 privilege
// record anywhere to be read.
func TestDecodeRefusesSupersededPrivilegeLayout(t *testing.T) {
	const (
		v1CapsEffective = 0
		v1OldUID        = 16
		v1NewUID        = 20
		v1Operation     = 24
	)
	raw := newRecord(abi.EvtPrivChange)
	put32(raw, abi.OffsetEventVersion, 1)
	put64(raw, abi.OffsetEventPayload+v1CapsEffective, 0x3fffffffff)
	put32(raw, abi.OffsetEventPayload+v1OldUID, 1000)
	put32(raw, abi.OffsetEventPayload+v1NewUID, 0)
	put32(raw, abi.OffsetEventPayload+v1Operation, 2)

	if len(raw) != abi.RecordSize {
		t.Fatalf("the v1 record is %d bytes and this build expects %d; the two layouts are "+
			"supposed to be the same size, which is why the version field is the only thing "+
			"that separates them", len(raw), abi.RecordSize)
	}

	e, err := NewDecoder().Decode(raw)
	if !errors.Is(err, ErrABIVersionMismatch) {
		t.Fatalf("err = %v, want ErrABIVersionMismatch", err)
	}
	if e != nil {
		t.Fatal("a v1 privilege record decoded into an event")
	}
	// Refused on the version and not on anything downstream. Operation 2 is
	// ALLSEER_PRIV_OP_SETREUID under v2 and would decode cleanly, so a run that
	// reached the operation check at all would mean the version was not
	// consulted first.
	for _, wrong := range []error{ErrUnsetPrivOp, ErrUnknownPrivOp} {
		if errors.Is(err, wrong) {
			t.Errorf("refused as %v, which is a conclusion drawn from fields this build cannot "+
				"claim to be reading correctly", wrong)
		}
	}
}

// An AF_UNIX connect is ipc.unixsocket; every other family is net.connect.
//
// The decision kindForConnectFamily documents, asserted at the boundary that
// makes it: the address family is the one field the probe reliably fills for a
// unix socket, and pkg/capability defines net.connect as reaching "a remote
// endpoint" — which an AF_UNIX socket has none of.
//
// The domain moves with the kind, and that is the part worth pinning: a connect
// over AF_UNIX is an IPC event carrying a network payload, which the event
// schema permits because it requires a network payload when the domain is
// network and says nothing that forbids one elsewhere.
func TestDecodeConnectFamilySelectsCapability(t *testing.T) {
	cases := []struct {
		name   string
		family uint16
		kind   capability.Kind
		domain capability.Domain
	}{
		{"AF_UNIX is IPC", 1, capability.KindIPCUnixSock, capability.DomainIPC},
		{"AF_INET is network", 2, capability.KindNetConnect, capability.DomainNetwork},
		{"AF_INET6 is network", 10, capability.KindNetConnect, capability.DomainNetwork},
		// A family the decoder does not recognise is not quietly promoted to
		// IPC. Only AF_UNIX is, because only AF_UNIX is known not to leave the
		// host.
		{"AF_NETLINK stays network", 16, capability.KindNetConnect, capability.DomainNetwork},
		{"AF_UNSPEC stays network", 0, capability.KindNetConnect, capability.DomainNetwork},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := newRecord(abi.EvtNetConnect)
			put16(raw, offNetFamily, c.family)
			e := decode(t, raw)

			if e.Capability != c.kind {
				t.Errorf("capability = %q, want %q", e.Capability, c.kind)
			}
			if e.Domain != c.domain {
				t.Errorf("domain = %q, want %q", e.Domain, c.domain)
			}
			// The payload rides along either way. The record is a connect
			// whichever kind it decodes to, and the family is in it.
			if e.Network == nil {
				t.Fatal("a connect decoded with no network payload")
			}
		})
	}
}

// A connect the kernel refused before it had an address names no socket, and
// nothing invents one: the target is empty and no address is claimed.
func TestDecodeUnixConnectWithoutANameHasNoTarget(t *testing.T) {
	raw := newRecord(abi.EvtNetConnect)
	put16(raw, offNetFamily, 1)
	put16(raw, offNetSockType, 1)
	// Bytes that would read as an address if the family were misread.
	copy(raw[offNetDaddr:], []byte{0x2f, 0x74, 0x6d, 0x70})

	e := decode(t, raw)

	if e.Capability != capability.KindIPCUnixSock {
		t.Fatalf("capability = %q, want %q", e.Capability, capability.KindIPCUnixSock)
	}
	if e.Network.AddressFamily != "AF_UNIX" {
		t.Errorf("address family = %q, want AF_UNIX", e.Network.AddressFamily)
	}
	if e.Network.DestAddr != "" {
		t.Errorf("dest addr = %q; a socket path is not an address and none was captured",
			e.Network.DestAddr)
	}
	if e.Network.DestPort != 0 {
		t.Errorf("dest port = %d, want 0", e.Network.DestPort)
	}

	obs, err := resolve.Observe(e)
	if err != nil {
		t.Fatalf("resolve.Observe: %v", err)
	}
	if obs.Kind != capability.KindIPCUnixSock || obs.Domain != capability.DomainIPC {
		t.Errorf("observation = %q/%q, want %q/%q",
			obs.Kind, obs.Domain, capability.KindIPCUnixSock, capability.DomainIPC)
	}
	if obs.Target != "" {
		t.Errorf("target = %q; this record does not say which unix socket was reached", obs.Target)
	}
}

// The socket a connect reached is what an envelope and a rule match on, by the
// kernel's name for it when there is one.
func TestDecodeUnixConnectNamesTheSocket(t *testing.T) {
	const info, kernel = uint32(abi.AllseerPathInfo), uint32(abi.AllseerPathKernel)
	cases := []struct {
		name, path      string
		flags           uint32
		shown, resolved string
	}{
		{"by the kernel", "docker.sock/run/", info | kernel | uint32(abi.AllseerDirComplete), "/run/docker.sock", "/run/docker.sock"},
		{"by the kernel, cut short", "docker.sock/run/", info | kernel | uint32(abi.AllseerDirTruncated), "", ""},
		{"by the caller", "/run/docker.sock", info, "/run/docker.sock", ""},
		{"by the caller, relative", "docker.sock", info, "docker.sock", ""},
		{"abstract", "@/tmp/.X11-unix/X0", info | uint32(abi.AllseerPathAbstract), "@/tmp/.X11-unix/X0", "/@abstract/tmp/.X11-unix/X0"},
		{"abstract without a slash", "@bus", info | uint32(abi.AllseerPathAbstract), "@bus", "/@abstract/bus"},
		{"not captured", "/run/docker.sock", 0, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := newRecord(abi.EvtNetConnect)
			put16(raw, offNetFamily, 1)
			put32(raw, abi.OffsetEventPayload+abi.OffsetNetPayloadPathFlags, c.flags)
			copy(raw[abi.OffsetEventPayload+abi.OffsetNetPayloadPath:], c.path)
			e := decode(t, raw)
			if c.shown == "" {
				if e.File != nil {
					t.Fatalf("file = %+v from a record that names no socket", e.File)
				}
				return
			}
			if e.File == nil || e.File.Path != c.shown || e.File.ResolvedPath != c.resolved {
				t.Fatalf("file = %+v, want %q resolved to %q", e.File, c.shown, c.resolved)
			}
			if obs, err := resolve.Observe(e); err != nil || obs.Target != c.resolved {
				t.Errorf("target = %q, %v; want %q", obs.Target, err, c.resolved)
			}
			if relative := !strings.HasPrefix(c.shown, "/") && c.resolved == ""; relative != (e.File.DirStatus == "unavailable") {
				t.Errorf("directory status %q for %q", e.File.DirStatus, c.shown)
			}
		})
	}
	// The field belongs to AF_UNIX. Anything in it otherwise is not a name.
	raw := newRecord(abi.EvtNetConnect)
	put16(raw, offNetFamily, 2)
	put32(raw, abi.OffsetEventPayload+abi.OffsetNetPayloadPathFlags, info)
	copy(raw[abi.OffsetEventPayload+abi.OffsetNetPayloadPath:], "/run/docker.sock")
	if e := decode(t, raw); e.File != nil {
		t.Errorf("an AF_INET connect names the file %+v", e.File)
	}
}

// A fixed-size string with no NUL in it filled its field, and the header states
// the consequence: truncation "must be treated as an enrichment failure, never
// as a complete path". event.Event has nowhere to carry that fact, so the
// record is refused rather than handed on as a prefix that looks whole.
func TestDecodeRefusesUnterminatedStrings(t *testing.T) {
	cases := []struct {
		name  string
		field string
		build func() []byte
	}{
		{
			name: "comm", field: "proc.comm",
			build: func() []byte {
				raw := newRecord(abi.EvtProcExit)
				fill(raw, abi.OffsetEventProc+abi.OffsetProcComm, abi.CommLen)
				return raw
			},
		},
		{
			name: "file path", field: "file.path",
			build: func() []byte {
				raw := newRecord(abi.EvtFileOpen)
				fill(raw, offFilePath, abi.PathMax)
				return raw
			},
		},
		{
			name: "exec filename", field: "exec.filename",
			build: func() []byte {
				raw := newRecord(abi.EvtProcExec)
				fill(raw, offExecFilename, abi.PathMax)
				return raw
			},
		},
		{
			name: "an argv row", field: "exec.argv[2]",
			build: func() []byte {
				raw := newRecord(abi.EvtProcExec)
				put32(raw, offExecArgc, 4)
				putStr(raw, offExecFilename, "/bin/sh")
				fill(raw, offArgv(2), abi.ArgLen)
				return raw
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, err := NewDecoder().Decode(tc.build())
			if !errors.Is(err, ErrTruncatedString) {
				t.Fatalf("err = %v, want %v", err, ErrTruncatedString)
			}
			if e != nil {
				t.Error("a truncated record returned an event")
			}
			if !strings.Contains(err.Error(), tc.field) {
				t.Errorf("the error does not name the field %q: %v", tc.field, err)
			}
		})
	}

	// One byte less fills the field with a terminator and is a complete value,
	// so it is accepted. The boundary is where the two behaviours meet and is
	// worth pinning on both sides.
	raw := newRecord(abi.EvtFileOpen)
	fill(raw, offFilePath, abi.PathMax-1)
	e, err := NewDecoder().Decode(raw)
	if err != nil {
		t.Fatalf("a path of exactly PathMax-1 bytes was refused: %v", err)
	}
	if len(e.File.Path) != abi.PathMax-1 {
		t.Errorf("len(Path) = %d, want %d", len(e.File.Path), abi.PathMax-1)
	}

	// A row past argc is never read, so garbage there cannot refuse a record
	// the probe considered complete.
	raw = newRecord(abi.EvtProcExec)
	put32(raw, offExecArgc, 1)
	putStr(raw, offExecFilename, "/bin/sh")
	putStr(raw, offArgv(0), "sh")
	fill(raw, offArgv(1), abi.ArgLen)
	if _, err := NewDecoder().Decode(raw); err != nil {
		t.Errorf("an unread argv row refused the record: %v", err)
	}
}

// --- properties of every decoded event ----------------------------------------------------

// The decoder fills what the record says and nothing else. Everything that
// needs session state, a boot offset, a resolver, or a counter is left zero for
// the stage that owns it.
func TestDecodedEventCarriesNoEnrichmentOrSessionState(t *testing.T) {
	for _, typ := range abi.AllEventTypes() {
		if CapabilitiesFor(typ) == nil {
			continue // refused types produce no event
		}
		t.Run(typ.String(), func(t *testing.T) {
			raw := newDecodableRecord(typ)
			putStr(raw, abi.OffsetEventProc+abi.OffsetProcComm, "sh")
			e := decode(t, raw)

			if e.ID != "" {
				t.Errorf("ID = %q; uniqueness needs a counter and Decode is stateless", e.ID)
			}
			if e.SessionID != "" {
				t.Errorf("SessionID = %q; attribution is the collector's, via cgroup and ancestry", e.SessionID)
			}
			if e.Sequence != 0 {
				t.Errorf("Sequence = %d; a per-session counter is the collector's", e.Sequence)
			}
			if !e.WallClock.Equal(time.Time{}) {
				t.Errorf("WallClock = %v; the boot-offset strategy is an open decision in pkg/event, "+
					"and a wall time built on an unmeasured offset reads as observed", e.WallClock)
			}
			if e.Dropped != 0 {
				t.Errorf("Dropped = %d; loss is visible to the reader that saw the gap", e.Dropped)
			}
			if !reflect.DeepEqual(e.Observation, capability.Observation{}) {
				t.Errorf("Observation = %+v; resolution runs after enrichment, on the resolved path", e.Observation)
			}
			if e.Syscall != "" {
				t.Errorf("Syscall = %q; the record carries no syscall identifier, so any name would be a guess", e.Syscall)
			}
		})
	}
}

// Exactly one payload, and it is the one the domain requires. This is the rule
// api/schema/event.v1alpha1.schema.json states as an allOf, asserted against
// the decoder that has to satisfy it.
func TestPayloadMatchesDomain(t *testing.T) {
	for _, typ := range abi.AllEventTypes() {
		if CapabilitiesFor(typ) == nil {
			continue
		}
		t.Run(typ.String(), func(t *testing.T) {
			e := decode(t, newDecodableRecord(typ))

			set := 0
			for _, present := range []bool{e.File != nil, e.Network != nil, e.Exec != nil, e.Privil != nil, e.Target != nil} {
				if present {
					set++
				}
			}
			if set > 1 {
				t.Fatalf("%d payloads set on one event", set)
			}

			switch e.Domain {
			case capability.DomainFilesystem:
				if e.File == nil {
					t.Error("a filesystem event has no file payload, which the event schema requires")
				}
			case capability.DomainNetwork:
				if e.Network == nil {
					t.Error("a network event has no network payload, which the event schema requires")
				}
			case capability.DomainProcess:
				// exec and ptrace carry a payload; exit designates no union
				// member, and the schema requires none for the domain.
				if typ == abi.EvtProcExec && e.Exec == nil {
					t.Error("an exec has no exec payload")
				}
				if typ != abi.EvtProcExec && e.Exec != nil {
					t.Error("a non-exec process event carries an exec payload")
				}
				if (typ == abi.EvtPtrace) != (e.Target != nil) {
					t.Errorf("target process present: %v", e.Target != nil)
				}
			case capability.DomainPrivilege:
				// The payload is always attached, because which of its fields
				// are readable is stated by fields_present rather than by the
				// pointer being nil. A privilege event with no payload at all
				// would leave the operation nowhere to be reported.
				if e.Privil == nil {
					t.Error("a privilege event has no privilege payload")
				}
			default:
				t.Errorf("unexpected domain %q", e.Domain)
			}

			// A privilege payload rides on the privilege domain and on nothing
			// else.
			if e.Privil != nil && e.Domain != capability.DomainPrivilege {
				t.Errorf("a privilege payload rode on a %s event", e.Domain)
			}
		})
	}
}

// A zeroed record with a type is not an error, and the values it decodes to are
// the zero values rather than anything inferred. The all-zero case is what a
// probe that reserved and filled only the header produces, and what most fuzz
// inputs start from.
func TestZeroValuedRecordDecodesToZeroValues(t *testing.T) {
	e := decode(t, newRecord(abi.EvtFileOpen))

	if e.Capability != capability.KindFileRead {
		t.Errorf("Capability = %q, want %q: flags 0 is O_RDONLY", e.Capability, capability.KindFileRead)
	}
	if e.Process != (event.Process{}) {
		t.Errorf("Process = %+v, want the zero value", e.Process)
	}
	if e.Result != (event.Result{Succeeded: true}) {
		t.Errorf("Result = %+v; ret 0 is a success returning zero", e.Result)
	}
	// The one deliberate exception: path_flags of zero means no probe vouched
	// for the path, so it is marked possibly truncated rather than trusted.
	if *e.File != (event.FilePayload{Truncated: true}) {
		t.Errorf("file payload = %+v, want the zero value with Truncated set", *e.File)
	}

	// A zeroed network record names the family and protocol it has rather than
	// inventing ones it does not.
	n := decode(t, newRecord(abi.EvtNetConnect)).Network
	if n.AddressFamily != "AF_UNSPEC" {
		t.Errorf("AddressFamily = %q, want AF_UNSPEC", n.AddressFamily)
	}
	if n.Protocol != "" || n.SocketType != "" || n.DestAddr != "" {
		t.Errorf("a zeroed network payload claimed a protocol, socket type, or address: %+v", *n)
	}
}

// Decoding is deterministic and does not alias the caller's buffer. The ring
// buffer reader owns that memory and may reuse it for the next record; an event
// holding a view into it would change after the fact.
func TestDecodeIsDeterministicAndCopiesItsInput(t *testing.T) {
	raw := newRecord(abi.EvtProcExec)
	put32(raw, offExecArgc, 2)
	putStr(raw, offExecFilename, "/usr/bin/git")
	putStr(raw, offArgv(0), "git")
	putStr(raw, offArgv(1), "status")
	putStr(raw, abi.OffsetEventProc+abi.OffsetProcComm, "git")

	first := decode(t, raw)
	second := decode(t, raw)
	if !reflect.DeepEqual(first, second) {
		t.Fatal("decoding the same bytes twice gave different events")
	}

	before := *first.Exec
	for i := range raw {
		raw[i] = 0xFF
	}
	if !reflect.DeepEqual(*first.Exec, before) {
		t.Error("the event changed when the source buffer was overwritten; it aliases memory the " +
			"ring buffer reader will reuse")
	}
}

// The decoded event is consumable by the stage that follows it, and yields the
// observation the validator will evaluate.
//
// The unevaluable target is the assertion worth having: before enrichment there
// is no resolved path, resolve.Observe refuses to fall back to the syscall path,
// and so a decoded file event cannot accidentally match a grant. That is the
// fail-closed direction, and it holds because of what the decoder does not do.
func TestDecodedEventsResolveToObservations(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		raw := newRecord(abi.EvtFileOpen)
		putStr(raw, offFilePath, "../../etc/shadow")

		obs, err := resolve.Observe(decode(t, raw))
		if err != nil {
			t.Fatalf("Observe: %v", err)
		}
		if obs.Kind != capability.KindFileRead || obs.Domain != capability.DomainFilesystem {
			t.Errorf("observation = %+v", obs)
		}
		if obs.Target != "" {
			t.Errorf("Target = %q; an unresolved path must not reach selector matching", obs.Target)
		}
	})

	t.Run("exec", func(t *testing.T) {
		raw := newRecord(abi.EvtProcExec)
		put32(raw, offExecArgc, 2)
		put32(raw, offExecFlags, uint32(abi.AllseerPathInfo))
		putStr(raw, offExecFilename, "/usr/bin/node")
		putStr(raw, offArgv(0), "node")
		putStr(raw, offArgv(1), "tools/publish.js")

		obs, err := resolve.Observe(decode(t, raw))
		if err != nil {
			t.Fatalf("Observe: %v", err)
		}
		if obs.Target != "/usr/bin/node" {
			t.Errorf("Target = %q", obs.Target)
		}
		if got := obs.Attributes[capability.AttrArgv]; got != "node tools/publish.js" {
			t.Errorf("argv attribute = %q", got)
		}
	})

	t.Run("network", func(t *testing.T) {
		raw := newRecord(abi.EvtNetConnect)
		put16(raw, offNetFamily, 2)
		put16(raw, offNetProtocol, 6)
		put16(raw, offNetDport, 443)
		copy(raw[offNetDaddr:], []byte{192, 0, 2, 55})

		obs, err := resolve.Observe(decode(t, raw))
		if err != nil {
			t.Fatalf("Observe: %v", err)
		}
		if obs.Target != "192.0.2.55:443" {
			t.Errorf("Target = %q", obs.Target)
		}
		if obs.Attributes[capability.AttrProtocol] != "tcp" {
			t.Errorf("protocol attribute = %q", obs.Attributes[capability.AttrProtocol])
		}
		// DNS correlation did not happen because the decoder does not do it,
		// and the record says so rather than leaving it to be inferred.
		if obs.Attributes[capability.AttrHostnameCorrelated] != "false" {
			t.Error("an uncorrelated destination was not marked as such")
		}
	})
}

// --- benchmarks ----------------------------------------------------------------------
//
// Decode is hot-path code: it runs once per syscall the probes report.

func BenchmarkDecodeFileOpen(b *testing.B) {
	raw := newRecord(abi.EvtFileOpen)
	put32(raw, offFileFlags, 0x241)
	putStr(raw, offFilePath, "/home/dev/project/internal/middleware/limit.go")
	putStr(raw, abi.OffsetEventProc+abi.OffsetProcComm, "go")
	benchmarkDecode(b, raw)
}

func BenchmarkDecodeExec(b *testing.B) {
	raw := newRecord(abi.EvtProcExec)
	put32(raw, offExecArgc, abi.ArgvMax)
	putStr(raw, offExecFilename, "/usr/bin/gcc")
	for i := range abi.ArgvMax {
		putStr(raw, offArgv(i), "-Wall")
	}
	putStr(raw, abi.OffsetEventProc+abi.OffsetProcComm, "gcc")
	benchmarkDecode(b, raw)
}

func BenchmarkDecodeNetConnect(b *testing.B) {
	raw := newRecord(abi.EvtNetConnect)
	put16(raw, offNetFamily, 2)
	put16(raw, offNetProtocol, 6)
	put16(raw, offNetDport, 443)
	copy(raw[offNetDaddr:], []byte{192, 0, 2, 55})
	putStr(raw, abi.OffsetEventProc+abi.OffsetProcComm, "node")
	benchmarkDecode(b, raw)
}

func benchmarkDecode(b *testing.B, raw []byte) {
	b.Helper()
	d := NewDecoder()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		e, err := d.Decode(raw)
		if err != nil {
			b.Fatal(err)
		}
		_ = e
	}
}

// ABI v3: the openat directory capture and path flags.
func TestDecodeBaseDirectory(t *testing.T) {
	info := uint32(abi.AllseerPathInfo)
	cwd := uint32(abi.AllseerDirCwd)
	fd := uint32(abi.AllseerDirFd)
	complete := uint32(abi.AllseerDirComplete)

	cases := []struct {
		name                         string
		path, dir                    string
		flags                        uint32
		dirfd                        int32
		wantDir, wantSrc, wantStatus string
		wantTruncated                bool
	}{
		{"cwd walk", "shadow", "etc/", info | cwd | complete, -100, "/etc", "cwd", "complete", false},
		{"dirfd walk", "a/b.txt", "proj/u/home/", info | fd | complete, 7, "/home/u/proj", "fd:7", "complete", false},
		{"root directory", "etc/passwd", "", info | cwd | complete, -100, "/", "cwd", "complete", false},
		{"absolute ignores dir", "/etc/shadow", "x/", info | cwd | complete, -100, "", "", "", false},
		{"dir truncated", "f", "a/", info | cwd | uint32(abi.AllseerDirTruncated), -100, "", "cwd", "truncated", false},
		{"dir unavailable", "f", "", info | fd | uint32(abi.AllseerDirUnavailable), 99, "", "fd:99", "unavailable", false},
		{"dir deleted wins", "f", "gone/", info | cwd | complete | uint32(abi.AllseerDirDeleted), -100, "", "cwd", "deleted", false},
		{"no source", "f", "", info | complete, 0, "", "", "unavailable", false},
		{"malformed walk", "f", "a//b/", info | cwd | complete, -100, "", "cwd", "unavailable", false},
		{"dotdot in walk", "f", "../a/", info | cwd | complete, -100, "", "cwd", "unavailable", false},
		{"path truncated", "f", "a/", info | uint32(abi.AllseerPathTruncated) | cwd | complete, -100, "/a", "cwd", "complete", true},
		{"path unreadable", "", "", info | uint32(abi.AllseerPathUnreadable), -100, "", "", "", true},
		{"flags never filled", "f", "a/", 0, 0, "", "", "unavailable", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := newRecord(abi.EvtFileOpen)
			put32(raw, offFilePFlags, c.flags)
			put32(raw, offFileDirfd, uint32(c.dirfd))
			putStr(raw, offFilePath, c.path)
			putStr(raw, offFileDir, c.dir)
			f := decode(t, raw).File
			if f.Dir != c.wantDir || f.DirSource != c.wantSrc || f.DirStatus != c.wantStatus || f.Truncated != c.wantTruncated {
				t.Errorf("got dir %q source %q status %q truncated %v; want %q %q %q %v",
					f.Dir, f.DirSource, f.DirStatus, f.Truncated, c.wantDir, c.wantSrc, c.wantStatus, c.wantTruncated)
			}
		})
	}
}

// ABI v4: a path read at syscall exit is carried as late, not as truncated,
// and a relative one keeps the directory captured with it.
func TestDecodePathLate(t *testing.T) {
	info := uint32(abi.AllseerPathInfo)
	late := uint32(abi.AllseerPathLate)
	cwdDone := uint32(abi.AllseerDirCwd | abi.AllseerDirComplete)

	raw := newRecord(abi.EvtFileOpen)
	put32(raw, offFilePFlags, info|late)
	putStr(raw, offFilePath, "/usr/lib/locale/locale-archive")
	f := decode(t, raw).File
	if !f.PathLate || f.Truncated || f.Path != "/usr/lib/locale/locale-archive" {
		t.Errorf("absolute: late %v truncated %v path %q", f.PathLate, f.Truncated, f.Path)
	}

	raw = newRecord(abi.EvtFileOpen)
	put32(raw, offFilePFlags, info|late|cwdDone)
	put32(raw, offFileDirfd, uint32(0xffffff9c))
	putStr(raw, offFilePath, "shadow")
	putStr(raw, offFileDir, "etc/")
	f = decode(t, raw).File
	if !f.PathLate || f.Dir != "/etc" || f.DirStatus != "complete" {
		t.Errorf("relative: late %v dir %q status %q", f.PathLate, f.Dir, f.DirStatus)
	}

	raw = newRecord(abi.EvtFileOpen)
	put32(raw, offFilePFlags, info)
	putStr(raw, offFilePath, "/etc/hostname")
	if f := decode(t, raw).File; f.PathLate {
		t.Error("an entry-time path decoded as late")
	}
}

// ABI v5: the record the security_file_open hook submits. Its `ret` is not a
// return value and must not decode as one, and its path is the kernel's own.
func TestDecodeKernelPathWithNoOutcome(t *testing.T) {
	raw := newRecord(abi.EvtFileOpen)
	put32(raw, abi.OffsetEventFlags, uint32(abi.AllseerEvtFOutcomeUnknown))
	put32(raw, offFilePFlags, uint32(abi.AllseerPathInfo|abi.AllseerPathKernel))
	putStr(raw, offFilePath, "/etc/shadow")
	e := decode(t, raw)

	if !e.File.KernelPath || e.File.PathLate || e.File.Truncated {
		t.Errorf("file = %+v, want a kernel path and nothing else", e.File)
	}
	// Succeeded, because the kernel opened the file; no return code, because
	// no syscall had returned when the record was written.
	if !e.Result.Succeeded || !e.Result.OutcomeUnobserved || e.Result.ReturnCode != 0 || e.Result.Errno != "" {
		t.Errorf("result = %+v, want succeeded with the outcome unobserved", e.Result)
	}

	// The same bytes without the flag are an ordinary open of fd 0.
	raw = newRecord(abi.EvtFileOpen)
	put32(raw, offFilePFlags, uint32(abi.AllseerPathInfo))
	putStr(raw, offFilePath, "/etc/shadow")
	if r := decode(t, raw).Result; r.OutcomeUnobserved || !r.Succeeded || r.ReturnCode != 0 {
		t.Errorf("result = %+v, want a plain successful open", r)
	}

	// A negative return with the flag set is still not read as an errno: the
	// field is meaningless, not inverted.
	raw = newRecord(abi.EvtFileOpen)
	put32(raw, abi.OffsetEventFlags, uint32(abi.AllseerEvtFOutcomeUnknown))
	putI32(raw, abi.OffsetEventRet, -13)
	put32(raw, offFilePFlags, uint32(abi.AllseerPathInfo|abi.AllseerPathKernel))
	putStr(raw, offFilePath, "/etc/shadow")
	if r := decode(t, raw).Result; r.Errno != "" || !r.Succeeded || r.ReturnCode != 0 {
		t.Errorf("result = %+v, want the return value ignored", r)
	}
}

// A truncated exec filename is carried, flagged, and never matched on.
func TestDecodeTruncatedExecFilename(t *testing.T) {
	raw := newRecord(abi.EvtProcExec)
	put32(raw, offExecFlags, uint32(abi.AllseerPathInfo|abi.AllseerPathTruncated))
	putStr(raw, offExecFilename, "/usr/bin/a-very-long-prefix")
	e := decode(t, raw)
	if !e.Exec.Truncated {
		t.Fatal("Truncated not set")
	}
	obs, err := resolve.Observe(e)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Target != "" {
		t.Fatalf("truncated filename became match target %q", obs.Target)
	}
}
