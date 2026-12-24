// Package audit writes governance decisions to durable storage.
//
// This is the concrete side of decision.Sink, which pkg/decision declares and
// deliberately does not implement: pkg/decision is the vocabulary every layer
// shares, and a file writer in it would drag os, buffering, and durability
// policy into the one package that is supposed to be pure contract.
//
// # Format
//
// Append-only JSON Lines, one record per line. Fixed by
// devdocs/architecture.md as a communication decision — an audit record has to be
// greppable and consumable by external tooling without a library — and by
// config.AuditConfig.Format, which names "jsonl". A line is either a
// decision.Decision or one of the session-level decision.Record types, and
// every line names its kind in a "record" field
// (api/schema/audit.v1alpha2.schema.json). The kind comes from each type's own
// JSON encoding: this package adds no envelope, no wrapper, and no field of its
// own. A second schema, invented here so the writer could be tidier, would be
// a second thing to keep in agreement with the types and the JSON schema, and
// they would drift.
//
// # What this package is not
//
// It does not judge. Attaching a sink changes no verdict, no score, no rule,
// and no action; it only records what the pipeline already decided. That is
// asserted in TestSinkChangesNoDecision rather than left as an intention.
//
// # Three contradictions in the shipped contracts, and how they are settled
//
// Each of these was recorded in STATUS.md before this package existed, and each
// had to be answered in words before it could be answered in code.
//
//  1. An unscored decision does not validate against the shipped schema.
//     decision.Decision.Risk is a value, not a pointer, so a decision from an
//     unscored pipeline or from any stage failure publishes "level": "" and
//     "factors": null. api/schema/decision.v1alpha2.schema.json requires level
//     to be one of five named levels and factors to be an array, and admits
//     neither. This writer serializes faithfully and does not resolve it. It
//     does not substitute "none" for the empty level, and it does not turn a
//     nil factor list into an empty array: an empty level is how a consumer
//     tells unscored from scored-none, and manufacturing a risk assessment to
//     satisfy a validator is the exact failure this project's treatment of
//     absent evidence exists to prevent. The disagreement is between the Go
//     type and the JSON schema, and closing it is a wire-format change that
//     must not ride along inside a feature.
//     TestUnscoredDecisionIsWrittenFaithfully pins the shape that actually
//     reaches disk, so whoever settles the schema has to come back here.
//
//  2. Nothing calls Flush. pipeline.EventPipeline.Run returns as soon as its
//     source closes and never flushes, so a sink that buffered in user space
//     would silently lose its last records on a clean shutdown. Rather than
//     invent a lifecycle the interfaces do not have — a background flusher, a
//     Close the interface does not declare, a Run that flushes — this sink does
//     not buffer across Emit calls. Every Emit performs one write. A record is
//     therefore in the operating system's hands the moment Emit returns, and
//     nothing is lost by never calling Flush. Flush remains meaningful and is
//     not a no-op: it fsyncs, which is what turns "written" into "survives a
//     machine crash". The scratch buffer this type holds is reused within a
//     single Emit and is empty between calls; it is an allocation optimization,
//     not a queue.
//
//  3. "Must not block" versus SyncWrites. decision.Sink's contract says an
//     implementation "must not block the pipeline; buffer or drop with a
//     counter instead", while config.AuditConfig.SyncWrites exists to force an
//     fsync per record, whose whole purpose is to block until the record is
//     durable. These are two sides of a trade the operator is the one entitled
//     to make, and the resolution taken here is that SyncWrites is that
//     operator's explicit choice and therefore permits the synchronous
//     durability operation the interface otherwise discourages. With SyncWrites
//     false — the default — Emit issues one write and never waits for a disk.
//     With it true, Emit additionally fsyncs and does block, visibly, because
//     that is what was asked for. Neither setting buffers or drops, so the
//     interface's suggested escape hatch is not implemented: dropping under
//     load is the backpressure policy, an open decision that cannot be settled
//     before M5 and M6 establish what the kernel side does under load. See
//     TODO(audit) at the bottom of this file.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/stringNameMahin/ALLSEER/internal/config"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// FormatJSONL is the only audit format this build writes.
//
// config.AuditConfig documents "jsonl" or "cbor". CBOR is named and not
// implemented, and an unimplemented format is refused at Open rather than
// silently downgraded to this one — an operator who configured cbor and got
// JSONL would have an audit log in a format nothing they built expects, and
// would not find out until they tried to read it.
const FormatJSONL = "jsonl"

// FileMode is the permission the audit file is created with.
//
// Owner read/write only. The audit log records what an agent was caught doing,
// so an agent that can read it learns what is watched and an agent that can
// write it can rewrite the evidence. 0600 is the narrowest mode that still lets
// the daemon append.
//
// Applied at creation only. An existing file keeps whatever mode it has:
// silently chmod-ing a file the operator placed deliberately would be this
// package overriding a decision that was not its to make. Verifying the mode of
// an existing log is a startup check and belongs with the rest of the daemon's
// permission checks, not here.
const FileMode os.FileMode = 0o600

// Errors reported for a sink that cannot be used as configured.
var (
	// ErrNoPath means AuditConfig.Path was empty. Not defaulted: an audit log
	// written to a guessed location is an audit log nobody finds.
	ErrNoPath = errors.New("audit: path is required")

	// ErrUnsupportedFormat means AuditConfig.Format named something this build
	// does not write.
	ErrUnsupportedFormat = errors.New("audit: unsupported format")

	// ErrClosed means Emit or Flush was called after Close.
	ErrClosed = errors.New("audit: sink is closed")
)

// syncWriteCloser is the file behavior this sink needs.
//
// Named as an interface rather than taking *os.File so the failure paths can be
// tested. A write error on a real file requires a full disk or a revoked
// descriptor, neither of which a unit test can arrange portably, and an audit
// writer whose error handling is never exercised is an audit writer whose error
// handling is a guess.
type syncWriteCloser interface {
	io.Writer
	Sync() error
	Close() error
}

// JSONLSink is an append-only JSONL implementation of decision.Sink.
//
// Safe for concurrent use. The pipeline processes one session serially on one
// goroutine, so a sink serving a single pipeline would need no lock — but that
// is a guarantee about a pipeline, not about a sink. One audit file is a
// process-wide resource that several session pipelines are expected to share,
// and Flush and Close arrive from whichever goroutine is running shutdown. The
// lock is held across the encode and the write so two decisions can never
// interleave within a line.
type JSONLSink struct {
	mu sync.Mutex

	w      syncWriteCloser
	closed bool

	// buf is scratch for one record. Reused across Emit calls to keep the
	// serializer off the allocator on the hot path; empty between calls, so it
	// is not a queue and holds nothing that a missing Flush could lose.
	buf bytes.Buffer
	enc *json.Encoder

	syncWrites bool
	recordAll  bool

	path string

	// Rotation. maxBytes 0 is off; size is what the current file holds and
	// limit the size that triggers the next attempt, raised after a failure
	// so a broken rotation is not retried on every record.
	maxBytes int64
	maxFiles int
	size     int64
	limit    int64
	onRotErr func(error)

	// torn means the file ends in part of a record, so the next one starts
	// with a newline and only the broken line is lost.
	torn bool

	// evidence is a second log of what matters most, which nothing routine
	// can rotate away. kept counts its decisions per live session.
	evidence *JSONLSink
	kept     map[string]int

	written   uint64
	records   uint64
	filtered  uint64
	skipped   uint64
	errors    uint64
	rotations uint64
	rotateErr uint64
}

var (
	_ decision.Sink       = (*JSONLSink)(nil)
	_ decision.RecordSink = (*JSONLSink)(nil)
)

// Stats reports what the sink has done. Counters, not health: a sink that is
// failing every write still returns, and Errors is how a caller notices.
type Stats struct {
	// Written is the number of decisions that reached the file.
	Written uint64 `json:"written"`

	// Records is the number of session-level records that reached the file.
	Records uint64 `json:"records"`

	// Filtered is the number suppressed by RecordAllEvents=false. Counted
	// rather than forgotten, so "the log is short" can be told apart from "the
	// session was quiet".
	Filtered uint64 `json:"filtered"`

	// EvidenceSkipped is the number of decisions left out of the evidence log
	// because their session had filled its share. The main log has them.
	EvidenceSkipped uint64 `json:"evidence_skipped,omitempty"`

	// Errors is the number of Emit and Flush calls that failed.
	Errors uint64 `json:"errors"`

	// Rotations counts files rotated out. RotationFailures counts rotations
	// that could not complete; the record was written to the current file
	// instead, so nothing was lost, but the file keeps growing.
	Rotations        uint64 `json:"rotations"`
	RotationFailures uint64 `json:"rotation_failures"`
}

// Open creates or appends to the audit file named by cfg.
//
// The file is opened O_APPEND and never O_TRUNC. Truncating an existing audit
// log on startup would destroy the record of the previous run, which is both
// the least recoverable data the daemon holds and precisely what an attacker
// who can restart the daemon would want.
func Open(cfg config.AuditConfig) (*JSONLSink, error) {
	if cfg.Path == "" {
		return nil, ErrNoPath
	}
	// "" is jsonl. config.Defaults() does not exist yet (TODO(config)), so a
	// zero AuditConfig is a shape callers really do hold, and refusing it would
	// make the only implemented format the one you have to name explicitly.
	if cfg.Format != "" && cfg.Format != FormatJSONL {
		return nil, fmt.Errorf("%w: %q; this build writes %q only",
			ErrUnsupportedFormat, cfg.Format, FormatJSONL)
	}

	s, err := openFile(cfg)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(cfg.Path); err != nil || !fi.Mode().IsRegular() {
		return s, nil // a device or a pipe: nothing rotates it
	}
	kept := cfg
	kept.Path = EvidencePath(cfg.Path)
	if s.evidence, err = openFile(kept); err != nil {
		_ = s.w.Close()
		return nil, err
	}
	s.kept = map[string]int{}
	return s, nil
}

// EvidencePath is where the evidence log of an audit log lives:
// audit.jsonl keeps its evidence in audit.evidence.jsonl beside it.
func EvidencePath(path string) string {
	ext := filepath.Ext(path)
	return strings.TrimSuffix(path, ext) + ".evidence" + ext
}

func openFile(cfg config.AuditConfig) (*JSONLSink, error) {
	f, err := os.OpenFile(cfg.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, FileMode)
	if err != nil {
		return nil, fmt.Errorf("audit: opening %s: %w", cfg.Path, err)
	}

	s := newSink(f, cfg)
	s.path = cfg.Path
	if fi, err := f.Stat(); err == nil {
		s.size = fi.Size()
		s.torn = fi.Mode().IsRegular() && s.size > 0 && !endsInNewline(cfg.Path, s.size)
	}
	s.maxBytes = int64(cfg.MaxSizeMB) << 20
	s.maxFiles = cfg.MaxFiles
	s.limit = s.maxBytes
	return s, nil
}

// endsInNewline reports whether the log's last record was written whole. A
// crash or a full disk can leave part of one.
func endsInNewline(path string, size int64) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	last := make([]byte, 1)
	_, err = f.ReadAt(last, size-1)
	return err == nil && last[0] == '\n'
}

// OnRotationError sets a function told about each rotation that failed, so a
// log that keeps growing past its limit does not do so silently.
func (s *JSONLSink) OnRotationError(fn func(error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onRotErr = fn
	if s.evidence != nil {
		s.evidence.onRotErr = fn
	}
}

// newSink wires a sink over an already-open destination.
func newSink(w syncWriteCloser, cfg config.AuditConfig) *JSONLSink {
	s := &JSONLSink{
		w:          w,
		syncWrites: cfg.SyncWrites,
		recordAll:  cfg.RecordAllEvents,
	}
	s.enc = json.NewEncoder(&s.buf)
	return s
}

// Path reports the file this sink writes to, for diagnostics.
func (s *JSONLSink) Path() string { return s.path }

// Emit appends one decision as one line.
//
// The Decision is taken by value and only read. Its slices and maps are shared
// with the caller and are not modified, so a caller may keep using the value it
// passed — a sink that normalized a record in place would silently change what
// the rest of the pipeline sees.
//
// ctx is accepted for the interface and deliberately not honored as a
// cancellation signal. Shutdown cancels the context that is in flight, and a
// sink that refused to write on a cancelled context would drop exactly the
// records a shutdown is most likely to matter for. The write is bounded by one
// syscall, so there is nothing here that a cancellation would usefully abort.
func (s *JSONLSink) Emit(_ context.Context, d decision.Decision) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}
	if !s.recordAll && routine(d) {
		s.filtered++
		return nil
	}
	if err := s.write(d, "decision "+d.ID); err != nil {
		return err
	}
	s.written++
	if s.evidence == nil || !serious(d) {
		return nil
	}
	if s.kept[d.SessionID] >= evidencePerSession {
		s.skipped++
		return nil
	}
	s.kept[d.SessionID]++
	if err := s.evidence.write(d, "evidence of decision "+d.ID); err != nil {
		s.errors++
		return err
	}
	return nil
}

// evidencePerSession bounds what one session can put in the evidence log, so
// it cannot rotate out another's by being caught often enough. What is kept is
// the start, which is what shows an agent turning.
const evidencePerSession = 2000

// serious reports whether a decision is one the agent was stopped or
// questioned over, or would have been outside monitor mode.
func serious(d decision.Decision) bool {
	return d.Action == ece.ActionBlock || d.Action == ece.ActionRequestApproval ||
		d.Verdict == decision.VerdictExplicitlyDenied
}

// EmitRecord appends one session-level record as one line.
//
// Never filtered. RecordAllEvents selects which decisions are kept, and the
// records that frame them are what make a filtered log readable: without the
// session's coverage and outcome, a short log cannot be told apart from a
// blind one.
func (s *JSONLSink) EmitRecord(_ context.Context, r decision.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}
	if err := s.write(r, string(r.RecordKind())+" record"); err != nil {
		return err
	}
	s.records++
	// A refused control call can be repeated at will and starts nothing.
	if s.evidence == nil || r.RecordKind() == decision.RecordControlRefused {
		return nil
	}
	if end, ok := r.(decision.SessionEnd); ok {
		delete(s.kept, end.SessionID)
	}
	if err := s.evidence.write(r, "evidence of a "+string(r.RecordKind())+" record"); err != nil {
		s.errors++
		return err
	}
	return nil
}

// write encodes v and appends it as one line. Caller holds mu.
func (s *JSONLSink) write(v any, what string) error {
	s.buf.Reset()
	if s.torn {
		s.buf.WriteByte('\n')
	}
	// Encode appends the trailing newline itself, which is the whole line
	// discipline. Serialization goes to the scratch buffer rather than straight
	// to the file so that a record reaches the file in one write: with O_APPEND
	// that keeps a line whole, where an encoder writing directly could
	// interleave two records from two sessions sharing this sink.
	if err := s.enc.Encode(v); err != nil {
		s.errors++
		return fmt.Errorf("audit: encoding %s: %w", what, err)
	}

	// Rotate before a record would take the file past its limit, so a record
	// is never split across two files. A record larger than the limit still
	// goes whole into a fresh file.
	if s.maxBytes > 0 && s.size > 0 && s.size+int64(s.buf.Len()) > s.limit {
		if err := s.rotate(); err != nil {
			s.rotateErr++
			s.limit = s.size + s.maxBytes
			if s.onRotErr != nil {
				s.onRotErr(err)
			}
		} else {
			s.rotations++
			s.limit = s.maxBytes
			if s.torn {
				s.torn = false
				s.buf.Next(1)
			}
		}
	}

	n, err := s.w.Write(s.buf.Bytes())
	s.size += int64(n)
	if err != nil {
		// A short or failed write may already have put a partial line on disk.
		// It stays, as the evidence that a record was lost, and the next one
		// starts on a line of its own.
		s.torn = s.torn || n > 0
		s.errors++
		return fmt.Errorf("audit: writing %s: %w", what, err)
	}
	s.torn = false

	if s.syncWrites {
		if err := s.w.Sync(); err != nil {
			s.errors++
			return fmt.Errorf("audit: syncing %s: %w", what, err)
		}
	}
	return nil
}

// Flush makes everything written so far durable.
//
// One fsync, no buffer drain, because there is no buffer to drain — see the
// package doc on why this sink does not buffer across calls. Flush is therefore
// about surviving a machine crash rather than about not losing records at
// shutdown, and it is safe and meaningful to call on a sink that has emitted
// nothing.
//
// Redundant but harmless under SyncWrites, which has already synced every
// record. Callers should not have to know which mode they are in.
func (s *JSONLSink) Flush(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}
	for _, l := range []*JSONLSink{s, s.evidence} {
		if l == nil {
			continue
		}
		if err := l.w.Sync(); err != nil {
			s.errors++
			return fmt.Errorf("audit: flushing %s: %w", l.path, err)
		}
	}
	return nil
}

// Close syncs and releases the file.
//
// Not part of decision.Sink, which declares only Emit and Flush. It is on the
// concrete type because this one owns a file descriptor and something has to
// hand it back; adding it to the interface would oblige every sink — a stdout
// printer, a test recorder — to have a lifecycle it does not have.
//
// Idempotent, so it can be deferred beside an explicit call. Emit and Flush
// after Close report ErrClosed rather than silently discarding, since a
// discarded decision is the failure this whole package exists to prevent.
func (s *JSONLSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}
	s.closed = true
	if s.evidence != nil {
		defer func() { _ = s.evidence.Close() }()
	}

	syncErr := s.w.Sync()
	closeErr := s.w.Close()
	if syncErr != nil {
		s.errors++
		return fmt.Errorf("audit: syncing %s on close: %w", s.path, syncErr)
	}
	if closeErr != nil {
		s.errors++
		return fmt.Errorf("audit: closing %s: %w", s.path, closeErr)
	}
	return nil
}

// Stats reports the sink's counters. Safe from any goroutine.
func (s *JSONLSink) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Written: s.written, Records: s.records, Filtered: s.filtered, Errors: s.errors,
		EvidenceSkipped: s.skipped, Rotations: s.rotations, RotationFailures: s.rotateErr}
	if s.evidence != nil {
		st.Rotations += s.evidence.rotations
		st.RotationFailures += s.evidence.rotateErr
	}
	return st
}

// rotate moves the current file to path.1, after shifting path.1 and up one
// place, and starts a new file. With maxFiles set, every rotated file from
// path.maxFiles up is deleted first. Caller holds mu.
//
// The new file is made under another name and put in place last. A failure at
// any step leaves the sink writing to the live path, where the next rotation
// finds it.
func (s *JSONLSink) rotate() error {
	if err := s.w.Sync(); err != nil {
		return err
	}
	next := s.path + ".new"
	if err := os.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(next, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, FileMode)
	if err != nil {
		return err
	}
	if err := s.shift(next); err != nil {
		_ = f.Close()
		_ = os.Remove(next)
		return err
	}
	_ = s.w.Close()
	s.w = f
	s.size = 0
	return nil
}

// shift moves every file up one place and next to the live path.
func (s *JSONLSink) shift(next string) error {
	last := s.maxFiles
	if last == 0 {
		for last = 1; exists(rotatedName(s.path, last)); last++ {
		}
	} else {
		// Everything from path.maxFiles up goes, which also clears files left
		// by an earlier, larger max_files.
		for n := last; exists(rotatedName(s.path, n)); n++ {
			if err := os.Remove(rotatedName(s.path, n)); err != nil {
				return err
			}
		}
	}
	for i := last - 1; i >= 1; i-- {
		if err := os.Rename(rotatedName(s.path, i), rotatedName(s.path, i+1)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(s.path, rotatedName(s.path, 1)); err != nil {
		return err
	}
	if err := os.Rename(next, s.path); err != nil {
		return errors.Join(err, os.Rename(rotatedName(s.path, 1), s.path))
	}
	return nil
}

func rotatedName(path string, n int) string { return fmt.Sprintf("%s.%d", path, n) }

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// routine reports whether a decision is the uninteresting common case that
// RecordAllEvents=false suppresses.
//
// The question config.AuditConfig poses and does not answer is whether an allow
// is recorded. It is: routine means the envelope covered the operation *and*
// policy allowed it. Both halves are required, because they are separate
// findings — a within-envelope event can still be warned on by a risk-
// conditioned rule, and that rule firing is the whole reason the rule exists.
// Anything else, including every verdict that is not within_envelope and every
// indeterminate decision from a stage failure, is recorded whatever this
// setting says.
//
// The default is true: the log shows what an agent did, not only what it was
// caught doing. The evidence log is what keeps that from costing the findings.
func routine(d decision.Decision) bool {
	return d.Verdict == decision.VerdictWithinEnvelope && d.Action == ece.ActionAllow
}

// TODO(audit): retention by age, per config.AuditConfig.RetentionDays.
// TODO(audit): the "cbor" format config.AuditConfig names. Refused at Open
// rather than stubbed, so the gap is loud.
// TODO(audit): hash chaining for tamper evidence, which TODO(decision) in
// pkg/decision raises and does not settle. It needs the threat-model answer
// first — the agent may run as the same user as the daemon in the single-user
// development case, and a chain that user can recompute proves nothing.
// TODO(audit): the drop-with-a-counter behavior decision.Sink's contract
// suggests. It cannot be written before the end-to-end backpressure policy
// exists, which is an open decision recorded in internal/pipeline, pkg/event,
// and devdocs/dataflow.md, and which M5 and M6 have to inform.
