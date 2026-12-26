// SPDX-License-Identifier: GPL-2.0
/* ALLSEER eBPF object.
 *
 * One object, not one per probe. telemetry.Config carries a single ObjectPath,
 * and maps are per-object: two objects loaded separately get two ring buffers
 * and two filter sets, and sharing one between them means pinning it and
 * agreeing on a bpffs path. Probes are added to this file as they are written.
 *
 * That is the current model and it is now the decided one. An earlier revision
 * of this preamble said the sentence above had "a decided end date", because a
 * mandatory architectural milestone required this object to be split into
 * independently loadable telemetry modules after M5. That decision was reversed
 * on 2026-09-11: the split is an evidence-triggered contingency now rather than
 * a milestone, and one object is the architecture rather than a stage of it.
 * The failure mode it was meant to bound - a verifier rejection failing the
 * whole load - is real, and is instead planned to be handled inside this object
 * by disabling the refused probe family and retrying. See the TODO(architecture)
 * entries in internal/telemetry/telemetry.go for the mechanism, the M7
 * fail-closed requirement, and the two triggers that would reopen the split.
 *
 * One consequence for this file is that the pairing below is load-bearing in a
 * way it was not before. Degradation is per probe family, so an enter and an
 * exit program sharing a scratch map are one unit and are disabled together;
 * proc_exec and proc_exit are not a family but a floor, because everything else
 * attributes through them.
 *
 * At this point the file declares six maps and twenty-nine programs:
 * sched_process_exec and sched_process_exit, which each produce a record on
 * their own; an fentry/fexit pair on do_sys_openat2 and a syscall pair on
 * sys_enter_connect / sys_exit_connect, which each produce one record between
 * them; and eleven more syscall pairs for the credential syscalls, which
 * between them produce every ALLSEER_EVT_PRIV_CHANGE. The maps are what the
 * probes emit into, are filtered by, and - for the thirteen enter/exit pairs -
 * hold half-built events in between.
 *
 * The twenty-ninth is the fentry program on security_file_open, which stands
 * apart from the rest: it is attached to a kernel function rather than to a
 * syscall, it produces a record on its own, and it is the only way an open
 * reached through io_uring is seen at all.
 *
 * allseer_event.h is included for a reason that outlives the absence of probes:
 * it is the record ABI, internal/telemetry/abigen derives the Go decoder by
 * parsing it, and until now no C compiler had ever been asked to read it. A
 * generator's idea of a C header and a compiler's are not the same thing.
 * Compiling it here for the BPF target is the cheapest way to keep them from
 * diverging, and the include costs nothing in the object: BTF carries only
 * types something references.
 */

/* vmlinux.h is generated from the running kernel's BTF, not written here, and
 * this kernel's BTF produces empty forward declarations inside anonymous
 * unions that clang's -Wmissing-declarations objects to. The Makefile compiles
 * with -Wall -Werror and that is worth keeping, so the suppression is scoped to
 * this one include rather than removed from the flags: warnings about ALLSEER's
 * own C are still errors. It cannot be fixed at the source, because the source
 * is whatever kernel the object is built on. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-declarations"
#include "vmlinux.h"
#pragma clang diagnostic pop

#include <bpf/bpf_core_read.h>
/* bpf_ntohs, for the one field on the wire that is not in the machine's own byte
 * order. A sockaddr's port is big-endian by definition and struct
 * allseer_net_payload declares `dport` as __u16 rather than __be16, so the probe
 * is the side that converts — see connect_enter, and decode.go on what the
 * alternative reading costs. */
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "allseer_event.h"
#include "allseer_maps.h"

/* The record stream. Probes reserve into this and user space drains it by name
 * through telemetry.Loader.RingBuffer.
 *
 * A ring buffer rather than a perf buffer: it preserves ordering across CPUs,
 * which a per-CPU perf ring does not, and pkg/event.Event.Sequence is defined
 * as giving "a total order when timestamps collide". It also allows reserving
 * space and writing the record in place, which this record shape requires
 * rather than merely prefers — struct allseer_event is larger than the
 * 512-byte eBPF stack, so a probe cannot build one on the stack and copy it
 * out. internal/telemetry/abi asserts that size relationship precisely so this
 * conclusion is revisited if the record ever shrinks past it.
 *
 * A ring buffer map takes no key or value type; max_entries is its size in
 * bytes. */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, ALLSEER_RINGBUF_BYTES);
} events SEC(".maps");

/* The set of cgroups worth reporting on, whose membership user space controls
 * through telemetry.Loader.UpdateMap and telemetry.Loader.DeleteMap.
 *
 * proc_exec below consults it, and it is the first thing that probe does. What
 * the map is for is stated in the Loader contract: filtering happens in the
 * kernel "rather than costing a userspace round trip per event". An untracked
 * process costs a lookup and a return, not a ring buffer reservation, a wakeup,
 * a decode and a discard.
 *
 * Both ends now exist. telemetry.BPFLoader adds a cgroup with UpdateMap and
 * removes one with DeleteMap, and removal is a delete rather than a zeroed
 * value because presence is the entire signal — the lookup below is tested for
 * NULL and never dereferenced, so there is nothing a value could say. Those two
 * calls are the whole of how a session becomes governed and stops being
 * governed.
 *
 * What an empty map means is worth being explicit about, because it is the
 * state this object is in until user space says otherwise: no cgroup has been
 * declared governed, so every event misses the filter and nothing is reported.
 * That is the direction to fail in. Reporting on a cgroup nobody asked about
 * would be surveillance the system has no mandate for, and the opposite default
 * — report everything until told otherwise — is the one that cannot be undone
 * after the fact. Silence here is a filter with no members, not a probe that is
 * failing to fire, and telemetry.Loader.ReadCounter is what distinguishes a
 * host that observed nothing from one that lost what it observed.
 *
 * BPF_MAP_TYPE_HASH and not BPF_MAP_TYPE_LRU_HASH. An LRU map evicts under
 * pressure, and an evicted entry here does not degrade anything visibly — it
 * silently stops a governed session from being observed, which reads
 * downstream as an agent that did nothing. Membership is decided by user space
 * and must only change when user space says so, so a full map has to fail the
 * insert loudly rather than quietly make room. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, ALLSEER_MAX_TRACKED_CGROUPS);
	__type(key, allseer_cgroup_id_t);
	__type(value, allseer_tracked_t);
} tracked_cgroups SEC(".maps");

/* The count of records the ring buffer could not accept, read from user space
 * through telemetry.Loader.ReadCounter.
 *
 * Declared next to `events` because the two are one mechanism rather than two:
 * that map carries what was observed and this one carries what was observed and
 * lost, and a reader holding the first without the second cannot tell a quiet
 * host from a blind one. allseer_maps.h states what an increment means and, at
 * more length, the two things that look like drops and are not.
 *
 * Nothing in this object reads it. It is write-only from the kernel side by
 * design: a probe that changed its behaviour based on how much it had already
 * lost would be making a governance decision on the hot path, in the one place
 * that cannot log why. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, ALLSEER_DROP_SLOTS);
	__type(key, allseer_drop_key_t);
	__type(value, allseer_drop_count_t);
} ringbuf_drops SEC(".maps");

/* The half-built open events, held between one thread's openat_enter and its
 * openat_exit.
 *
 * Nothing in user space reads or writes it during operation, unlike the three
 * maps above: it is kernel-internal state, and telemetry.MapOpenatScratch exists
 * so the runtime tests can look at it rather than because the loader needs it.
 *
 * allseer_maps.h holds the whole contract — why the key is a thread and not a
 * process, why a thread cannot have two of these at once, why PID reuse needs a
 * start-time stamp on top of the key, why this one is an LRU where
 * tracked_cgroups is deliberately not, and every failure path with its answer.
 * It is written there rather than here because connect will declare a second map
 * under the same protocol.
 *
 * BPF_MAP_TYPE_LRU_HASH and not a per-CPU array, which is the tempting cheap
 * answer and is wrong twice over. A task can be preempted inside openat and
 * resume on another CPU, so the exit is not guaranteed to run where the entry
 * did; and two tasks on one CPU can both be inside openat, so a single per-CPU
 * slot would have them overwrite each other. The state belongs to a thread, so
 * it has to be keyed by one. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, ALLSEER_MAX_OPEN_SCRATCH);
	__type(key, allseer_syscall_key_t);
	__type(value, struct allseer_open_scratch);
} openat_scratch SEC(".maps");

/* One slot of a per-CPU buffer for each program that uses it. The kernel never
 * runs two copies of one program on a CPU at once, but it can preempt one
 * program and run another there, which would write over a shared slot. */
enum allseer_slot {
	ALLSEER_SLOT_OPEN,
	ALLSEER_SLOT_LINK,
	ALLSEER_SLOT_RENAME,
	ALLSEER_SLOT_UNIX,
	ALLSEER_SLOT_UNLINK,
	ALLSEER_SLOT_RMDIR,
	ALLSEER_SLOT_CHMOD,
	ALLSEER_SLOT_TRUNCATE,
	ALLSEER_SLOT_SYMLINK,
	ALLSEER_SLOTS,
};

/* Per-CPU working space for openat_enter. Not state: each is filled and consumed
 * within one program run, which cannot migrate CPUs, so a per-CPU slot is safe
 * here where it would not be for openat_scratch. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct allseer_open_scratch);
} open_staging SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, ALLSEER_SLOTS);
	__type(key, __u32);
	__type(value, struct allseer_dir_buf);
} dir_walk SEC(".maps");

/* Per-CPU target for a name the kernel gives a file or a socket, one slot per
 * program. bpf_d_path writes from the end of its buffer and leaves it undefined
 * on failure, which is why it does not write into the scratch entry directly. */
struct allseer_kpath_buf {
	char b[ALLSEER_PATH_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, ALLSEER_SLOTS);
	__type(key, __u32);
	__type(value, struct allseer_kpath_buf);
} kpath_buf SEC(".maps");

/* Per-CPU space for a record that is submitted at less than its full size, which
 * has to be complete before the ring takes a copy. One slot per program. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, ALLSEER_SLOTS);
	__type(key, __u32);
	__type(value, struct allseer_event);
} record_staging SEC(".maps");

/* The half-built connect events, held between one thread's sys_enter_connect
 * and its sys_exit_connect.
 *
 * A second map rather than a second mechanism. allseer_maps.h settled the
 * protocol when openat needed it and said this map would exist: "connect will
 * want the same mechanism and will not share this map", because the value shape
 * differs and because "one LRU shared by both means a burst of opens evicts
 * pending connects, so the noisiest syscall on the host decides which of the
 * quieter one's events survive".
 *
 * That separation is also the whole of how connect state is told apart from
 * openat state. There is no discriminator in the value and none is needed: an
 * entry written by connect_enter can only ever be read by connect_exit, because
 * no other program names this map. A shared map would have needed a syscall tag
 * and a check on it; two maps make the distinction structural, and a program
 * that looked in the wrong one would not compile.
 *
 * Everything else is identical to openat_scratch by construction — the same
 * allseer_syscall_key_t, the same LRU, the same capacity argument, the same
 * identity stamp — and allseer_maps.h holds the reasoning for all of it. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, ALLSEER_MAX_CONNECT_SCRATCH);
	__type(key, allseer_syscall_key_t);
	__type(value, struct allseer_connect_scratch);
} connect_scratch SEC(".maps");

/* The half-built privilege events, held between one thread's entry into a
 * credential syscall and its return from it.
 *
 * A third map under the protocol allseer_maps.h settled for openat, and the
 * first one to be shared by more than one syscall. That header carries the
 * argument for why sharing is right here and what it costs — the eleven
 * operations have one value shape and none of them is hot, so neither reason for
 * splitting applies, and the syscall tag the shared case needs is the
 * `operation` field the value already carries for the record.
 *
 * Same key type as the other two, deliberately and not by inheritance. The
 * protocol's argument for keying on the thread is that "a thread is inside at
 * most one syscall at a time", which is a property of the kernel rather than of
 * openat, so it holds for these eleven unchanged. A privilege syscall cannot
 * overlap another from the same thread, and every thread of a process can be
 * inside setuid at once — which is exactly the case a tgid key would collapse
 * and this one keeps apart.
 *
 * BPF_MAP_TYPE_LRU_HASH for the third time, for the reason the header gives at
 * the second: a plain hash filling with orphans from threads killed mid-syscall
 * would reject every insert forever, and the failure would be silent and
 * permanent. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, ALLSEER_MAX_PRIV_SCRATCH);
	__type(key, allseer_syscall_key_t);
	__type(value, struct allseer_priv_scratch);
} priv_scratch SEC(".maps");

/* Required before any program in this object can load. Declared with the maps
 * because it belongs to the object rather than to any one probe, and because
 * the helpers the probes will need — bpf_probe_read_kernel and the task
 * accessors among them — are GPL-only and refuse to verify without it. */
char LICENSE[] SEC("license") = "GPL";

/* Zeroes n bytes at p, 8-byte aligned. clang inlines a memset for BPF only up
 * to 128 stores, 1024 bytes at that alignment, and cannot call one, so larger
 * structures are cleared in pieces of at most that size. The barriers stop
 * LLVM merging the pieces back into one call. Each piece's size is a constant. */
#define ALLSEER_CLEAR_CHUNK 1024UL
#define ALLSEER_ZERO_PART(p, n, i) do {						\
	if ((n) > (i) * ALLSEER_CLEAR_CHUNK) {					\
		__builtin_memset((char *)(p) + (i) * ALLSEER_CLEAR_CHUNK, 0,	\
			(n) - (i) * ALLSEER_CLEAR_CHUNK < ALLSEER_CLEAR_CHUNK ?	\
			(n) - (i) * ALLSEER_CLEAR_CHUNK : ALLSEER_CLEAR_CHUNK);	\
		asm volatile("" ::: "memory");					\
	}									\
} while (0)
#define ALLSEER_ZERO(p, n) do {							\
	ALLSEER_ZERO_PART(p, n, 0);						\
	ALLSEER_ZERO_PART(p, n, 1);						\
	ALLSEER_ZERO_PART(p, n, 2);						\
} while (0)
#define ALLSEER_CLEAR_PAYLOAD(e) ALLSEER_ZERO(&(e)->payload, sizeof((e)->payload))

_Static_assert(sizeof(((struct allseer_event *)0)->payload) % 8 == 0 &&
	       sizeof(((struct allseer_event *)0)->payload) <= 3 * ALLSEER_CLEAR_CHUNK,
	       "the payload union outgrew ALLSEER_ZERO's three pieces");
_Static_assert(sizeof(struct allseer_open_scratch) % 8 == 0 &&
	       sizeof(struct allseer_open_scratch) <= 3 * ALLSEER_CLEAR_CHUNK,
	       "the open scratch entry outgrew ALLSEER_ZERO's three pieces");

/* The record ABI version this object was compiled against.
 *
 * The value of ALLSEER_ABI_VERSION, placed where a loader can read it out of
 * the file before a single program reaches the kernel. That is the whole
 * purpose: allseer_event.h explains that the version field in each record "is
 * the backstop, not the mechanism: it reports the mismatch one event at a time,
 * after the probes are already running, which is later than the loader could
 * have known". This declaration is the mechanism, and
 * telemetry.checkABIVersion is what reads it.
 *
 * `const` and not `const volatile`. Both land in .rodata and both are frozen by
 * libbpf after load, but `const volatile` is the libbpf idiom for a global the
 * *loader* fills in before load — a tunable — and this is the opposite of a
 * tunable. It is a fact about the compiled object, and a loader that could
 * write it could only ever write over the mismatch it exists to detect.
 *
 * Nothing in this object reads it, and nothing should. A probe comparing this
 * against a version from somewhere else would be re-deciding, on the hot path
 * and with nowhere to log it, a question the loader already refused to start
 * on.
 *
 * External linkage rather than static, because a static that nothing references
 * is a variable the compiler is free to discard, and a version the object drops
 * for being unused reads to the loader exactly like a version it never had. The
 * symbol is what carries the value's offset within .rodata: BTF names the
 * variable and its size, but its DATASEC offset is zero in an unlinked object
 * and is fixed up from .rel.BTF, so the ELF symbol table is where the loader
 * looks. internal/telemetry/rodata.go records that in more detail. */
const __u32 allseer_abi_version = ALLSEER_ABI_VERSION;

/* Whether a submitted record must always wake the ring buffer's consumer.
 *
 * Zero — the default, and the only value any production path sets — leaves
 * bpf_ringbuf_submit's flags at 0, which is what every submit in this file has
 * always passed. Non-zero substitutes BPF_RB_FORCE_WAKEUP.
 *
 * `const volatile` and not `const`, unlike allseer_abi_version directly above,
 * and the difference is exactly the one that declaration's comment draws: this
 * *is* a tunable. The loader writes it before load through
 * telemetry.Config.RingbufForceWakeup, libbpf freezes .rodata afterwards, and
 * the verifier then reads it as a known constant — so at the default of zero
 * allseer_submit_flags below folds to a literal 0 and every program compiles to
 * the instructions it did before this variable existed.
 *
 * # Why it exists
 *
 * It is an instrument, not a feature. M5's W3 acceptance run measured +21.01%
 * wall clock for the tracked configuration against an untracked baseline, and
 * localised all of it to the A2-to-A3 transition: attaching the programs and
 * running the cgroup filter costs +0.19%, and the entire remainder appears when
 * a matching cgroup makes those programs actually emit. What it did not
 * establish is which half of emitting costs the time — producing the record, or
 * notifying the consumer that it exists.
 *
 * The kernel wakes the consumer on a default-flags submit only when
 * rec_pos == cons_pos, that is, only when the consumer has caught up. Forcing
 * the wakeup on every record removes that condition and nothing else, so the
 * difference between the two is the cost of the wakeups the default policy was
 * skipping. That is a lower bound on what notification costs, measured without
 * touching the record, the reserve, the filter or the drain.
 *
 * # Why this direction and not the other
 *
 * Suppressing wakeups would have been the sharper experiment and is not
 * available. BPF_RB_NO_WAKEUP was tried: the consumer is libbpf's
 * ring_buffer__poll, which processes a ring only for a file descriptor epoll
 * reported ready, and a ringbuf fd becomes ready only through the wakeup that
 * flag suppresses. Records after the last wakeup were successfully reserved and
 * submitted, then stranded in the ring at teardown — 161 of them in a
 * representative run, with ringbuf_drops correctly reporting zero, because a
 * drop is a failed reservation and these were not. The tail is structural: the
 * last records of a run cannot trigger their own wakeup, since the trigger is a
 * later record. Forcing wakeups can only ever deliver more of them, so it has
 * no such failure mode. */
const volatile __u64 allseer_ringbuf_force_wakeup = 0;

/* --- Helpers ----------------------------------------------------------------
 */

/* count_ringbuf_drop records that one record was lost.
 *
 * Called from the one place this object loses a record it meant to emit: a
 * bpf_ringbuf_reserve that returned NULL. It is deliberately not called
 * anywhere else, and in particular not where the cgroup filter rejects an
 * event — allseer_maps.h says why at the map, and the short form is that a
 * filtered event is not a lost one.
 *
 * __sync_fetch_and_add rather than a plain `*slot += 1`. The slot belongs to
 * this CPU, so there is no other CPU to race, but a tracepoint program can be
 * interrupted on its own CPU — by an NMI-driven perf program among others — and
 * a read-modify-write split across that interrupt loses a count silently. The
 * atomic is uncontended by construction and it runs only on the path where a
 * record has already been lost, so its cost is charged to the case that is
 * already the expensive one.
 *
 * A lookup that fails returns without counting. It cannot fail: an array map is
 * preallocated and the index is a constant inside max_entries. The check is
 * there because the verifier requires it, and returning is the only honest
 * thing to do with a count there is nowhere to put. */
static __always_inline void count_ringbuf_drop(allseer_cgroup_id_t cgroup_id)
{
	allseer_drop_key_t key = ALLSEER_DROP_KEY_RINGBUF;
	allseer_drop_count_t *slot;
	allseer_tracked_t *lost;

	/* The session's own count, which is what its records are missing. An
	 * entry already removed belonged to a session that has ended. */
	lost = bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id);
	if (lost)
		__sync_fetch_and_add(lost, 1);

	slot = bpf_map_lookup_elem(&ringbuf_drops, &key);
	if (!slot)
		return;

	__sync_fetch_and_add(slot, 1);
}

/* allseer_submit_flags returns the flags every bpf_ringbuf_submit in this file
 * is called with.
 *
 * One function rather than a literal at each of the five submit sites, so that
 * the notification policy is a property of the object and not of whichever
 * probe happened to be edited last. A probe added later that passed its own
 * flags would be measuring something different from the other five and nothing
 * would say so.
 *
 * At the default — allseer_ringbuf_force_wakeup == 0 — this returns a constant
 * 0 and the verifier removes the rest, because libbpf freezes .rodata before
 * verification and a frozen read is a known value. That is the property the
 * instrument depends on: the arms that are not being experimented on must be
 * the object that produced the acceptance numbers, or the comparison is against
 * a moved baseline.
 *
 * BPF_RB_NO_WAKEUP is deliberately not reachable from here. The value is a
 * boolean rather than a flags word so that the abandoned suppression experiment
 * cannot be reintroduced by writing a different number into .rodata: the only
 * two programs this object can produce are the one that wakes when the consumer
 * has caught up, and the one that always wakes. Both always deliver. */
static __always_inline __u64 allseer_submit_flags(void)
{
	return allseer_ringbuf_force_wakeup ? BPF_RB_FORCE_WAKEUP : 0;
}

/* --- Probes -----------------------------------------------------------------
 *
 * Tracepoints before kprobes, as internal/telemetry states:
 * "a stable ABI is worth more than coverage while the design moves". A
 * tracepoint's argument layout is published in
 * /sys/kernel/tracing/events/<group>/<event>/format and is not rearranged by a
 * kernel release the way an inlined function's arguments are.
 */

/* sched_process_exec: a process has replaced its image.
 *
 * The hook rather than the syscall. sys_enter_execve fires on the attempt, with
 * arguments still in user memory and the outcome unknown; sched_process_exec
 * fires from the kernel's exec path after the new image is installed, so it
 * reports what actually ran. That ordering is why struct allseer_event.ret is
 * written 0 below and not left to a syscall return that does not exist here: an
 * exec that failed never reaches this tracepoint, and one that succeeded never
 * returns. resultOf in internal/telemetry/decode.go reads ret >= 0 as
 * Succeeded, which is the true statement for every record this probe emits.
 *
 * It also fires *after* the new comm is installed, which is what makes
 * bpf_get_current_comm here report the binary that is now running rather than
 * the shell that called it.
 *
 * What this tracepoint carries, from its format file, is the whole of what can
 * be filled in from it:
 *
 *   __data_loc filename  the path exec resolved   -> exec payload `filename`
 *   pid                  the execing thread group -> proc.pid, from the helper
 *   old_pid              the pre-exec tgid        -> not carried; see below
 *
 * old_pid is dropped rather than stored. It differs from pid only when a thread
 * other than the group leader execs and the group leader's identity is
 * discarded, and struct allseer_proc has no field whose documented meaning is
 * "the tgid this process used to have". Putting it in ppid would be a lie about
 * ancestry, which is the one thing ProcessTracker attributes sessions by.
 *
 * argv is not carried, because this tracepoint does not carry it. The exec
 * payload has room for ALLSEER_ARGV_MAX arguments and argc is written 0, which
 * internal/telemetry/decode.go already reads as "no arguments in this record"
 * rather than "a process invoked with none" only by accident — the two are
 * indistinguishable downstream, and that is the honest cost of this hook. The
 * arguments exist at this point only in the new process's user stack, reachable
 * through task->mm->arg_start, or in struct linux_binprm, reachable only from a
 * BTF raw tracepoint or a kprobe. Both are kernel-internal structures and both
 * are a decision about what evidence is worth an unbounded user-memory read on
 * the exec path; neither belongs inside the issue that writes the first probe.
 * Selector.ArgPatterns is documented as "a convenience for readable envelopes,
 * not a security boundary", so the gap costs convenience and not a control.
 *
 * Filtered before anything is reserved. See the lookup at the top of the
 * function: an exec in a cgroup nobody declared governed costs one hash lookup
 * and a return, which is the whole point of the map living in the kernel.
 *
 * CO-RE: every kernel struct read here goes through a relocation rather than a
 * literal offset. vmlinux.h applies preserve_access_index to every record it
 * declares, so the direct read of ctx->__data_loc_filename is relocated on
 * load, and the task_struct walks use BPF_CORE_READ explicitly. Nothing in this
 * function encodes an offset from the kernel it was compiled against.
 */
static __always_inline void report_privileged_exec(struct task_struct *task, allseer_cgroup_id_t cgroup_id);
static __always_inline void report_unfinished_open(struct task_struct *task);

SEC("tracepoint/sched/sched_process_exec")
int proc_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct task_struct *task;
	struct allseer_event *e;
	allseer_cgroup_id_t cgroup_id;
	__u64 pid_tgid, uid_gid;
	__u32 filename_off;
	long n;

	/* The filter, and the first thing this probe does.
	 *
	 * Presence in the map is the entire test. The value is this cgroup's loss
	 * count, starts at zero, and says nothing about whether it is governed, so
	 * the returned pointer is tested against NULL and not dereferenced here.
	 *
	 * The key type is the typedef rather than a bare __u64, so the width the
	 * map was declared with and the width looked up in it are the same token.
	 * libbpf checks key_size at load, but only against what this file already
	 * says twice.
	 *
	 * Attribution is by cgroup and not by PID, for the reason allseer_maps.h
	 * gives: "a filter keyed by PID would have to be updated on every fork the
	 * agent performs, from user space, racing the child's first syscall". The
	 * cost of that choice is that a governed process outside a tracked cgroup
	 * is invisible from here — Collector.AttachSession's "PID ancestry
	 * otherwise" branch cannot see what the kernel already dropped — so placing
	 * the session in a cgroup is a requirement on the loader and not an
	 * optimisation. pkg/capability records the other end of the same fact:
	 * priv.namespace is "how a process escapes the attribution the collector
	 * depends on: a new cgroup or PID namespace puts work outside the probes'
	 * filter map". Nothing here closes that; it becomes reachable the moment a
	 * filter exists, and the probe that would observe it does not.
	 *
	 * Cgroup ID 0 gets no special case, because the repository gives it no
	 * special meaning: it is looked up like any other key and misses unless
	 * user space put it there. That matters most in the environment where
	 * bpf_get_current_cgroup_id() cannot answer — a kernel without cgroup v2 —
	 * where every exec misses and this object observes nothing. Special-casing
	 * 0 to pass the filter would convert that into reporting *everything*,
	 * which is the wrong direction to fail in and would hide the misconfigured
	 * host rather than surface it. Detecting it belongs to the loader, which is
	 * the only side that can refuse to start. */
	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	/* Reserved, not built and copied. struct allseer_event is 856 bytes and
	 * the eBPF stack is 512, so this is the only shape the record can be
	 * written in. A failed reservation means the ring is full and user space
	 * is behind: returning drops this record, which is the loss
	 * pkg/event.Event.Dropped exists to report and telemetry.Config
	 * .FailClosedOnDrop exists to act on.
	 *
	 * The record cannot be saved from in here — there is nowhere to put it and
	 * no waiting on the exec path — but the fact of it can be, and that is the
	 * whole difference between a hole in the stream and a hole nobody knows
	 * about. Counting is all this branch can do and all it does. */
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(cgroup_id);
		return 0;
	}

	/* Reserved space is not zeroed — it is whatever the ring held before —
	 * so every byte of the record is written, including the two named pads
	 * and the whole payload union. The union is cleared once rather than
	 * field by field because the exec member is the largest one and so is the
	 * union: an unwritten tail here is old ring contents handed to a decoder,
	 * and the argv block below is deliberately left empty, which is only
	 * true if something zeroed it. */
	e->timestamp = bpf_ktime_get_ns();
	e->type = ALLSEER_EVT_PROC_EXEC;
	e->ret = 0;
	e->version = ALLSEER_ABI_VERSION;
	e->flags = 0;

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid = bpf_get_current_uid_gid();
	task = (struct task_struct *)bpf_get_current_task();

	/* The identity struct the header already declares, populated in the units
	 * it declares them in. pid is the thread group ID and tid the thread, as
	 * the kernel means them and as event.Process documents them; ppid is the
	 * parent's tgid, because a parent is identified by its process and not by
	 * whichever of its threads happened to fork. start_boottime paired with
	 * pid is what event.Process.StartTime is for — "the pair (PID, StartTime)
	 * is unique for a boot; PID alone is not". */
	/* The value the filter already matched on, not a second call. The record
	 * and the filter decision must agree about which cgroup this was. */
	e->proc.cgroup_id = cgroup_id;
	e->proc.start_time = BPF_CORE_READ(task, start_boottime);
	e->proc.pid = (__u32)(pid_tgid >> 32);
	e->proc.tid = (__u32)pid_tgid;
	e->proc.ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->proc.uid = (__u32)uid_gid;
	e->proc.gid = (__u32)(uid_gid >> 32);
	e->proc._pad = 0;
	bpf_get_current_comm(&e->proc.comm, sizeof(e->proc.comm));

	ALLSEER_CLEAR_PAYLOAD(e);

	/* __data_loc is the tracepoint ABI's variable-length encoding: the low 16
	 * bits are the string's offset from the start of this record, the high 16
	 * its length. The length is not used — the destination is fixed size and
	 * the copy has to stop at ALLSEER_PATH_MAX regardless, which is the
	 * truncation the header warns about and abi.CString reports.
	 *
	 * bpf_probe_read_kernel_str NUL-terminates within the destination even
	 * when it truncates, so a path longer than the field arrives as a
	 * terminated prefix. That is worth stating because it is the one case the
	 * decoder's ErrTruncatedString cannot catch: it detects an array with no
	 * NUL in it, and this helper never produces one. Carrying truncation on
	 * the wire is the open TODO(event) in internal/telemetry/decode.go and it
	 * is a record-layout change, not a probe change.
	 *
	 * On failure the field keeps the zero the memset above left, so an empty
	 * filename means the read failed rather than the process having no path.
	 * The event is still submitted: an exec happened, the identity of the
	 * process that performed it is known, and dropping the record would hide
	 * a real execution because one field of it could not be read. */
	filename_off = ctx->__data_loc_filename & 0xFFFF;
	n = bpf_probe_read_kernel_str(&e->payload.exec.filename,
				      sizeof(e->payload.exec.filename),
				      (void *)ctx + filename_off);
	e->payload.exec.flags = ALLSEER_PATH_INFO;
	if (n < 0)
		e->payload.exec.flags |= ALLSEER_PATH_UNREADABLE;
	else if (n >= (long)sizeof(e->payload.exec.filename))
		e->payload.exec.flags |= ALLSEER_PATH_TRUNCATED;

	bpf_ringbuf_submit(e, allseer_submit_flags());
	/* After the exec record, which is what says whose rights these are. */
	report_privileged_exec(task, cgroup_id);
	return 0;
}

/* sched_process_exit: a task is leaving.
 *
 * The pair to proc_exec above, and the reason it is worth having is not that an
 * exit is interesting on its own — pkg/capability rates process.exit
 * SeverityInfo — but that without it a governed process has a beginning and no
 * end. telemetry.ProcessTracker.Untrack is declared as "removes a process on
 * exit" and has nothing to call it; internal/session/dispatch.go names PID reuse
 * as what a tracker keyed on (PID, StartTime) exists to prevent, and a pair
 * cannot be retired until something observes the death that frees the number.
 *
 * Nothing is read from the tracepoint context. That is not a shortcut, it is the
 * whole of what this probe needs: identity comes from the same helpers and the
 * same CO-RE task_struct walks proc_exec already uses, and comm, pid and prio in
 * the context are either duplicated by a helper or not carried by the record at
 * all. A probe that reads no context field cannot be broken by a context layout
 * this object was not compiled against, which is the stable-ABI argument for
 * tracepoints taken to its conclusion.
 *
 * # One event per process, not one per thread
 *
 * This tracepoint fires for every thread. A record per thread would report a
 * ten-thread process exiting ten times, and a tracker acting on those would
 * untrack a live process nine times before it died.
 *
 * The filter is pid == tid — the thread group leader — read from the one helper
 * proc_exec already uses for both halves. It is the leader that carries the
 * process's identity: `pid` in struct allseer_proc is documented as the thread
 * group ID, and start_boottime read from the leader is the same value proc_exec
 * recorded for the same process, which is what makes (pid, start_time) match
 * across the two events.
 *
 * The narrow case this gets wrong is worth stating rather than leaving to be
 * found. A group leader that exits while its siblings keep running — a bare
 * pthread_exit from main — becomes a zombie without ending the process, and this
 * probe reports an exit for a process that is still alive. The kernel does
 * distinguish the two: this tracepoint carries `group_dead`, true only on the
 * last thread of the group, which is the precise signal. It is not read here for
 * one reason, and it is a portability reason rather than a preference: the field
 * is a recent addition to the context, so reading it means either requiring a
 * kernel that has it or carrying a bpf_core_field_exists branch and a fallback —
 * and the fallback would be this comparison anyway. See the TODO at the foot of
 * this file.
 *
 * # What is not carried
 *
 * The exit status. `ret` is written 0, and the header defines that field as
 * "syscall return; negative is -errno" — a definition a process exit does not
 * fit. task->exit_code is an encoded wait status, a shifted exit code or a
 * signal number in the low bits, and putting it in `ret` unshifted would make
 * exit(1) decode as ReturnCode 256 and Succeeded true, because
 * internal/telemetry/decode.go reads ret >= 0 as success. Writing 0 says the
 * one thing that is true of every record here — the task exited — and says
 * nothing that is false. Carrying the status honestly needs a field of its own,
 * which is a record-layout change; see the TODO at the foot of this file.
 *
 * No payload member is designated for an exit and none is written.
 * internal/telemetry/decode.go states the same thing from the other side: "No
 * union member is designated for an exit, so none is read. The process identity
 * and the return are the whole record, and both are already decoded."
 */
SEC("tracepoint/sched/sched_process_exit")
int proc_exit(struct trace_event_raw_sched_process_exit *ctx)
{
	struct task_struct *task;
	struct allseer_event *e;
	allseer_cgroup_id_t cgroup_id;
	__u64 pid_tgid, uid_gid;

	/* The filter, and the first thing this probe does — the same obligation
	 * proc_exec carries and for the same reason. internal/telemetry states it
	 * as a standing requirement on every probe added after the first: "the
	 * filter is per-probe rather than a property of the object, so every
	 * tracepoint added after this one has to perform the same lookup or it
	 * silently reports on cgroups nobody declared."
	 *
	 * First, ahead of the cheaper thread-leader comparison below, deliberately.
	 * Ordering the comparison first would skip a hash lookup for every
	 * non-leader thread, which is a real saving on a threaded process — and it
	 * would also mean that "no untracked cgroup is ever observed" could no
	 * longer be checked by reading the top of each probe. The invariant is
	 * worth more than the lookup.
	 *
	 * The task is still in its cgroup here: this tracepoint fires from do_exit
	 * before the task is dissociated from it, so bpf_get_current_cgroup_id()
	 * answers with the cgroup the process lived in. That ordering is a property
	 * of the kernel and not of this file, which is why the test that proves it
	 * is a runtime one. */
	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	/* Before the test below, because it is this thread's own open. */
	report_unfinished_open((struct task_struct *)bpf_get_current_task());

	/* One record per process. See the comment above the function: every thread
	 * reaches this tracepoint and only the group leader carries the identity
	 * the record is about. */
	pid_tgid = bpf_get_current_pid_tgid();
	if ((__u32)(pid_tgid >> 32) != (__u32)pid_tgid)
		return 0;

	/* Reserved and filled in place, and counted when it cannot be. Identical to
	 * proc_exec, including the reason: the record is larger than the eBPF stack,
	 * and a reservation that fails is a lost record that only ringbuf_drops can
	 * make visible. */
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(cgroup_id);
		return 0;
	}

	e->timestamp = bpf_ktime_get_ns();
	e->type = ALLSEER_EVT_PROC_EXIT;
	e->ret = 0;
	e->version = ALLSEER_ABI_VERSION;
	e->flags = 0;

	uid_gid = bpf_get_current_uid_gid();
	task = (struct task_struct *)bpf_get_current_task();

	/* The same fields, read the same way, in the same units as proc_exec. That
	 * is what makes the two records comparable: start_boottime does not change
	 * over a task's life and exec does not replace the task_struct, so the
	 * (pid, start_time) pair here is the pair the exec record carried for the
	 * same process — which is exactly the pair event.Process.StartTime is
	 * documented to make unique.
	 *
	 * pid and tid are equal by the filter above and both are written anyway,
	 * because struct allseer_proc declares both and a field left holding old
	 * ring contents is worse than a field holding a value that happens to be
	 * predictable.
	 *
	 * real_parent is read rather than parent: the tracepoint fires before
	 * exit_notify reparents the task, so this is still the process that forked
	 * it. */
	e->proc.cgroup_id = cgroup_id;
	e->proc.start_time = BPF_CORE_READ(task, start_boottime);
	e->proc.pid = (__u32)(pid_tgid >> 32);
	e->proc.tid = (__u32)pid_tgid;
	e->proc.ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->proc.uid = (__u32)uid_gid;
	e->proc.gid = (__u32)(uid_gid >> 32);
	e->proc._pad = 0;
	bpf_get_current_comm(&e->proc.comm, sizeof(e->proc.comm));

	/* Zeroed even though nothing reads it. Reserved space is whatever the ring
	 * held before, so skipping this would submit a record carrying 776 bytes of
	 * the previous event — a path, an argv, a peer address — under a type that
	 * declares no payload. The decoder ignores it today; a raw-record dump, a
	 * recorder, or a future payload member would not, and none of those should
	 * have to discover that exit records are not clean. */
	ALLSEER_CLEAR_PAYLOAD(e);

	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* --- The openat pair ---------------------------------------------------------
 *
 * Two programs, one event. The entry side has the arguments and no return; the
 * exit side has the return and no arguments; struct allseer_event needs both,
 * so neither can produce a record on its own and the pair is joined through
 * `openat_scratch`.
 *
 * The pair is attached to do_sys_openat2 with fentry and fexit, not to the
 * openat syscall tracepoints it was first written for. Two findings forced
 * that. A kernel update (Ubuntu 7.0.0-38) stopped sys_enter_openat from
 * firing for the processes being governed while sys_exit_openat still fired,
 * so an entry side that never ran left an exit side with nothing to complete,
 * every probe reported attached, and a denied credential read went
 * unrecorded. And a tracepoint on openat sees openat only: open, creat and
 * openat2 each have their own. do_sys_openat2 is the function all four
 * syscalls reach, and a function hook does not depend on per-task syscall
 * tracing state. The names below still say openat because the scratch
 * protocol was written for it; the entry points they cover are the four.
 *
 * Not io_uring. An IORING_OP_OPENAT reaches the filesystem without passing
 * through do_sys_openat2, so its successful opens are reported by the
 * security_file_open hook further down and its refused ones by nothing at all.
 * Coverage reports that as an entry point observed for successes only.
 *
 * The protocol - the key, the identity stamp,
 * the map type, the lifecycle, every failure path - is written down once in
 * allseer_maps.h, because sys_enter_connect will use the same one.
 *
 * The three rules those two programs implement, restated here because they are
 * what a reader of this file needs to be able to check by eye:
 *
 *   1. The entry side decides. It performs the tracked_cgroups lookup, captures
 *      the cgroup ID it matched on, and puts that value in the record. The exit
 *      side performs no filter lookup of its own. The presence of a scratch
 *      entry *is* the entry side's decision, carried forward.
 *   2. The exit side deletes. Every path that found an entry removes it, and no
 *      other program removes anything.
 *   3. No entry, no event. An exit that finds nothing returns. It never
 *      synthesises a record out of what it has, because what it has is a return
 *      value and no idea what syscall produced it.
 *
 * Rule 1 is what makes the cgroup question answerable. A task can be moved
 * between cgroups while it sits inside openat, so "which cgroup owns this
 * event" has two candidate answers and they can differ. The answer taken here is
 * **the cgroup the task was in when it made the call**, which is the one that
 * was governed at the moment the process asked for the file. It follows that a
 * task moved *into* a tracked cgroup mid-syscall produces no event — its entry
 * was filtered, so there is nothing to complete — and a task moved *out* of one
 * still produces the event it earned on the way in. Both are the same rule, and
 * the record's cgroup_id agrees with the lookup that admitted it in every case,
 * because it is a copy of it rather than a second reading.
 */

/* openat_enter, fentry on do_sys_openat2: a thread is asking to open a path.
 *
 * Emits nothing. That is the point of it: the record it would emit has a `ret`
 * field the header defines as "syscall return; negative is -errno", and at this
 * instant there is no return — the open has not been attempted. Writing 0 there
 * would make every failed open decode as Succeeded, and
 * internal/telemetry/decode.go is explicit that a failed action is a governance
 * signal in its own right: "the credential-egress fixture turns on it, where a
 * read of a key that failed with ENOENT must not be treated as a disclosure".
 * An event emitted here would say the opposite of that, for every open that
 * failed. So this side captures and stores, and openat_exit below emits.
 *
 * do_sys_openat2's arguments, as its BTF prototype names them:
 *
 *   dfd       the directory fd a relative path is resolved against
 *   filename  a pointer into *user* memory; the kernel copies it after this
 *   how       struct open_how, already in kernel memory: open and openat build
 *             it from their flags and mode, openat2 copies it from the caller
 *
 * fentry runs in a context that cannot take a page fault on any kernel, so a
 * filename in a page the process has not touched yet fails here and is read
 * again at fexit, after the kernel's own copy faulted it in (reread_path).
 *
 * Since ABI v3 dfd is carried, and for a relative name the directory it
 * resolves against is captured here (capture_base_dir below).
 *
 * The path is read with bpf_probe_read_user_str and not the kernel variant. The
 * pointer is a user-space address: reading it as a kernel address either faults
 * and yields nothing, or on an architecture without a split address space reads
 * whatever kernel memory happens to live at that number and copies it into an
 * audit record. proc_exec's use of the kernel variant is not a precedent for
 * this one — its string is inside the tracepoint record, which is kernel memory.
 */
#define ALLSEER_AT_FDCWD  (-100)

/* RESOLVE_IN_ROOT, from include/uapi/linux/openat2.h. */
#define ALLSEER_RESOLVE_IN_ROOT  0x10

/* __FMODE_EXEC, as fs/exec.c sets it in open_exec_flags. The kernel opens the
 * program it is about to run through the same path as any other open, so this
 * is what separates "a process read a file" from "a process was executed". */
#define ALLSEER_FMODE_EXEC  0x20

/* PID_FS_MAGIC from include/uapi/linux/magic.h: the filesystem pidfds live in
 * since Linux 6.9. */
#define ALLSEER_PIDFS_MAGIC  0x50494446

/* walk_path writes the path of a file or directory into out, components
 * reversed, and returns what it could establish (enum allseer_path_flag).
 *
 * It follows d_parent up to the root of each mount and crosses into the parent
 * mount at its mountpoint, stopping at the namespace root (a mount that is its
 * own parent). The result is the path in the caller's mount namespace, not
 * relative to a chroot. Bounded by ALLSEER_DIR_DEPTH steps and max bytes, which
 * is a constant of at most ALLSEER_PATH_MAX; running out of either is
 * DIR_TRUNCATED, never a shorter path. With len, it also stores how many bytes
 * of out it wrote, the NUL included. */
static __always_inline __u32 walk_path_len(struct dentry *dentry, struct vfsmount *vfsmnt, char *out,
					   const __u32 max, const __u32 slot, long *len)
{
	struct allseer_dir_buf *buf;
	struct dentry *mnt_root, *parent;
	struct mount *mnt, *parent_mnt;
	const unsigned char *name;
	__u32 key = slot, off = 0, flags = 0;
	int done = 0;
	long n;
	int i;

	buf = bpf_map_lookup_elem(&dir_walk, &key);
	if (!buf || !dentry || !vfsmnt)
		return ALLSEER_DIR_UNAVAILABLE;

	mnt = (struct mount *)((void *)vfsmnt - bpf_core_field_offset(struct mount, mnt));

	/* d_unhashed: a removed directory keeps its old name chain. */
	if (dentry != BPF_CORE_READ(vfsmnt, mnt_root) && !BPF_CORE_READ(dentry, d_hash.pprev))
		flags |= ALLSEER_DIR_DELETED;

	for (i = 0; i < ALLSEER_DIR_DEPTH; i++) {
		mnt_root = BPF_CORE_READ(mnt, mnt.mnt_root);
		if (dentry == mnt_root) {
			parent_mnt = BPF_CORE_READ(mnt, mnt_parent);
			if (parent_mnt == mnt || !parent_mnt) {
				flags |= ALLSEER_DIR_COMPLETE;
				done = 1;
				break;
			}
			dentry = BPF_CORE_READ(mnt, mnt_mountpoint);
			mnt = parent_mnt;
			continue;
		}
		parent = BPF_CORE_READ(dentry, d_parent);
		if (!parent || parent == dentry) {
			/* A root that is not its mount's root: disconnected. */
			flags |= ALLSEER_DIR_UNAVAILABLE;
			done = 1;
			break;
		}
		name = BPF_CORE_READ(dentry, d_name.name);
		n = bpf_probe_read_kernel_str(&buf->b[off & (ALLSEER_PATH_MAX - 1)], ALLSEER_NAME_BOUND, name);
		if (n <= 1) {
			flags |= ALLSEER_DIR_UNAVAILABLE;
			done = 1;
			break;
		}
		if (off + n >= max) {
			flags |= ALLSEER_DIR_TRUNCATED;
			done = 1;
			break;
		}
		off += n;
		buf->b[(off - 1) & (ALLSEER_PATH_MAX - 1)] = '/';
		dentry = parent;
	}
	if (!done)
		flags |= ALLSEER_DIR_TRUNCATED;

	buf->b[off & (ALLSEER_PATH_MAX - 1)] = 0;
	n = bpf_probe_read_kernel_str(out, max, buf->b);
	if (len)
		*len = n;
	return flags;
}

static __always_inline __u32 walk_path(struct dentry *dentry, struct vfsmount *vfsmnt, char *out, const __u32 max,
				      const __u32 slot)
{
	return walk_path_len(dentry, vfsmnt, out, max, slot, NULL);
}

/* capture_base_dir records the directory a relative openat name is resolved
 * against: the working directory for AT_FDCWD, otherwise the file dirfd refers
 * to. Read at syscall entry, from the calling task, so it is the directory the
 * kernel itself is about to use. */
static __always_inline __u32 capture_base_dir(struct task_struct *task, __s32 dfd, char *out)
{
	struct files_struct *files;
	struct fdtable *fdt;
	struct file **fda;
	struct file *f = NULL;
	struct path p = {};
	unsigned int max;

	if (dfd == ALLSEER_AT_FDCWD) {
		BPF_CORE_READ_INTO(&p, task, fs, pwd);
		return ALLSEER_DIR_CWD | walk_path(p.dentry, p.mnt, out, ALLSEER_DIR_MAX, ALLSEER_SLOT_OPEN);
	}

	files = BPF_CORE_READ(task, files);
	fdt = BPF_CORE_READ(files, fdt);
	max = BPF_CORE_READ(fdt, max_fds);
	fda = BPF_CORE_READ(fdt, fd);
	if (dfd < 0 || (__u32)dfd >= max || !fda)
		return ALLSEER_DIR_FD | ALLSEER_DIR_UNAVAILABLE;
	bpf_probe_read_kernel(&f, sizeof(f), &fda[dfd]);
	if (!f)
		return ALLSEER_DIR_FD | ALLSEER_DIR_UNAVAILABLE;
	BPF_CORE_READ_INTO(&p, f, f_path);
	return ALLSEER_DIR_FD | walk_path(p.dentry, p.mnt, out, ALLSEER_DIR_MAX, ALLSEER_SLOT_OPEN);
}

/* capture_fd_identity records the inode and superblock device of the file a
 * descriptor refers to. Used on the descriptor openat returned, so user space
 * can check that the path it resolved still names the file that was opened. */
static __always_inline void capture_fd_identity(struct task_struct *task, __s32 fd,
						struct allseer_file_payload *fp)
{
	struct files_struct *files;
	struct fdtable *fdt;
	struct file **fda;
	struct file *f = NULL;
	unsigned int max;

	files = BPF_CORE_READ(task, files);
	fdt = BPF_CORE_READ(files, fdt);
	max = BPF_CORE_READ(fdt, max_fds);
	fda = BPF_CORE_READ(fdt, fd);
	if (fd < 0 || (__u32)fd >= max || !fda)
		return;
	bpf_probe_read_kernel(&f, sizeof(f), &fda[fd]);
	if (!f)
		return;
	fp->inode = BPF_CORE_READ(f, f_inode, i_ino);
	fp->device = BPF_CORE_READ(f, f_inode, i_sb, s_dev);
}

SEC("fentry/do_sys_openat2")
int BPF_PROG(openat_enter, int dfd, const char *filename, struct open_how *how)
{
	struct task_struct *task;
	struct allseer_open_scratch *s;
	allseer_cgroup_id_t cgroup_id;
	allseer_syscall_key_t key;
	__u64 pid_tgid, uid_gid;
	__u32 zero = 0;
	long n;

	/* The filter, first, and before the path is read out of user memory
	 * rather than after. Every probe in this object carries the same
	 * obligation — internal/telemetry states it as a standing requirement:
	 * "the filter is per-probe rather than a property of the object, so every
	 * tracepoint added after this one has to perform the same lookup or it
	 * silently reports on cgroups nobody declared."
	 *
	 * Here it also buys the most of anywhere it appears. openat is among the
	 * busiest syscalls on a Linux host, and an untracked one costs a hash
	 * lookup and a return instead of a 256-byte user-memory read and a map
	 * insert.
	 *
	 * The value this returns is never dereferenced, per the contract
	 * allseer_maps.h states for the map: "presence in the map is the entire
	 * signal". */
	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	task = (struct task_struct *)bpf_get_current_task();
	report_unfinished_open(task);

	/* openat2 with RESOLVE_IN_ROOT resolves the name with dfd as the root, so
	 * "/etc/shadow" can name a file nowhere near /etc/shadow, and a user-space
	 * resolver joining it to the host root would name the wrong file. No entry
	 * is stored, which leaves the open to security_file_open: a successful one
	 * is reported there under the kernel's own name for the file it opened. A
	 * refused one is not reported by anything, and that is recorded as a gap
	 * rather than resolved against the wrong root. */
	if (BPF_CORE_READ(how, resolve) & ALLSEER_RESOLVE_IN_ROOT)
		return 0;

	/* Zeroed in full before anything is written into it. Two reasons, and both
	 * are load-bearing rather than defensive habit: the verifier refuses to
	 * copy stack memory into a map unless every byte of it has been written,
	 * and the path array below is filled by a helper that writes only as far as
	 * the string goes, so the tail is whatever this stack slot held before —
	 * which is another process's data, on its way into an audit record. */
	s = bpf_map_lookup_elem(&open_staging, &zero);
	if (!s)
		return 0;
	ALLSEER_ZERO(s, sizeof(*s));

	/* The instant the call was made. Copied into the record verbatim by the
	 * exit side; allseer_maps.h says why it is this instant and not the one the
	 * syscall returned at. */
	s->timestamp = bpf_ktime_get_ns();

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid = bpf_get_current_uid_gid();

	/* The identity stamp, and the one field here that is not part of the
	 * record. This is the *calling thread's* start_boottime, which is what
	 * makes a reused TID detectable at exit. */
	s->task_start_time = BPF_CORE_READ(task, start_boottime);

	/* struct allseer_proc, in the units the header declares and the same ones
	 * proc_exec and proc_exit use: pid is the thread group ID, tid the thread,
	 * ppid the parent's tgid.
	 *
	 * start_time is read from the group leader and not from the current task,
	 * which is the one place this probe differs from the two above it, and it
	 * differs because it has to. Those two report on a process at a moment when
	 * the current task is the process — exec installs a new image, exit is
	 * filtered to the group leader. openat is called by whichever thread wants
	 * a file, and a worker thread's start_boottime is its own, not its
	 * process's-> Pairing that with proc.pid, which is the tgid, would produce a
	 * (PID, StartTime) that no other record in the stream carries — and
	 * event.Process.StartTime exists precisely so that pair identifies a
	 * process, with telemetry.ProcessTracker keyed on it. Reading the leader
	 * gives the same value proc_exec recorded for the same process, which is
	 * what lets a tracker find the session this open belongs to. */
	s->proc.cgroup_id = cgroup_id;
	s->proc.start_time = BPF_CORE_READ(task, group_leader, start_boottime);
	s->proc.pid = (__u32)(pid_tgid >> 32);
	s->proc.tid = (__u32)pid_tgid;
	s->proc.ppid = BPF_CORE_READ(task, real_parent, tgid);
	s->proc.uid = (__u32)uid_gid;
	s->proc.gid = (__u32)(uid_gid >> 32);
	s->proc._pad = 0;
	bpf_get_current_comm(&s->proc.comm, sizeof(s->proc.comm));

	/* The arguments, as supplied. Narrowed to __u32 because that is what
	 * struct allseer_file_payload declares. open_how carries both as __u64 for
	 * every entry point, but open and openat build it from an int and a mode_t,
	 * and openat2 refuses any flag bit beyond the valid 32 with EINVAL, so the
	 * narrowing is exact for every open that can succeed.
	 *
	 * mode is stored whatever the flags say. It is meaningful only when the
	 * flags permit creation, and the record reports what the process passed
	 * rather than substituting a zero it did not pass — the decoder is where
	 * flags decide meaning, and kindForOpenFlags already does exactly that. */
	s->flags = (__u32)BPF_CORE_READ(how, flags);
	s->mode = (__u32)BPF_CORE_READ(how, mode);

	/* The pathname, out of user memory, bounded by the destination.
	 *
	 * bpf_probe_read_user_str NUL-terminates within the destination even when
	 * it truncates, so a path that filled the array is flagged below.
	 *
	 * On kernels whose syscall tracepoints cannot take page faults, the read
	 * fails for a page the process has not touched yet, even though the
	 * kernel will copy the name a moment later. The entry is stored anyway
	 * with the pointer, and openat_exit reads the name again. */
	n = bpf_probe_read_user_str(&s->path, sizeof(s->path), filename);

	/* ABI v3. The helper NUL-terminates a truncated read, so a path that filled
	 * its array is flagged as possibly truncated rather than trusted as whole.
	 * An absolute path never consults a directory; a relative one records the
	 * directory the kernel will resolve it against. */
	s->dirfd = dfd;
	s->path_flags = ALLSEER_PATH_INFO;
	if (n < 0) {
		s->path_flags |= ALLSEER_PATH_UNREADABLE;
		s->path_ptr = (__u64)filename;
	} else if (n >= (long)sizeof(s->path))
		s->path_flags |= ALLSEER_PATH_TRUNCATED;
	if (n > 1 && s->path[0] != '/')
		s->path_flags |= capture_base_dir(task, s->dirfd, s->dir);

	/* The return is not checked because there is nothing to do with it. An LRU
	 * hash does not fail for want of room; a failure here is ENOMEM, and the
	 * consequence is that the exit finds nothing and emits nothing, which is
	 * already the documented behaviour of a missing entry. Nothing is reserved
	 * yet, so no record has been lost and ringbuf_drops must not move: that
	 * counter is defined as counting reservation failures and nothing else. */
	key = pid_tgid;
	bpf_map_update_elem(&openat_scratch, &key, s, BPF_ANY);
	return 0;
}

/* openat_exit, fexit on do_sys_openat2: the open has returned, and the
 * record can be completed.
 *
 * This is the side that emits, and the only thing it contributes to the record
 * is `ret`. Everything else — the timestamp, the identity, the cgroup, the path,
 * the flags, the mode — is copied out of the scratch entry the entry side wrote,
 * unexamined and unrecomputed. That is rule 1 above: one decision, made once,
 * carried forward.
 *
 * It performs no tracked_cgroups lookup. Doing so would be a second, independent
 * governance decision on a task whose cgroup may have changed since the call was
 * made, and the two decisions can disagree — which is how a record ends up
 * carrying a cgroup_id that is not the one that admitted it. The absence of that
 * lookup is not a hole in the filter: an untracked caller's entry side stored
 * nothing, so there is no entry here to find, and the lookup below is what
 * enforces the filter on this side.
 */
/* reread_path retries a filename the entry side could not read. By syscall
 * exit the kernel has copied the name, which faulted its page in. The result
 * is flagged PATH_LATE: another thread could have rewritten the buffer after
 * the kernel read it, so for a successful open user space confirms it against
 * the opened inode.
 * A second failure leaves PATH_UNREADABLE in place. */
static __always_inline void reread_path(struct task_struct *task, struct allseer_open_scratch *s)
{
	long n;

	n = bpf_probe_read_user_str(&s->path, sizeof(s->path), (const char *)s->path_ptr);
	if (n <= 0)
		return;
	s->path_flags &= ~ALLSEER_PATH_UNREADABLE;
	s->path_flags |= ALLSEER_PATH_LATE;
	if (n >= (long)sizeof(s->path))
		s->path_flags |= ALLSEER_PATH_TRUNCATED;
	if (n > 1 && s->path[0] != '/')
		s->path_flags |= capture_base_dir(task, s->dirfd, s->dir);
}

/* fill_open writes what the entry side learned about an open into a record. The
 * payload must have been cleared. */
static __always_inline void fill_open(struct allseer_event *e, struct allseer_open_scratch *s)
{
	e->timestamp = s->timestamp;
	e->type = ALLSEER_EVT_FILE_OPEN;
	e->version = ALLSEER_ABI_VERSION;
	e->proc = s->proc;
	e->payload.file.flags = s->flags;
	e->payload.file.mode = s->mode;
	bpf_probe_read_kernel(&e->payload.file.path, sizeof(e->payload.file.path), s->path);
	e->payload.file.dirfd = s->dirfd;
	e->payload.file.path_flags = s->path_flags;
	bpf_probe_read_kernel(&e->payload.file.dir, sizeof(e->payload.file.dir), s->dir);
}

/* report_unfinished_open reports the open this thread made last if openat_exit
 * never ran for it. The kernel skips an fentry or fexit program while a thread
 * that was put aside in the middle of the same program holds the CPU, and tells
 * nobody but the program's recursion_misses count. By then file_open has left
 * the open to the pair, so without this it would be in no record at all.
 *
 * A thread makes one open at a time, so an entry found at its next open, at a
 * connect or at its exit is one of these. How the open ended is not known. The
 * name is not read again, because the memory may hold something else by now. */
static __always_inline void report_unfinished_open(struct task_struct *task)
{
	allseer_syscall_key_t key = bpf_get_current_pid_tgid();
	struct allseer_open_scratch *s;
	struct allseer_event *e;

	s = bpf_map_lookup_elem(&openat_scratch, &key);
	if (!s)
		return;
	if (BPF_CORE_READ(task, start_boottime) == s->task_start_time) {
		e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (e) {
			ALLSEER_CLEAR_PAYLOAD(e);
			fill_open(e, s);
			e->ret = 0;
			e->flags = ALLSEER_EVT_F_OUTCOME_UNKNOWN;
			bpf_ringbuf_submit(e, allseer_submit_flags());
		} else {
			count_ringbuf_drop(s->proc.cgroup_id);
		}
	}
	bpf_map_delete_elem(&openat_scratch, &key);
}

SEC("fexit/do_sys_openat2")
int BPF_PROG(openat_exit, int dfd, const char *filename, struct open_how *how, long ret)
{
	struct allseer_open_scratch *s;
	struct task_struct *task;
	struct allseer_event *e;
	allseer_syscall_key_t key;

	/* No entry, no event, and no further work. This is where an untracked
	 * cgroup is rejected on this side — not by a filter lookup, but by the
	 * absence of the state a filter lookup on the other side would have
	 * produced. */
	key = bpf_get_current_pid_tgid();
	s = bpf_map_lookup_elem(&openat_scratch, &key);
	if (!s)
		return 0;

	/* The entry is keyed by a thread ID, and thread IDs are reused. This is the
	 * check that keeps a dead thread's entry from being completed by whatever
	 * thread inherits its number — see PID reuse in allseer_maps.h for the
	 * shape of the case, which ends in an untracked process producing a
	 * governed event.
	 *
	 * A mismatch deletes. The entry is provably stale: its thread is gone, and
	 * leaving it would let the next reuse of this TID try the same thing. */
	task = (struct task_struct *)bpf_get_current_task();
	if (BPF_CORE_READ(task, start_boottime) != s->task_start_time) {
		bpf_map_delete_elem(&openat_scratch, &key);
		return 0;
	}

	if ((s->path_flags & ALLSEER_PATH_UNREADABLE) && s->path_ptr)
		reread_path(task, s);

	/* Reserved and filled in place, as everywhere in this object: the record is
	 * larger than the 512-byte eBPF stack.
	 *
	 * A failed reservation deletes the entry before returning. The scratch
	 * entry has served its purpose the moment this program has looked at it,
	 * and a path that returned early without deleting would leave an orphan for
	 * every record lost — which is exactly the moment the host is already
	 * struggling. Deleting here is what makes "the exit side owns deletion"
	 * true on every path rather than on the happy one. */
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(s->proc.cgroup_id);
		bpf_map_delete_elem(&openat_scratch, &key);
		return 0;
	}

	/* Reserved space is not zeroed; it is whatever the ring held before. The
	 * union is cleared once rather than field by field, because the file
	 * payload is smaller than the union and an unwritten tail is the previous
	 * record's argv or peer address handed to a decoder. */
	ALLSEER_CLEAR_PAYLOAD(e);

	/* Identity as it was when the call was made, copied rather than re-read.
	 * Re-reading it here would mostly agree, since it is the same task, and
	 * "mostly" is the problem: a reparented process's ppid changes underneath a
	 * blocking open, and the record would then describe an ancestry the process
	 * did not have when it acted. */
	fill_open(e, s);

	/* The one field this side owns. do_sys_openat2 returns a long, and every
	 * value an open produces - a file descriptor or a negative errno - fits an
	 * int, so narrowing to the __s32 the header declares is exact.
	 *
	 * Written as it is, negative and all. internal/telemetry/decode.go turns
	 * that into event.Result: "ret >= 0" is Succeeded, and a negative value is
	 * rendered as an errno name. A failed open is a governance signal, not an
	 * absence of one. */
	e->ret = (__s32)ret;
	e->flags = 0;

	/* ABI v3: on success the returned descriptor names the opened file, so its
	 * inode and device are read from the fd table. On failure no file was
	 * opened and both stay zero. bytes stays zero: an open transfers nothing. */
	if (e->ret >= 0)
		capture_fd_identity(task, e->ret, &e->payload.file);

	/* Deleted before the submit, and unconditionally. Once the bytes are in the
	 * reserved record the entry has nothing left to contribute, and this
	 * ordering means the only statement to make about the map afterwards is the
	 * simple one: after an exit that found an entry, there is no entry. */
	bpf_map_delete_elem(&openat_scratch, &key);

	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* --- The kernel-side open hook ----------------------------------------------
 *
 * Every probe above is attached to a syscall, and that is a bound on what they
 * can see rather than a detail of how they see it: a file can be opened by
 * open, creat, openat, openat2, open_by_handle_at or an io_uring request, and a
 * tracepoint on one of those says nothing about the others. io_uring is the
 * case that cannot be closed by adding more tracepoints, because an
 * IORING_OP_OPENAT carries no syscall of its own at all - it is a ring entry
 * the kernel executes, sometimes on a worker thread the submitting process
 * never names.
 *
 * security_file_open is where they converge. The kernel calls it from
 * do_dentry_open once a path has been resolved and the open permitted,
 * whichever entry point asked, and hands it the struct file it is about to
 * return. Three properties follow, and each closes something the syscall
 * probes could not:
 *
 *   1. One hook covers every entry point, including the ones with no syscall.
 *   2. The path comes from the file's own dentry through bpf_d_path, so it is
 *      the kernel's name for the file it actually opened: absolute, fully
 *      resolved, with no user memory read, no racing thread able to rewrite it
 *      and no dependence on a page being faulted in. That is what
 *      ALLSEER_PATH_KERNEL tells user space, and why such a path is used as it
 *      stands instead of being walked again.
 *   3. It fires for an open the device driver then refuses, which a return
 *      value alone reports as a failure that never touched the file.
 *
 * What it cannot do is report an outcome, and the record says so rather than
 * implying one: this runs before the syscall returns, so `ret` is not a return
 * value and the header carries ALLSEER_EVT_F_OUTCOME_UNKNOWN. It also never
 * fires for an open that failed during path resolution - no file was opened, so
 * there is nothing to pass it. A denied or absent path is therefore still the
 * openat pair's to report, which is the other half of why both exist.
 */
/* Puts the kernel's name for the file being opened into an openat's scratch
 * entry, unless it already has one. On any failure the caller's string stays,
 * with its flags, and user space treats it as it always has. */
static __always_inline void name_the_open(struct file *file, struct allseer_open_scratch *s)
{
	struct allseer_kpath_buf *buf;
	__u32 slot = ALLSEER_SLOT_OPEN;
	long n;

	if (s->path_flags & ALLSEER_PATH_KERNEL)
		return;
	buf = bpf_map_lookup_elem(&kpath_buf, &slot);
	if (!buf)
		return;
	n = bpf_d_path((struct path *)&file->f_path, buf->b, sizeof(buf->b));
	if (n <= 0 || n > ALLSEER_PATH_MAX)
		return;
	/* A pipe or a namespace file is "pipe:[N]", which no envelope can name.
	 * What the caller passed says how it was reached. */
	if (buf->b[0] != '/') {
		s->path_flags |= ALLSEER_PATH_PSEUDO;
		return;
	}
	bpf_probe_read_kernel(s->path, n, buf->b);
	s->path_flags &= ~(ALLSEER_PATH_TRUNCATED | ALLSEER_PATH_UNREADABLE | ALLSEER_PATH_LATE);
	s->path_flags |= ALLSEER_PATH_INFO | ALLSEER_PATH_KERNEL;
	/* Nothing left for openat_exit to read again from user memory. */
	s->path_ptr = 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(file_open, struct file *file)
{
	struct allseer_open_scratch *s;
	struct allseer_event *e;
	allseer_cgroup_id_t cgroup_id;
	allseer_syscall_key_t key;
	struct task_struct *task;
	__u64 pid_tgid, uid_gid;
	long n;

	/* The same filter every program in this object performs, and for the same
	 * reason. Here it also runs before anything is reserved or read, on a hook
	 * that fires for every open on the host. */
	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	/* One open, one record. A scratch entry for this thread means an openat is
	 * in flight around this hook, and openat_exit will report it with the
	 * return value this hook does not have. So the pair keeps the opens it can
	 * complete and this program takes the rest.
	 *
	 * What this hook adds to the pair's record is the name. The pair only has
	 * the string the caller passed, and user space has to walk it again after
	 * the syscall, by which time a swapped symlink can make a credential read
	 * resolve to a harmless path. So the kernel's own name for the file it is
	 * opening goes into the scratch entry, and openat_exit reports that instead.
	 * The first name wins: a stacked filesystem opens its backing file through
	 * this hook again, inside the same openat, and that name is not the one
	 * the caller opened.
	 *
	 * A stale entry, left by a thread that died inside openat and whose ID was
	 * reused, is deleted and this open is reported here as if no pair ran.
	 *
	 * The consequence of attaching this program without the openat pair is the
	 * useful one: no scratch entries exist, so openat opens arrive here too,
	 * reported by the kernel's own path and without an outcome. */
	key = bpf_get_current_pid_tgid();
	task = (struct task_struct *)bpf_get_current_task();
	s = bpf_map_lookup_elem(&openat_scratch, &key);
	if (s) {
		if (BPF_CORE_READ(task, start_boottime) == s->task_start_time) {
			name_the_open(file, s);
			return 0;
		}
		bpf_map_delete_elem(&openat_scratch, &key);
	}

	/* An exec is not a read, and reporting it as one would be worse than
	 * noise. The kernel opens the program it is about to run through this same
	 * hook, so without this check every exec would also produce an
	 * ALLSEER_EVT_FILE_OPEN of the binary - and that record would be validated
	 * as fs.read against an envelope that granted process.exec. A toolchain
	 * binary a session is allowed to run but not to read would depart from its
	 * envelope for running, which is a false positive the exec probe already
	 * has the right answer for: sched_process_exec reports the same act with
	 * the resolved image and its arguments.
	 *
	 * What this gives up is narrow and worth naming: an execve of a file the
	 * agent may not read is now reported only if the exec succeeds, since a
	 * failed one produces no exec record either. It discloses nothing - the
	 * kernel reads the header and refuses - so what is lost is the attempt,
	 * not an access. */
	if (BPF_CORE_READ(file, f_flags) & ALLSEER_FMODE_EXEC)
		return 0;

	/* A pidfd is a handle on a process, not a file anyone named. Kernels that
	 * keep them in a filesystem of their own create one through this hook, and
	 * some runtimes ask for one with every child they start. */
	if (BPF_CORE_READ(file, f_inode, i_sb, s_magic) == ALLSEER_PIDFS_MAGIC)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(cgroup_id);
		return 0;
	}

	e->timestamp = bpf_ktime_get_ns();
	e->type = ALLSEER_EVT_FILE_OPEN;

	/* Not a syscall return, and flagged as not being one. Zero rather than a
	 * descriptor because no descriptor has been installed yet; the flag is what
	 * keeps that zero from decoding as a successful open of fd 0. */
	e->ret = 0;
	e->version = ALLSEER_ABI_VERSION;
	e->flags = ALLSEER_EVT_F_OUTCOME_UNKNOWN;

	pid_tgid = key;
	uid_gid = bpf_get_current_uid_gid();

	/* Identity as the openat pair reports it, field for field and in the same
	 * units, so a record from this program and one from that pair describe the
	 * same process the same way. start_time comes from the group leader for the
	 * reason openat_enter gives: this hook runs on whichever thread opened the
	 * file, and for an io_uring request that thread may be a worker the
	 * submitting process never created by name. Its cgroup is the session's
	 * either way, which is what attribution is keyed on. */
	e->proc.cgroup_id = cgroup_id;
	e->proc.start_time = BPF_CORE_READ(task, group_leader, start_boottime);
	e->proc.pid = (__u32)(pid_tgid >> 32);
	e->proc.tid = (__u32)pid_tgid;
	e->proc.ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->proc.uid = (__u32)uid_gid;
	e->proc.gid = (__u32)(uid_gid >> 32);
	e->proc._pad = 0;
	bpf_get_current_comm(&e->proc.comm, sizeof(e->proc.comm));

	ALLSEER_CLEAR_PAYLOAD(e);

	/* The file the kernel is about to hand back, described from the kernel's
	 * own structures: the inode it resolved to, the device it lives on, and the
	 * flags the open was granted with. `dirfd` and `dir` stay zero and empty,
	 * and nothing reads them for a path ALLSEER_PATH_KERNEL marks absolute. */
	e->payload.file.inode = BPF_CORE_READ(file, f_inode, i_ino);
	e->payload.file.device = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
	e->payload.file.flags = BPF_CORE_READ(file, f_flags);
	e->payload.file.path_flags = ALLSEER_PATH_INFO | ALLSEER_PATH_KERNEL;

	/* bpf_d_path is allowed here because the kernel allows it here:
	 * security_file_open is one of the few functions on its BTF allowlist,
	 * which is the other reason this hook rather than a kprobe deeper in the
	 * open path. A negative return is a name that did not fit or a file with no
	 * path of its own, and either way the field keeps the zero the clear above
	 * left - an empty path means the read failed, never that nothing was
	 * opened.
	 *
	 * The cast drops a const this kernel's struct file carries on f_path and
	 * the helper's prototype does not. Nothing here writes through it. */
	n = bpf_d_path((struct path *)&file->f_path, e->payload.file.path,
		       sizeof(e->payload.file.path));
	if (n < 0)
		e->payload.file.path_flags |= ALLSEER_PATH_UNREADABLE;

	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* --- The connect pair --------------------------------------------------------
 *
 * The second instance of the protocol openat established, and deliberately the
 * same shape: sys_enter_connect captures and stores, sys_exit_connect completes
 * and emits, and the three rules stated above the openat pair hold here
 * unchanged and unrestated —
 *
 *   1. the entry side decides, performing the one tracked_cgroups lookup and
 *      putting the ID it matched into the record;
 *   2. the exit side deletes, on every path that found an entry;
 *   3. no entry, no event.
 *
 * Rule 1 answers the cgroup question for connect exactly as it does for openat,
 * and connect makes the case it protects against far easier to reach: a connect
 * can block for minutes, so the window in which a task might be moved between
 * cgroups mid-syscall is not theoretical. The event belongs to the cgroup the
 * task was in when it made the call. A task moved *into* a tracked cgroup while
 * blocked in connect produces nothing, because its entry was filtered and there
 * is no state to complete; a task moved *out* still produces the event it earned
 * on the way in, carrying the cgroup_id that admitted it. Neither direction can
 * produce a record whose attribution and whose reason for existing disagree,
 * because the exit side never looks at the filter.
 */

/* Address families, in the vocabulary decode.go already uses.
 *
 * Defined here because vmlinux.h does not carry them: AF_* are uapi macros
 * rather than kernel types, so BTF has nothing to say about them. The numbers
 * are Linux's on both targets the ABI supports, and are the same three constants
 * internal/telemetry/decode.go declares for the reading side. AF_UNIX is named
 * even though the probe never compares against it, because the family it does
 * not special-case is the one a reader will ask about. */
#define ALLSEER_AF_UNIX   1
#define ALLSEER_AF_INET   2
#define ALLSEER_AF_INET6  10

/* The smallest sockaddr each family can be described by, which is also what the
 * kernel itself demands before it will look at one.
 *
 * For AF_INET that is the whole of struct sockaddr_in: inet_dgram_connect and
 * __inet_stream_connect both reject an addr_len below sizeof(struct
 * sockaddr_in) with EINVAL. For AF_INET6 it is *not* the whole struct — the
 * trailing sin6_scope_id is optional and the kernel's minimum is
 * SIN6_LEN_RFC2133, the 24 bytes up to and including sin6_addr. Requiring the
 * full 28 here would silently skip the destination of every connect made with
 * the shorter form, which is a legal and used call.
 *
 * Matching the kernel's own minimum buys a property worth having: an address
 * this probe captured is an address the kernel also considered well-formed. */
#define ALLSEER_SOCKADDR_IN_MIN   sizeof(struct sockaddr_in)
#define ALLSEER_SOCKADDR_IN6_MIN  (__builtin_offsetof(struct sockaddr_in6, sin6_addr) + \
				   sizeof(struct in6_addr))

/* Reads a sockaddr from the address space it lives in. from_user is a
 * compile-time constant at every call site, so the verifier sees one branch. */
#define ALLSEER_READ_ADDR(dst, len, src, from_user)			\
	((from_user) ? bpf_probe_read_user((dst), (len), (src))		\
		     : bpf_probe_read_kernel((dst), (len), (src)))

/* parse_sockaddr fills the three fields a record carries about a peer: the
 * address family, the port, and the address itself.
 *
 * One parser for both address spaces. The connect tracepoint reads the sockaddr
 * the process passed, which is user memory; security_socket_connect is handed
 * the kernel's own copy, made before the hook runs. from_user says which, and
 * the helper has to match it: a user pointer read with the kernel helper either
 * faults or, without a split address space, copies kernel memory into an audit
 * record. The rules below are the same either way.
 *
 * The output fields must be zero on entry, and every path that cannot produce
 * an address leaves them that way: family AF_UNSPEC, no port, no address.
 * Nothing here reports a failure to its caller, because there is nothing the
 * caller would do with one. allseer_maps.h states the decision: the record is
 * emitted regardless, since a connect happened and the process that made it is
 * known.
 *
 * Two reads rather than one, and the first is two bytes. The family has to be
 * known before the size of the thing to read is known, and reading the larger
 * structure speculatively would fault on a caller that passed a correctly-sized
 * smaller one.
 *
 * addrlen is signed, and every comparison against it casts the size it is
 * compared with. connect's third argument is an int and a process may pass a
 * negative one; left unsigned, -1 clears every minimum and the probe reads a
 * sockaddr the kernel is about to reject with EINVAL. The property kept here is
 * that an address this function captured is one the kernel also considered
 * well-formed.
 */
static __always_inline void parse_sockaddr(const void *addr, __s32 addrlen, int from_user,
					   __u16 *family_out, __u16 *dport_out, __u8 *daddr_out)
{
	struct sockaddr_in6 v6;
	struct sockaddr_in v4;
	__u16 family;

	/* A null pointer or a length that cannot even hold a family. connect
	 * itself will fail with EFAULT or EINVAL, and the record will carry that
	 * return alongside a destination it does not claim to know. */
	if (!addr || addrlen < (__s32)sizeof(family))
		return;
	if (ALLSEER_READ_ADDR(&family, sizeof(family), addr, from_user))
		return;

	switch (family) {
	case ALLSEER_AF_INET:
		if (addrlen < (__s32)ALLSEER_SOCKADDR_IN_MIN)
			return;
		if (ALLSEER_READ_ADDR(&v4, sizeof(v4), addr, from_user))
			return;
		/* Set together, and only together. allseer_maps.h calls this the
		 * family rule: AF_INET is a promise that daddr holds the address
		 * the process passed, so it is made only where that is true. */
		*family_out = ALLSEER_AF_INET;
		*dport_out = bpf_ntohs(v4.sin_port);
		/* Four bytes, into the front of a sixteen-byte field, because the
		 * record header says so: "v4 addresses occupy the first 4 bytes".
		 * Copied in wire order rather than byte-swapped — that order is
		 * what netip.AddrFrom4 reads, and reversing it here would turn
		 * 10.0.0.1 into 1.0.0.10 on the way out. */
		__builtin_memcpy(daddr_out, &v4.sin_addr, sizeof(v4.sin_addr));
		return;

	case ALLSEER_AF_INET6:
		if (addrlen < (__s32)ALLSEER_SOCKADDR_IN6_MIN)
			return;
		/* Exactly the kernel's minimum, not sizeof(v6). A caller that
		 * passed 24 bytes has no sin6_scope_id to read, and asking for it
		 * would fault on a sockaddr the kernel accepts. The bytes beyond
		 * what is read keep the zero the memset left; nothing reads them,
		 * because the record has no field for a scope ID. */
		if (ALLSEER_READ_ADDR(&v6, ALLSEER_SOCKADDR_IN6_MIN, addr, from_user))
			return;
		*family_out = ALLSEER_AF_INET6;
		*dport_out = bpf_ntohs(v6.sin6_port);
		__builtin_memcpy(daddr_out, &v6.sin6_addr, sizeof(v6.sin6_addr));
		return;

	default:
		/* A family that carries no address of this shape — AF_UNIX above
		 * all, but also netlink, packet, bluetooth and the rest. The
		 * family is reported and the address is not, which is not an
		 * exception to the family rule but an application of it: these
		 * families promise nothing about daddr and decode.go renders them
		 * without one. AF_UNSPEC arrives here too and is written back as
		 * itself, which is the zero the field already held.
		 *
		 * The socket path an AF_UNIX connect names goes in its own field:
		 * see capture_unix_name. */
		*family_out = family;
		return;
	}
}

/* capture_peer_address is the syscall probes' entry into the parser above: the
 * sockaddr a process passed to connect, read out of user memory. */
static __always_inline void capture_peer_address(struct allseer_connect_scratch *s,
						 const void *uaddr, __s32 addrlen)
{
	parse_sockaddr(uaddr, addrlen, 1, &s->family, &s->dport, s->daddr);
}

/* names_no_destination reports a kernel-held address that says AF_UNSPEC. One
 * that could not be read says nothing, and is not taken for it. */
static __always_inline int names_no_destination(const void *addr, __s32 addrlen)
{
	__u16 family;

	return addr && addrlen >= (__s32)sizeof(family) &&
	       !bpf_probe_read_kernel(&family, sizeof(family), addr) && family == 0;
}

/* sun_path is 108 bytes, so every length that passes the check fits. */
#define ALLSEER_UNIX_NAME_MASK 127

/* capture_unix_name copies the socket name out of the kernel's copy of an
 * AF_UNIX address, and returns the flags that say what it is. addrlen counts
 * the two bytes of family. The kernel has not terminated a pathname yet, so the
 * copy is bounded by addrlen. */
static __always_inline __u32 capture_unix_name(const void *address, __s32 addrlen, char *out)
{
	const char *name = (const char *)address + sizeof(__u16);
	__u32 len;
	char first;

	/* An address of family alone names nothing. */
	if (addrlen <= (__s32)sizeof(__u16))
		return 0;
	len = (__u32)addrlen - sizeof(__u16);
	if (len > sizeof(((struct sockaddr_un *)0)->sun_path))
		return 0;
	/* Changes nothing after the check above, which clang 18 makes on a copy of
	 * len, so that the verifier sees no bound on the one used below. The
	 * barrier keeps the compiler from dropping the mask as pointless. */
	barrier_var(len);
	len &= ALLSEER_UNIX_NAME_MASK;
	if (bpf_probe_read_kernel(&first, sizeof(first), name))
		return 0;
	if (first) {
		if (bpf_probe_read_kernel_str(out, len + 1, name) < 0)
			return 0;
		return ALLSEER_PATH_INFO;
	}
	out[0] = '@';
	if (bpf_probe_read_kernel_str(out + 1, len, name + 1) < 0)
		return 0;
	return ALLSEER_PATH_INFO | ALLSEER_PATH_ABSTRACT;
}

/* sys_enter_connect: a thread is asking to connect a socket to an address.
 *
 * Emits nothing, for the reason openat_enter does not: `ret` has no value yet,
 * and connect's is worth more than most. A connect that fails with
 * ECONNREFUSED, EHOSTUNREACH or EPERM is a different governance fact from one
 * that succeeded — the difference between an agent that reached an endpoint and
 * one that tried to.
 *
 * The tracepoint's arguments, from its format file:
 *
 *   args[0]  fd        the socket descriptor
 *   args[1]  uservaddr a pointer into *user* memory
 *   args[2]  addrlen   how much of it the caller says is valid
 *
 * args[0] is captured nowhere, and the consequence is the largest limitation of
 * this probe: the descriptor is the only route to the socket, and the socket is
 * the only route to the protocol, the socket type and the local address. Three
 * of struct allseer_net_payload's nine fields are therefore left zero, and
 * allseer_maps.h names each one and why. Reaching them means walking
 * task->files->fdt to a struct file, which is a kernel-internal structure and
 * the same trade proc_exec already refused for argv.
 */
SEC("tracepoint/syscalls/sys_enter_connect")
int connect_enter(struct trace_event_raw_sys_enter *ctx)
{
	struct task_struct *task;
	struct allseer_connect_scratch s;
	allseer_cgroup_id_t cgroup_id;
	allseer_syscall_key_t key;
	__u64 pid_tgid, uid_gid;

	/* The filter, first, and before a byte of user memory is read. The
	 * standing per-probe obligation internal/telemetry states, and the
	 * governance decision this event will carry: the ID matched here is the
	 * one that ends up in the record. */
	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	report_unfinished_open((struct task_struct *)bpf_get_current_task());

	/* Zeroed in full: the verifier requires every byte of stack copied into a
	 * map to have been written, and capture_peer_address relies on the zero
	 * as its "nothing to report" state. */
	__builtin_memset(&s, 0, sizeof(s));

	s.timestamp = bpf_ktime_get_ns();

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid = bpf_get_current_uid_gid();
	task = (struct task_struct *)bpf_get_current_task();

	/* The identity stamp, checked at exit against the thread running there.
	 * The calling thread's own start time, not the group leader's — see the
	 * PID reuse section of allseer_maps.h. */
	s.task_start_time = BPF_CORE_READ(task, start_boottime);

	/* struct allseer_proc, read exactly as openat_enter reads it, including
	 * start_time coming from the group leader so that (PID, StartTime) is the
	 * pair proc_exec and proc_exit report for the same process. A connect made
	 * by a worker thread must be attributable to the process that owns it. */
	s.proc.cgroup_id = cgroup_id;
	s.proc.start_time = BPF_CORE_READ(task, group_leader, start_boottime);
	s.proc.pid = (__u32)(pid_tgid >> 32);
	s.proc.tid = (__u32)pid_tgid;
	s.proc.ppid = BPF_CORE_READ(task, real_parent, tgid);
	s.proc.uid = (__u32)uid_gid;
	s.proc.gid = (__u32)(uid_gid >> 32);
	s.proc._pad = 0;
	bpf_get_current_comm(&s.proc.comm, sizeof(s.proc.comm));

	capture_peer_address(&s, (const void *)ctx->args[1], (__s32)ctx->args[2]);

	/* BPF_ANY, and the return unchecked, for the reasons openat_enter gives:
	 * a thread's previous entry is replaced rather than kept, an LRU insert
	 * does not fail for want of room, and a failure here means the exit finds
	 * nothing and emits nothing — which is already the documented behaviour of
	 * a missing entry. Nothing has been reserved, so ringbuf_drops must not
	 * move. */
	key = pid_tgid;
	bpf_map_update_elem(&connect_scratch, &key, &s, BPF_ANY);
	return 0;
}

/* sys_exit_connect: the connect has returned, and the record can be completed.
 *
 * Contributes `ret` and nothing else, exactly as openat_exit does. It performs
 * no tracked_cgroups lookup: the presence of a scratch entry is the entry side's
 * decision carried forward, and a second lookup on a task whose cgroup may have
 * changed during a call that can block for minutes is precisely how a record
 * ends up carrying a cgroup_id that is not the one that admitted it.
 *
 * # What `ret` means here, and one case it cannot express
 *
 * connect returns 0 on success and a negative errno on failure, which is the
 * convention struct allseer_event.ret already declares and the one
 * internal/telemetry/decode.go already reads: resultOf treats ret >= 0 as
 * Succeeded and renders a negative value as an errno name. Nothing new is
 * invented for connect.
 *
 * The case worth naming is EINPROGRESS. A connect on a non-blocking socket
 * returns -EINPROGRESS immediately and the connection is completed later, out of
 * sight of this tracepoint; the record says Succeeded false with errno
 * EINPROGRESS, which is a true statement about the syscall and a misleading one
 * about the connection if read as "no connection was made". The record cannot
 * say more, because the fact that would resolve it — whether the handshake later
 * completed — happens in the network stack rather than in any syscall this
 * object hooks. A downstream reader must treat EINPROGRESS as "attempted, and
 * this stream does not know the outcome" rather than as a failure.
 */
SEC("tracepoint/syscalls/sys_exit_connect")
int connect_exit(struct trace_event_raw_sys_exit *ctx)
{
	struct allseer_connect_scratch *s;
	struct task_struct *task;
	struct allseer_event *e;
	allseer_syscall_key_t key;

	/* No entry, no event, and no fabrication. This is where an untracked
	 * cgroup is rejected on this side: not by a filter lookup, but by the
	 * absence of the state a filter lookup on the other side would have
	 * produced. */
	key = bpf_get_current_pid_tgid();
	s = bpf_map_lookup_elem(&connect_scratch, &key);
	if (!s)
		return 0;

	/* The PID-reuse guard. A mismatch means the entry belongs to a thread
	 * that is gone and whose TID this one inherited; it is deleted rather
	 * than completed. */
	task = (struct task_struct *)bpf_get_current_task();
	if (BPF_CORE_READ(task, start_boottime) != s->task_start_time) {
		bpf_map_delete_elem(&connect_scratch, &key);
		return 0;
	}

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(s->proc.cgroup_id);
		bpf_map_delete_elem(&connect_scratch, &key);
		return 0;
	}

	e->timestamp = s->timestamp;
	e->type = ALLSEER_EVT_NET_CONNECT;
	e->ret = (__s32)ctx->ret;
	e->version = ALLSEER_ABI_VERSION;
	e->flags = 0;
	e->proc = s->proc;

	ALLSEER_CLEAR_PAYLOAD(e);

	/* Three fields from the entry side, two more when socket_connect saw the
	 * call, and the rest left at the zero the memset gave them. allseer_maps.h
	 * lists them and why each is unreachable from these two tracepoints; the
	 * short form is that saddr, sport, protocol and sock_type are properties
	 * of the socket rather than of the call, and `bytes` is read by decode.go
	 * for ALLSEER_EVT_NET_SEND alone.
	 *
	 * The address is copied whole. For AF_INET only the first four bytes carry
	 * anything and the rest were never written, which is what the record
	 * header means by "v4 addresses occupy the first 4 bytes"; copying sixteen
	 * either way keeps this side free of a second place that knows how wide a
	 * family is. */
	e->payload.net.family = s->family;
	e->payload.net.dport = s->dport;
	__builtin_memcpy(e->payload.net.daddr, s->daddr, sizeof(e->payload.net.daddr));

	/* Zero unless socket_connect saw this call and filled them from the
	 * socket. */
	e->payload.net.protocol = s->protocol;
	e->payload.net.sock_type = s->sock_type;
	e->payload.net.path_flags = s->path_flags;
	bpf_probe_read_kernel(&e->payload.net.path, sizeof(e->payload.net.path), s->path);

	bpf_map_delete_elem(&connect_scratch, &key);

	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* socket_connect: fentry on security_socket_connect.
 *
 * The kernel reaches this from __sys_connect_file, which both connect(2) and an
 * io_uring IORING_OP_CONNECT go through, so one hook covers the entry point the
 * tracepoint pair cannot see. An LSM program would be the natural form, but bpf
 * is not in the active LSM list on stock kernels, so it is attached as fentry,
 * the same way file_open is.
 *
 * It sees three things the pair does not: the address after the kernel copied
 * it, the socket's protocol, and its type. What it does with them depends on
 * whether a connect(2) is in flight on this thread.
 *
 *   1. A scratch entry from connect_enter exists. The pair will report this
 *      call with its return value, so the hook adds to that entry instead of
 *      emitting: it replaces the address read from user memory with the
 *      kernel's copy and fills protocol and sock_type. The replacement closes a
 *      race the user read cannot: another thread can rewrite the sockaddr after
 *      sys_enter_connect read it and before the kernel copied it, and the
 *      kernel connects to the copy.
 *   2. No entry. Nothing else will report this connect, so the hook emits the
 *      record itself. It runs before the connect has an outcome, so the record
 *      is flagged ALLSEER_EVT_F_OUTCOME_UNKNOWN, as file_open's are.
 *
 * A repeat call on a stream socket that is already connecting or connected is
 * skipped in case 2. io_uring retries a non-blocking connect after
 * EINPROGRESS by calling this path again, and the kernel ignores the address
 * of a repeat call on such a socket, so a second record would report nothing
 * new. connect(2) repeats still reach user space through the pair.
 *
 * It never fires for a connect that failed before the kernel had a socket and
 * an address: a bad descriptor or an unreadable sockaddr. Those are the pair's
 * to report, which is the other half of why both exist.
 *
 * A connect whose address is AF_UNSPEC names no destination: it dissolves the
 * socket's association and sends nothing. Name lookups do it between the
 * addresses they compare. It is left out, on the word of the kernel's copy.
 */
SEC("fentry/security_socket_connect")
int BPF_PROG(socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	struct allseer_connect_scratch *s;
	struct allseer_event *e;
	allseer_cgroup_id_t cgroup_id;
	allseer_syscall_key_t key;
	struct task_struct *task;
	__u64 pid_tgid, uid_gid;
	__u16 protocol, sock_type;

	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	protocol = BPF_CORE_READ(sock, sk, sk_protocol);
	sock_type = (__u16)BPF_CORE_READ(sock, type);
	task = (struct task_struct *)bpf_get_current_task();

	/* Case 1. The identity stamp is checked here as connect_exit checks it:
	 * an entry left by a dead thread whose TID this one inherited is not
	 * this call's, and the record would otherwise be lost with it. */
	key = bpf_get_current_pid_tgid();
	if (names_no_destination(address, addrlen)) {
		bpf_map_delete_elem(&connect_scratch, &key);
		return 0;
	}
	s = bpf_map_lookup_elem(&connect_scratch, &key);
	if (s && s->task_start_time == BPF_CORE_READ(task, start_boottime)) {
		s->family = 0;
		s->dport = 0;
		__builtin_memset(s->daddr, 0, sizeof(s->daddr));
		parse_sockaddr(address, addrlen, 0, &s->family, &s->dport, s->daddr);
		s->protocol = protocol;
		s->sock_type = sock_type;
		if (s->family == ALLSEER_AF_UNIX)
			s->path_flags = capture_unix_name(address, addrlen, s->path);
		return 0;
	}

	/* Case 2, minus the retry described above. */
	if (sock_type == SOCK_STREAM) {
		int state = BPF_CORE_READ(sock, state);

		if (state == SS_CONNECTING || state == SS_CONNECTED)
			return 0;
	}

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(cgroup_id);
		return 0;
	}

	e->timestamp = bpf_ktime_get_ns();
	e->type = ALLSEER_EVT_NET_CONNECT;
	e->ret = 0;
	e->version = ALLSEER_ABI_VERSION;
	e->flags = ALLSEER_EVT_F_OUTCOME_UNKNOWN;

	/* Identity as file_open reports it. For io_uring the thread may be a
	 * kernel worker; its cgroup is the session's either way. */
	pid_tgid = key;
	uid_gid = bpf_get_current_uid_gid();
	e->proc.cgroup_id = cgroup_id;
	e->proc.start_time = BPF_CORE_READ(task, group_leader, start_boottime);
	e->proc.pid = (__u32)(pid_tgid >> 32);
	e->proc.tid = (__u32)pid_tgid;
	e->proc.ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->proc.uid = (__u32)uid_gid;
	e->proc.gid = (__u32)(uid_gid >> 32);
	e->proc._pad = 0;
	bpf_get_current_comm(&e->proc.comm, sizeof(e->proc.comm));

	ALLSEER_CLEAR_PAYLOAD(e);

	parse_sockaddr(address, addrlen, 0, &e->payload.net.family,
		       &e->payload.net.dport, e->payload.net.daddr);
	e->payload.net.protocol = protocol;
	e->payload.net.sock_type = sock_type;
	if (e->payload.net.family == ALLSEER_AF_UNIX)
		e->payload.net.path_flags = capture_unix_name(address, addrlen, e->payload.net.path);

	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* unix_connect: fentry on security_unix_stream_connect.
 *
 * It runs once the kernel has found the socket listening at the name a
 * connect(2) passed, and puts the kernel's own name for that socket into the
 * connect's scratch entry. The name the process passed can be relative, or a
 * symlink another thread is about to change; where the socket was bound cannot.
 * It emits nothing: connect_exit reports the call. An abstract socket has no
 * dentry and keeps the name it was reached by, which nothing can redirect, and
 * so does one whose file has since been removed. */
SEC("fentry/security_unix_stream_connect")
int BPF_PROG(unix_connect, struct sock *sock, struct sock *other, struct sock *newsk)
{
	struct unix_sock *peer = (struct unix_sock *)other;
	struct allseer_connect_scratch *s;
	struct allseer_kpath_buf *buf;
	allseer_syscall_key_t key;
	struct task_struct *task;
	struct dentry *dentry;
	__u32 slot = ALLSEER_SLOT_UNIX, flags;

	key = bpf_get_current_pid_tgid();
	s = bpf_map_lookup_elem(&connect_scratch, &key);
	if (!s || s->family != ALLSEER_AF_UNIX)
		return 0;
	task = (struct task_struct *)bpf_get_current_task();
	if (BPF_CORE_READ(task, start_boottime) != s->task_start_time)
		return 0;

	dentry = BPF_CORE_READ(peer, path.dentry);
	buf = bpf_map_lookup_elem(&kpath_buf, &slot);
	if (!dentry || !buf)
		return 0;
	flags = walk_path(dentry, BPF_CORE_READ(peer, path.mnt), buf->b, ALLSEER_UNIX_PATH_MAX,
			  ALLSEER_SLOT_UNIX);
	if (flags != ALLSEER_DIR_COMPLETE)
		return 0;
	bpf_probe_read_kernel(s->path, sizeof(s->path), buf->b);
	s->path_flags = ALLSEER_PATH_INFO | ALLSEER_PATH_KERNEL | flags;
	return 0;
}

/* begin_record fills everything before the payload, for a hook that runs before
 * the outcome is known. */
static __always_inline void begin_record(struct allseer_event *e, enum allseer_event_type type,
					 allseer_cgroup_id_t cgroup_id)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 pid_tgid = bpf_get_current_pid_tgid(), uid_gid = bpf_get_current_uid_gid();

	e->timestamp = bpf_ktime_get_ns();
	e->type = type;
	e->ret = 0;
	e->version = ALLSEER_ABI_VERSION;
	e->flags = ALLSEER_EVT_F_OUTCOME_UNKNOWN;
	e->proc.cgroup_id = cgroup_id;
	e->proc.start_time = BPF_CORE_READ(task, group_leader, start_boottime);
	e->proc.pid = (__u32)(pid_tgid >> 32);
	e->proc.tid = (__u32)pid_tgid;
	e->proc.ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->proc.uid = (__u32)uid_gid;
	e->proc.gid = (__u32)(uid_gid >> 32);
	e->proc._pad = 0;
	bpf_get_current_comm(&e->proc.comm, sizeof(e->proc.comm));
}

/* report_two_names submits a record for an operation that gives a file another
 * name: which file, by the kernel's own name for it, and the name it gets.
 * bpf_d_path is not allowed on these hooks, so both come from walk_path. The
 * kernel refuses both operations across mounts before either hook, so one
 * mount serves both names. What reaches the hooks can still be refused
 * afterwards by an LSM or the filesystem, so the record carries
 * ALLSEER_EVT_F_OUTCOME_UNKNOWN, as file_open's do. */
static __always_inline int report_two_names(enum allseer_event_type type, struct dentry *old_dentry,
					    const struct path *new_dir, struct dentry *new_dentry,
					    __u32 src_flags)
{
	struct allseer_event *e;
	allseer_cgroup_id_t cgroup_id;
	struct vfsmount *mnt;
	const __u32 slot = type == ALLSEER_EVT_FILE_LINK ? ALLSEER_SLOT_LINK : ALLSEER_SLOT_RENAME;

	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(cgroup_id);
		return 0;
	}

	begin_record(e, type, cgroup_id);
	ALLSEER_CLEAR_PAYLOAD(e);

	mnt = BPF_CORE_READ(new_dir, mnt);
	e->payload.link.inode = BPF_CORE_READ(old_dentry, d_inode, i_ino);
	e->payload.link.device = BPF_CORE_READ(old_dentry, d_inode, i_sb, s_dev);
	e->payload.link.src_flags = src_flags |
		walk_path(old_dentry, mnt, e->payload.link.src, ALLSEER_PATH_MAX, slot);
	e->payload.link.dst_flags =
		walk_path(new_dentry, mnt, e->payload.link.dst, ALLSEER_PATH_MAX, slot);

	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* path_link: fentry on security_path_link, which every hard link reaches once
 * the kernel has resolved both names: link(2), linkat(2) and io_uring's
 * IORING_OP_LINKAT alike.
 *
 * A hard link gives an existing file a second name, and a path-based denial on
 * the first name says nothing about the second. So the link is the act worth
 * reporting, named by the file it points at.
 *
 * protected_hardlinks is checked before this hook, so a link to a file the
 * caller could not link never reaches it. */
SEC("fentry/security_path_link")
int BPF_PROG(path_link, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)
{
	return report_two_names(ALLSEER_EVT_FILE_LINK, old_dentry, new_dir, new_dentry, 0);
}

/* RENAME_EXCHANGE, from include/uapi/linux/fs.h. */
#define ALLSEER_RENAME_EXCHANGE  2

/* path_rename: fentry on security_path_rename, which rename(2), renameat(2),
 * renameat2(2) and IORING_OP_RENAMEAT all reach.
 *
 * Without it a file can be written where nothing objects and then moved to
 * where a write would have been stopped, or a key moved out of its denied path
 * and read there. Neither opens the protected name, so no other probe sees it. */
SEC("fentry/security_path_rename")
int BPF_PROG(path_rename, const struct path *old_dir, struct dentry *old_dentry,
	     const struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
	return report_two_names(ALLSEER_EVT_FILE_RENAME, old_dentry, new_dir, new_dentry,
				flags & ALLSEER_RENAME_EXCHANGE ? ALLSEER_PATH_EXCHANGED : 0);
}

/* Where a record about one name puts that name. The record ends after it. */
#define ALLSEER_NAME_AT \
	(offsetof(struct allseer_event, payload) + offsetof(struct allseer_file_payload, path))

/* report_name submits a record for an operation on one file, by the kernel's
 * own name for it, reversed as walk_path writes it.
 *
 * Removing a directory tree is one of these per file, and a program does a
 * hundred thousand of them in a second. So the record ends with the name, which
 * makes it a tenth of the full size and lets the ring hold ten times as many.
 *
 * These hooks run before the kernel compares the caller with the file's owner,
 * so an attempt it then refuses is reported too. */
static __always_inline int report_name(enum allseer_event_type type, struct dentry *dentry, struct vfsmount *mnt,
				       __u32 open_flags, __u32 mode, const __u32 slot)
{
	struct allseer_event *e;
	allseer_cgroup_id_t cgroup_id;
	__u32 key = slot, flags;
	long len = 0;

	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;
	e = bpf_map_lookup_elem(&record_staging, &key);
	if (!e)
		return 0;

	flags = walk_path_len(dentry, mnt, e->payload.file.path, ALLSEER_PATH_MAX, slot, &len);
	/* A file without a name, such as a temporary one already removed, can only
	 * be reached by who holds it open. If it is given a name, that is reported. */
	if (type != ALLSEER_EVT_FILE_UNLINK && (flags & ALLSEER_DIR_DELETED))
		return 0;
	if (len < 1 || len > ALLSEER_PATH_MAX) {
		e->payload.file.path[0] = 0;
		flags |= ALLSEER_DIR_UNAVAILABLE;
		len = 1;
	}

	begin_record(e, type, cgroup_id);
	e->payload.file.inode = BPF_CORE_READ(dentry, d_inode, i_ino);
	e->payload.file.device = BPF_CORE_READ(dentry, d_inode, i_sb, s_dev);
	e->payload.file.bytes = 0;
	e->payload.file.flags = open_flags;
	e->payload.file.mode = mode;
	e->payload.file.dirfd = 0;
	e->payload.file.path_flags = ALLSEER_PATH_INFO | ALLSEER_PATH_KERNEL | flags;

	if (bpf_ringbuf_output(&events, e, ALLSEER_NAME_AT + len, allseer_submit_flags()))
		count_ringbuf_drop(cgroup_id);
	return 0;
}

/* path_unlink and path_rmdir: fentry on the hooks every removal of a name
 * reaches: unlink(2), unlinkat(2), rmdir(2) and IORING_OP_UNLINKAT. A name that
 * does not exist never gets this far. */
SEC("fentry/security_path_unlink")
int BPF_PROG(path_unlink, const struct path *dir, struct dentry *dentry)
{
	return report_name(ALLSEER_EVT_FILE_UNLINK, dentry, BPF_CORE_READ(dir, mnt), 0, 0, ALLSEER_SLOT_UNLINK);
}

SEC("fentry/security_path_rmdir")
int BPF_PROG(path_rmdir, const struct path *dir, struct dentry *dentry)
{
	return report_name(ALLSEER_EVT_FILE_UNLINK, dentry, BPF_CORE_READ(dir, mnt), 0, 0, ALLSEER_SLOT_RMDIR);
}

/* path_chmod: fentry on security_path_chmod, which chmod(2), fchmod(2),
 * fchmodat(2) and fchmodat2(2) all reach. mode is the one asked for. */
SEC("fentry/security_path_chmod")
int BPF_PROG(path_chmod, const struct path *path, umode_t mode)
{
	return report_name(ALLSEER_EVT_FILE_CHMOD, BPF_CORE_READ(path, dentry), BPF_CORE_READ(path, mnt), 0,
			   mode & 07777, ALLSEER_SLOT_CHMOD);
}

/* O_WRONLY | O_TRUNC, the same on every Linux port. */
#define ALLSEER_OPEN_TO_EMPTY  (0x1 | 0x200)

/* path_truncate: fentry on security_path_truncate, which truncate(2) reaches. It
 * empties a file nobody opened, so it is reported as the write an open with
 * O_TRUNC is. Kernels before 6.2 bring those opens and ftruncate(2) here too,
 * and they are reported twice there. */
SEC("fentry/security_path_truncate")
int BPF_PROG(path_truncate, const struct path *path)
{
	return report_name(ALLSEER_EVT_FILE_WRITE, BPF_CORE_READ(path, dentry), BPF_CORE_READ(path, mnt),
			   ALLSEER_OPEN_TO_EMPTY, 0, ALLSEER_SLOT_TRUNCATE);
}

/* path_symlink: fentry on security_path_symlink, which symlink(2), symlinkat(2)
 * and IORING_OP_SYMLINKAT reach.
 *
 * What a symlink points at is judged when it is followed, because every other
 * probe reports the file reached. Where the link is put is judged here: in a
 * directory whose files are run at login, a link is as good as a file, and no
 * open makes it. */
SEC("fentry/security_path_symlink")
int BPF_PROG(path_symlink, const struct path *dir, struct dentry *dentry, const char *old_name)
{
	struct allseer_event *e;
	allseer_cgroup_id_t cgroup_id;
	long n;

	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(cgroup_id);
		return 0;
	}
	begin_record(e, ALLSEER_EVT_FILE_SYMLINK, cgroup_id);
	ALLSEER_CLEAR_PAYLOAD(e);

	e->payload.link.src_flags = ALLSEER_PATH_INFO;
	n = bpf_probe_read_kernel_str(e->payload.link.src, sizeof(e->payload.link.src), old_name);
	if (n < 0)
		e->payload.link.src_flags |= ALLSEER_PATH_UNREADABLE;
	else if (n == sizeof(e->payload.link.src))
		e->payload.link.src_flags |= ALLSEER_PATH_TRUNCATED;
	e->payload.link.dst_flags = walk_path(dentry, BPF_CORE_READ(dir, mnt), e->payload.link.dst, ALLSEER_PATH_MAX,
					      ALLSEER_SLOT_SYMLINK);

	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* PTRACE_MODE_ATTACH, from include/linux/ptrace.h. */
#define ALLSEER_PTRACE_MODE_ATTACH  0x02

/* How far up the family tree own_child looks. A process deeper than this below
 * the one tracing it is reported, which asks a question too many and hides
 * nothing. */
#define ALLSEER_MAX_ANCESTORS  32

/* own_child reports whether task was started by the process tgid, or by
 * something that process started. */
static __always_inline int own_child(struct task_struct *task, __u32 tgid)
{
	for (int i = 0; i < ALLSEER_MAX_ANCESTORS; i++) {
		__u32 up;

		task = BPF_CORE_READ(task, real_parent);
		up = BPF_CORE_READ(task, tgid);
		if (up == tgid)
			return 1;
		if (up <= 1)
			return 0;
	}
	return 0;
}

/* ptrace_access: fentry on security_ptrace_access_check, which the kernel asks
 * before one process may read or write another's memory, control it or copy its
 * open files. ptrace(2), process_vm_readv(2), process_vm_writev(2),
 * pidfd_getfd(2) and opening /proc/<pid>/mem all reach it.
 *
 * It is how a program acts through one the session does not contain: code
 * written into the user's shell runs outside the session's cgroup, where no
 * probe here looks.
 *
 * Asking only to read what /proc shows (PTRACE_MODE_READ) is not reported: ps
 * does it for every process. Neither is a process in the session tracing what
 * it started itself, which is how debuggers and strace run a program, nor one
 * that shares the other's memory already, as a leak checker's helper thread
 * does. PTRACE_TRACEME takes another hook, and offers only the caller.
 *
 * The kernel has compared the two users before this and has not asked the
 * security modules yet, so an attempt they refuse is reported too. */
SEC("fentry/security_ptrace_access_check")
int BPF_PROG(ptrace_access, struct task_struct *child, unsigned int mode)
{
	allseer_cgroup_id_t cgroup_id;
	struct allseer_event *e;
	struct task_struct *task;
	__u64 pid_tgid, uid_gid, target;

	if (!(mode & ALLSEER_PTRACE_MODE_ATTACH))
		return 0;
	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	task = (struct task_struct *)bpf_get_current_task();
	pid_tgid = bpf_get_current_pid_tgid();
	target = BPF_CORE_READ(child, cgroups, dfl_cgrp, kn, id);
	if (target == cgroup_id &&
	    (BPF_CORE_READ(child, mm) == BPF_CORE_READ(task, mm) || own_child(child, (__u32)(pid_tgid >> 32))))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(cgroup_id);
		return 0;
	}
	e->timestamp = bpf_ktime_get_ns();
	e->type = ALLSEER_EVT_PTRACE;
	e->ret = 0;
	e->version = ALLSEER_ABI_VERSION;
	e->flags = ALLSEER_EVT_F_OUTCOME_UNKNOWN;

	uid_gid = bpf_get_current_uid_gid();
	e->proc.cgroup_id = cgroup_id;
	e->proc.start_time = BPF_CORE_READ(task, group_leader, start_boottime);
	e->proc.pid = (__u32)(pid_tgid >> 32);
	e->proc.tid = (__u32)pid_tgid;
	e->proc.ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->proc.uid = (__u32)uid_gid;
	e->proc.gid = (__u32)(uid_gid >> 32);
	e->proc._pad = 0;
	bpf_get_current_comm(&e->proc.comm, sizeof(e->proc.comm));

	ALLSEER_CLEAR_PAYLOAD(e);
	e->payload.ptrace.cgroup_id = target;
	e->payload.ptrace.start_time = BPF_CORE_READ(child, group_leader, start_boottime);
	e->payload.ptrace.pid = BPF_CORE_READ(child, tgid);
	e->payload.ptrace.mode = mode;
	BPF_CORE_READ_STR_INTO(&e->payload.ptrace.comm, child, group_leader, comm);

	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* CLONE_NEWNS, from include/uapi/linux/sched.h. */
#define ALLSEER_CLONE_NEWNS  0x00020000

static __always_inline __u32 capture_priv_state(struct task_struct *task, struct allseer_priv_state *st);
static __always_inline __u32 capture_creds(struct task_struct *task, const struct cred *cred,
					   struct allseer_priv_state *st);

/* mount_ns: fentry on copy_mnt_ns, which gives a process mounts of its own.
 *
 * In them a directory can be mounted a second time under any name, and the path
 * probes report a file by the name its process sees: a key read through such a
 * name looks like any other file. So the moment to ask is when the namespace is
 * made, before anything is mounted in it.
 *
 * unshare(2) is reported by its own pair, so a thread inside that call is left
 * to it. What remains is clone(2) and clone3(2), whose other namespaces are not
 * reported: those do not change what a file is called, and browsers make them
 * for every tab. */
SEC("fentry/copy_mnt_ns")
int BPF_PROG(mount_ns, __u64 flags)
{
	allseer_cgroup_id_t cgroup_id;
	struct allseer_priv_scratch *s;
	allseer_syscall_key_t key;
	struct allseer_event *e;
	struct task_struct *task;
	__u64 uid_gid;

	if (!(flags & ALLSEER_CLONE_NEWNS))
		return 0;
	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	task = (struct task_struct *)bpf_get_current_task();
	key = bpf_get_current_pid_tgid();
	s = bpf_map_lookup_elem(&priv_scratch, &key);
	if (s && s->operation == ALLSEER_PRIV_OP_UNSHARE &&
	    s->task_start_time == BPF_CORE_READ(task, start_boottime))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(cgroup_id);
		return 0;
	}
	e->timestamp = bpf_ktime_get_ns();
	e->type = ALLSEER_EVT_PRIV_CHANGE;
	e->ret = 0;
	e->version = ALLSEER_ABI_VERSION;
	e->flags = ALLSEER_EVT_F_OUTCOME_UNKNOWN;

	uid_gid = bpf_get_current_uid_gid();
	e->proc.cgroup_id = cgroup_id;
	e->proc.start_time = BPF_CORE_READ(task, group_leader, start_boottime);
	e->proc.pid = (__u32)(key >> 32);
	e->proc.tid = (__u32)key;
	e->proc.ppid = BPF_CORE_READ(task, real_parent, tgid);
	e->proc.uid = (__u32)uid_gid;
	e->proc.gid = (__u32)(uid_gid >> 32);
	e->proc._pad = 0;
	bpf_get_current_comm(&e->proc.comm, sizeof(e->proc.comm));

	ALLSEER_CLEAR_PAYLOAD(e);
	e->payload.priv.operation = ALLSEER_PRIV_OP_CLONE;
	e->payload.priv.ns_flags = (__u32)flags;
	e->payload.priv.fields_present = capture_priv_state(task, &e->payload.priv.before) |
					 ALLSEER_PRIV_FIELD_NS_FLAGS;

	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* --- The privilege pairs -------------------------------------------------------
 *
 * Eleven syscalls, twenty-two programs, one pair of bodies. Every credential
 * syscall the ABI enumerates gets its own tracepoint pair because the syscall is
 * what names the operation — struct allseer_event carries no syscall number, so
 * `operation` is the only thing that can tell a setuid record from a capset one,
 * and a program attached to one tracepoint knows its own answer as a constant.
 *
 * The alternative was raw_syscalls/sys_enter with a switch on the syscall
 * number, which is two programs instead of twenty-two and fires on every syscall
 * every process on the host makes. That is the opposite of the design the rest
 * of this object follows, where the first thing a probe does is get out of the
 * way cheaply; a per-syscall tracepoint is already not attached to anything else.
 *
 * # What the arguments are not used for
 *
 * Only unshare and setns have an argument this object reads, and both times it
 * is the CLONE_* word the ABI calls ns_flags. Nothing reads setuid's uid,
 * setresgid's three gids, or capset's user-space capability header.
 *
 * That is a decision rather than an omission. The seven identity syscalls each
 * give their arguments a different meaning — setuid takes one uid whose effect
 * depends on whether the caller is privileged, setreuid takes two of which
 * either may be -1 for "leave alone", setresuid takes three on the same terms —
 * and a probe that tried to compute the resulting credentials from them would be
 * reimplementing the kernel's own rules, in a place where being subtly wrong
 * produces a confident audit record rather than an error. The two snapshots make
 * the question moot: the kernel is asked what the credentials were and then what
 * they became, and the difference is what happened. capset is the same argument
 * with a user-memory read attached, and skipping it costs nothing for the same
 * reason.
 *
 * # Per thread, and never per process
 *
 * proc_exit filters to the thread group leader because a process exits once.
 * These probes must not, and the reason is that credentials on Linux are
 * per-task: struct cred hangs off task_struct, every thread has its own, and a
 * worker thread that calls setuid changes its own and no one else's. Filtering
 * to the leader would drop that change entirely, which is a blind spot a thread
 * could be moved into deliberately.
 *
 * The visible consequence is that one glibc setuid() call on an N-threaded
 * process produces N records. glibc implements the POSIX whole-process semantics
 * the kernel does not have, by signalling every thread to make the raw syscall
 * itself, and each of those is a real credential change on a real task. The
 * records carry the same pid and different tids, which is what struct
 * allseer_proc declares those fields to mean, and collapsing them is a judgment
 * for a stage that can see more than one record at a time.
 */

/* The distance between a before-side field bit and its after-side twin.
 *
 * Local to this file and not an ABI constant: allseer_event.h assigns the nine
 * values and says nothing about the relationship between them, so this is a
 * property of those values that this object depends on and therefore has to
 * check rather than a promise the header makes. The four assertions below are
 * that check. */
#define ALLSEER_PRIV_AFTER_SHIFT  1

/* The after-side bits are the before-side bits shifted up one, which is what
 * lets capture_priv_state below return one mask that both callers can use.
 * Asserted rather than assumed: the pairing is a property of the values the
 * header assigns, and a header edit that broke it would otherwise produce a
 * record whose fields_present described the wrong snapshot. */
_Static_assert(ALLSEER_PRIV_FIELD_AFTER_CRED == ALLSEER_PRIV_FIELD_BEFORE_CRED << ALLSEER_PRIV_AFTER_SHIFT,
	       "priv fields: AFTER_CRED must be BEFORE_CRED << 1");
_Static_assert(ALLSEER_PRIV_FIELD_AFTER_USERNS == ALLSEER_PRIV_FIELD_BEFORE_USERNS << ALLSEER_PRIV_AFTER_SHIFT,
	       "priv fields: AFTER_USERNS must be BEFORE_USERNS << 1");
_Static_assert(ALLSEER_PRIV_FIELD_AFTER_GROUPS == ALLSEER_PRIV_FIELD_BEFORE_GROUPS << ALLSEER_PRIV_AFTER_SHIFT,
	       "priv fields: AFTER_GROUPS must be BEFORE_GROUPS << 1");
_Static_assert(ALLSEER_PRIV_FIELD_AFTER_SECCOMP == ALLSEER_PRIV_FIELD_BEFORE_SECCOMP << ALLSEER_PRIV_AFTER_SHIFT,
	       "priv fields: AFTER_SECCOMP must be BEFORE_SECCOMP << 1");

/* The capability representation, which changed shape under the ABI's feet.
 *
 * Linux 6.3 replaced
 *
 *     typedef struct kernel_cap_struct { __u32 cap[2]; } kernel_cap_t;
 *
 * with
 *
 *     typedef struct { u64 val; } kernel_cap_t;
 *
 * The two are the same eight bytes and, on a little-endian target, the same
 * eight bytes *in the same order*: cap[0] holds capabilities 0-31 and cap[1]
 * holds 32-63, which is exactly where bits 0-31 and 32-63 of the u64 sit. Both
 * targets this object is built for are little-endian. So the ABI's `__u64` is
 * the correct wire type on every kernel and nothing in allseer_event.h depends
 * on which one is running — the difference is entirely in the *source
 * expression* a probe has to write, because there is no member named `val`
 * before 6.3 and no member named `cap` after it.
 *
 * vmlinux.h is generated from the build host's BTF, so the compiler only ever
 * sees one of the two. The build host is therefore 6.3 or newer, which is where
 * `.val` is spelled — but the *runtime* floor stays where the ring buffer put
 * it, at 5.8, and that is the whole point of what follows.
 *
 * struct cred___legacy is a CO-RE flavor: libbpf strips everything from `___`
 * onward when it looks for a target type, so this is matched against the
 * kernel's own `struct cred`. Only the five members this object reads are
 * declared, because CO-RE resolves members by name against the target and takes
 * the offsets from there — the offsets in this declaration are never used, and a
 * partial declaration is the ordinary way to write one.
 */
struct kernel_cap_struct___legacy {
	__u32 cap[2];
};

struct cred___legacy {
	struct kernel_cap_struct___legacy cap_inheritable;
	struct kernel_cap_struct___legacy cap_permitted;
	struct kernel_cap_struct___legacy cap_effective;
	struct kernel_cap_struct___legacy cap_bset;
	struct kernel_cap_struct___legacy cap_ambient;
};

/* ALLSEER_READ_CAP_SET reads one capability set into a __u64, whichever shape
 * the running kernel keeps it in.
 *
 * # Why this is safe to load rather than merely correct to read
 *
 * Both branches are compiled, and on any given kernel exactly one of them
 * carries a CO-RE relocation that cannot resolve — `.val` before 6.3, `cap[]`
 * after it. That is not a load failure. libbpf answers an unresolvable field
 * relocation by *poisoning* the instruction: it rewrites it as a call to an
 * invalid helper (the marker 0xbad2310, which is present in the libbpf this
 * repository links against), so the object still loads and the instruction only
 * fails if something reaches it.
 *
 * Nothing reaches it. bpf_core_field_exists is a different kind of relocation —
 * it is defined to resolve to 0 when the field is absent rather than to poison —
 * so after load the condition is a constant, and the verifier prunes the branch
 * it did not take instead of walking into the poison. That pairing, an EXISTS
 * relocation guarding a read relocation, is the mechanism libbpf provides for
 * exactly this problem and is why the guard cannot be replaced by anything
 * cheaper: an `#ifdef` decides at build time, on the build host's kernel, which
 * is the one kernel whose answer does not matter.
 *
 * The two-argument form of bpf_core_field_exists is used deliberately. It takes
 * the type rather than a value, so the test compiles without a `struct cred *`
 * in hand and reads as a question about the kernel rather than about a pointer.
 *
 * # What it does not do
 *
 * It does not truncate. Both halves of the legacy pair are read and recombined,
 * so all 64 bits reach the record on either kernel, and a capability above 31 —
 * CAP_PERFMON, CAP_BPF and CAP_CHECKPOINT_RESTORE are all in that range — is not
 * silently lost on an older host.
 *
 * A `do { } while (0)` writing through a destination rather than a statement
 * expression returning a value, so the expansion is an ordinary statement and
 * the file needs no GNU extension. */
#define ALLSEER_READ_CAP_SET(dst, cred_ptr, field)				\
	do {									\
		if (bpf_core_field_exists(struct cred, field.val)) {		\
			(dst) = BPF_CORE_READ((const struct cred *)(cred_ptr),	\
					      field.val);			\
		} else {							\
			const struct cred___legacy *__legacy_cred =		\
				(const struct cred___legacy *)(cred_ptr);	\
			(dst) = (__u64)BPF_CORE_READ(__legacy_cred, field.cap[0]) | \
				((__u64)BPF_CORE_READ(__legacy_cred, field.cap[1]) << 32); \
		}								\
	} while (0)

/* capture_priv_state fills one struct allseer_priv_state from a live task and
 * reports which groups of it were actually read.
 *
 * The return value is the before-side mask; the exit side shifts it left by one
 * to get its own. Every bit it sets is a statement that the read behind those
 * fields succeeded, and every bit it leaves clear is the ABI's way of saying
 * "not observed" about fields whose zero would otherwise be indistinguishable
 * from an observation — uid 0 is root, gid 0 is root, and an empty capability
 * set is a task holding no capabilities.
 *
 * # Which cred, and why it agrees with the rest of the record
 *
 * task->cred, the subjective credentials, and not task->real_cred. It is what
 * governs what this task may do, and it is what bpf_get_current_uid_gid reads —
 * so uid_real here and struct allseer_proc.uid, filled from that helper by the
 * caller, are the same number by construction rather than by coincidence. A
 * record cannot disagree with itself about who acted.
 *
 * Every id is an init_user_ns value, because a kuid_t is namespace-independent
 * and its .val is the init-namespace uid. A task inside a user namespace
 * therefore reports its host uid rather than the one it sees, which is the
 * correct answer for a host-level governance system and is stated in the header
 * because it surprises.
 *
 * # The three pointers that can fail, and the one field that cannot
 *
 * seccomp.mode is embedded in task_struct, so there is no pointer to lose and
 * its bit is always set. The other three groups hang off pointers — cred itself,
 * cred->user_ns and cred->group_info — and each is checked before the fields
 * behind it are read. group_info is the one that has ever legitimately been
 * NULL; the other two are checked because a helper that trusts a pointer it did
 * not verify is one kernel change away from reporting a page of zeroes as a
 * credential.
 *
 * # Capability sets
 *
 * Five __u64 values, read through ALLSEER_READ_CAP_SET, which picks a
 * representation per kernel. See the comment above that macro; the short form is
 * that Linux 6.3 replaced `__u32 cap[2]` with a single `u64 val` and both are
 * read here, so this object runs on either without the ABI knowing.
 */
static __always_inline __u32 capture_priv_state(struct task_struct *task,
						struct allseer_priv_state *st)
{
	return capture_creds(task, BPF_CORE_READ(task, cred), st);
}

static __always_inline __u32 capture_creds(struct task_struct *task, const struct cred *cred,
					   struct allseer_priv_state *st)
{
	struct user_namespace *user_ns;
	struct group_info *group_info;
	__u32 present = 0;

	__builtin_memset(st, 0, sizeof(*st));

	/* No pointer to lose, so this one is always observed. */
	st->seccomp_mode = (__u32)BPF_CORE_READ(task, seccomp.mode);
	present |= ALLSEER_PRIV_FIELD_BEFORE_SECCOMP;

	if (!cred)
		return present;

	ALLSEER_READ_CAP_SET(st->cap_effective, cred, cap_effective);
	ALLSEER_READ_CAP_SET(st->cap_permitted, cred, cap_permitted);
	ALLSEER_READ_CAP_SET(st->cap_inheritable, cred, cap_inheritable);
	ALLSEER_READ_CAP_SET(st->cap_ambient, cred, cap_ambient);
	ALLSEER_READ_CAP_SET(st->cap_bounding, cred, cap_bset);

	st->uid_real = BPF_CORE_READ(cred, uid.val);
	st->uid_effective = BPF_CORE_READ(cred, euid.val);
	st->uid_saved = BPF_CORE_READ(cred, suid.val);
	st->uid_fs = BPF_CORE_READ(cred, fsuid.val);
	st->gid_real = BPF_CORE_READ(cred, gid.val);
	st->gid_effective = BPF_CORE_READ(cred, egid.val);
	st->gid_saved = BPF_CORE_READ(cred, sgid.val);
	st->gid_fs = BPF_CORE_READ(cred, fsgid.val);

	st->securebits = BPF_CORE_READ(cred, securebits);
	present |= ALLSEER_PRIV_FIELD_BEFORE_CRED;

	/* The user namespace, which the decoder needs for a reason beyond
	 * reporting it: a capability set is scoped to the namespace it was granted
	 * in, so the delta between two snapshots is only meaningful when both name
	 * the same one. Leaving this bit clear withholds the delta rather than
	 * producing a wrong one. */
	user_ns = BPF_CORE_READ(cred, user_ns);
	if (user_ns) {
		st->userns_inum = BPF_CORE_READ(user_ns, ns.inum);
		present |= ALLSEER_PRIV_FIELD_BEFORE_USERNS;
	}

	/* The count, and only the count. The list behind it is bounded by
	 * NGROUPS_MAX at 65536 kgid_t, which is a quarter of a megabyte against a
	 * 512-byte stack, and the ABI carries no field for it. */
	group_info = BPF_CORE_READ(cred, group_info);
	if (group_info) {
		st->ngroups = (__u32)BPF_CORE_READ(group_info, ngroups);
		present |= ALLSEER_PRIV_FIELD_BEFORE_GROUPS;
	}

	return present;
}

/* priv_enter: a thread is asking to change its credentials.
 *
 * Emits nothing, for the reason openat_enter emits nothing: the record has a
 * `ret` field the header defines as the syscall return, and at this instant
 * there is no return. What it does that openat's entry side does not is capture
 * the `before` snapshot, and that is the whole reason the pairing is mandatory
 * here rather than merely convenient — pre-change credentials exist only until
 * the syscall commits, and no later hook can recover them.
 *
 * `ns_arg` is the index of the CLONE_* argument, or negative for the operations
 * that have none. It is a compile-time constant at every call site, so the test
 * and the array index both fold away.
 */
static __always_inline int priv_enter(struct trace_event_raw_sys_enter *ctx,
				      __u32 op, int ns_arg)
{
	struct task_struct *task;
	struct allseer_priv_scratch s;
	allseer_cgroup_id_t cgroup_id;
	allseer_syscall_key_t key;
	__u64 pid_tgid, uid_gid;

	/* The filter, first, and before any credential is read. The standing
	 * per-probe obligation internal/telemetry states — "every tracepoint added
	 * after this one has to perform the same lookup or it silently reports on
	 * cgroups nobody declared" — and the reason it is first rather than after
	 * the cheaper work is that "no untracked cgroup is ever observed" has to
	 * stay checkable by reading the top of each probe.
	 *
	 * The ID matched here is the one that ends up in the record, so the event's
	 * attribution and its reason for existing cannot come from different
	 * cgroups. None of these syscalls moves a task between cgroups —
	 * unshare(CLONE_NEWCGROUP) and setns to a cgroup namespace change what the
	 * task can see of the hierarchy, not which cgroup it is in — so unlike a
	 * blocking openat there is not even a window in which the two could
	 * diverge. */
	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;

	/* Zeroed in full: the verifier requires every byte of a stack value copied
	 * into a map to have been written, and the named pad is part of that. */
	__builtin_memset(&s, 0, sizeof(s));

	/* The instant the call was made, not the instant it finished — the
	 * convention allseer_maps.h settled for openat and connect, kept here
	 * unchanged. It matters more for this event than for those two: it is the
	 * instant the `before` snapshot describes, so a record whose timestamp came
	 * from the exit would date its own evidence wrongly. */
	s.timestamp = bpf_ktime_get_ns();

	pid_tgid = bpf_get_current_pid_tgid();
	uid_gid = bpf_get_current_uid_gid();
	task = (struct task_struct *)bpf_get_current_task();

	/* The identity stamp: the calling thread's own start time, checked at exit
	 * against the thread running there. Not the group leader's, and not
	 * interchangeable with proc.start_time below. */
	s.task_start_time = BPF_CORE_READ(task, start_boottime);

	/* struct allseer_proc as every other probe fills it, including
	 * start_time from the group leader so that (PID, StartTime) is the pair
	 * proc_exec and proc_exit report for the same process. tid is the thread
	 * that made the call and is the field that distinguishes the N records one
	 * glibc setuid() produces on an N-threaded process. */
	s.proc.cgroup_id = cgroup_id;
	s.proc.start_time = BPF_CORE_READ(task, group_leader, start_boottime);
	s.proc.pid = (__u32)(pid_tgid >> 32);
	s.proc.tid = (__u32)pid_tgid;
	s.proc.ppid = BPF_CORE_READ(task, real_parent, tgid);
	s.proc.uid = (__u32)uid_gid;
	s.proc.gid = (__u32)(uid_gid >> 32);
	s.proc._pad = 0;
	bpf_get_current_comm(&s.proc.comm, sizeof(s.proc.comm));

	s.operation = op;
	s.fields_present = capture_priv_state(task, &s.before);

	/* unshare's flags or setns's nstype, as the caller supplied them. Not
	 * validated and not interpreted: the header defines the field as what was
	 * asked for, and what actually happened is the userns_inum pair. A setns
	 * whose nstype is 0 names no type at all, which is legal, and the bit is
	 * still set — the honest reading is "the caller named nothing", not "this
	 * was not captured".
	 *
	 * Written as two comparisons against literals rather than one indexed by
	 * `ns_arg`, so that the only subscripts appearing anywhere in this function
	 * are the constants 0 and 1. Every call site passes a compile-time constant
	 * and the optimiser would fold `ctx->args[-1]` away before the verifier ever
	 * saw it — but "the optimiser will delete the out-of-bounds read" is a load
	 * -bearing assumption about -O2, and an object that fails to verify fails to
	 * load at all, taking the four probes that were already working with it. */
	if (ns_arg == 0) {
		s.ns_flags = (__u32)ctx->args[0];
		s.fields_present |= ALLSEER_PRIV_FIELD_NS_FLAGS;
	} else if (ns_arg == 1) {
		s.ns_flags = (__u32)ctx->args[1];
		s.fields_present |= ALLSEER_PRIV_FIELD_NS_FLAGS;
	}

	/* BPF_ANY and the return unchecked, exactly as openat_enter and
	 * connect_enter do it: a thread's previous entry is replaced rather than
	 * kept, an LRU insert does not fail for want of room, and an update that
	 * did fail means the exit finds nothing and emits nothing — which is
	 * already the documented behaviour of a missing entry. Nothing has been
	 * reserved, so ringbuf_drops must not move. */
	key = pid_tgid;
	bpf_map_update_elem(&priv_scratch, &key, &s, BPF_ANY);
	return 0;
}

/* priv_exit: the credential syscall has returned, and the record can be built.
 *
 * Contributes `ret` and the `after` snapshot. It performs no tracked_cgroups
 * lookup of its own: the presence of a scratch entry is the entry side's
 * decision carried forward, which is rule 1 of the protocol and the thing that
 * keeps a record's cgroup_id equal to the one that admitted it.
 *
 * # Success and failure are the same code path
 *
 * `after` is captured whether the syscall succeeded or failed, and that is the
 * ABI's contract rather than an economy. A negative `ret` means the kernel
 * committed nothing, so the two snapshots hold the same values — and the record
 * saying so is a stronger statement than the record being silent. It turns
 * "nothing changed" from an absence into an assertion a reader can check against
 * `before`, and it costs one read on a path that is already reserving 856 bytes.
 *
 * internal/telemetry/decode.go needs no special case for either: resultOf reads
 * ret >= 0 as Succeeded and renders a negative value as an errno name, exactly
 * as it does for openat and connect. A refused setuid arrives as a real event
 * with Succeeded false and errno EPERM, which is a governance signal in its own
 * right.
 *
 * # Three ways to find nothing
 *
 * No entry at all, an entry whose identity stamp names a thread that is gone,
 * and an entry whose operation is not this program's. The first is an untracked
 * cgroup, or an enter that ran before the exit programs were attached. The
 * second is TID reuse, which the protocol describes at length. The third is the
 * tag check a shared scratch map needs and which allseer_maps.h describes at
 * struct allseer_priv_scratch. All three delete what they found and emit
 * nothing; none of them counts a drop, because a correlation that was never
 * completed is not a record that was lost.
 */
static __always_inline int priv_exit(struct trace_event_raw_sys_exit *ctx, __u32 op)
{
	struct allseer_priv_scratch *s;
	struct task_struct *task;
	struct allseer_event *e;
	allseer_syscall_key_t key;
	__u32 present;

	key = bpf_get_current_pid_tgid();
	s = bpf_map_lookup_elem(&priv_scratch, &key);
	if (!s)
		return 0;

	task = (struct task_struct *)bpf_get_current_task();
	if (BPF_CORE_READ(task, start_boottime) != s->task_start_time) {
		bpf_map_delete_elem(&priv_scratch, &key);
		return 0;
	}

	if (s->operation != op) {
		bpf_map_delete_elem(&priv_scratch, &key);
		return 0;
	}

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(s->proc.cgroup_id);
		bpf_map_delete_elem(&priv_scratch, &key);
		return 0;
	}

	e->timestamp = s->timestamp;
	e->type = ALLSEER_EVT_PRIV_CHANGE;
	e->ret = (__s32)ctx->ret;
	e->version = ALLSEER_ABI_VERSION;
	e->flags = 0;
	e->proc = s->proc;

	/* Reserved space is whatever the ring held before, so the whole union is
	 * cleared before any of it is filled. The privilege payload is 208 bytes of
	 * a 776-byte union, which means most of what this clears is never written
	 * again — and a record carrying 568 bytes of the previous event under a
	 * type that declares 208 is exactly what a raw-record dump or a later
	 * payload member would trip over. */
	ALLSEER_CLEAR_PAYLOAD(e);

	e->payload.priv.before = s->before;
	e->payload.priv.operation = s->operation;
	e->payload.priv.ns_flags = s->ns_flags;
	e->payload.priv._pad = 0;

	/* The entry side's bits, then this side's shifted into their own half.
	 * Neither side sets a bit the other owns, so the OR cannot disagree with
	 * itself. */
	present = s->fields_present;
	present |= capture_priv_state(task, &e->payload.priv.after)
		   << ALLSEER_PRIV_AFTER_SHIFT;
	e->payload.priv.fields_present = present;

	bpf_map_delete_elem(&priv_scratch, &key);

	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* One pair of programs per syscall, from one pair of bodies.
 *
 * A macro rather than twenty-two written-out functions, because the thing worth
 * being able to check by eye is that every operation is handled identically
 * apart from its enum value and its namespace argument. Twenty-two copies would
 * make that a claim a reviewer has to verify line by line and a future edit has
 * to remember to apply twenty-two times; one expansion makes it structural.
 *
 * `name` is the syscall as the tracepoint spells it, so the SEC() strings are
 * derived from it rather than written twice, and a typo produces a program that
 * fails to attach with the name it was asked for rather than one that silently
 * attaches somewhere else.
 */
#define ALLSEER_PRIV_PAIR(name, op, ns_arg)				\
	SEC("tracepoint/syscalls/sys_enter_" #name)			\
	int priv_enter_##name(struct trace_event_raw_sys_enter *ctx)	\
	{								\
		return priv_enter(ctx, (op), (ns_arg));			\
	}								\
									\
	SEC("tracepoint/syscalls/sys_exit_" #name)			\
	int priv_exit_##name(struct trace_event_raw_sys_exit *ctx)	\
	{								\
		return priv_exit(ctx, (op));				\
	}

/* The seven identity syscalls. None of them has a namespace argument, and none
 * of their arguments is read: what the credentials became is read from the
 * kernel, not computed from what was asked for. */
ALLSEER_PRIV_PAIR(setuid, ALLSEER_PRIV_OP_SETUID, -1)
ALLSEER_PRIV_PAIR(setreuid, ALLSEER_PRIV_OP_SETREUID, -1)
ALLSEER_PRIV_PAIR(setresuid, ALLSEER_PRIV_OP_SETRESUID, -1)
ALLSEER_PRIV_PAIR(setgid, ALLSEER_PRIV_OP_SETGID, -1)
ALLSEER_PRIV_PAIR(setregid, ALLSEER_PRIV_OP_SETREGID, -1)
ALLSEER_PRIV_PAIR(setresgid, ALLSEER_PRIV_OP_SETRESGID, -1)

/* setgroups changes the supplementary group set. The ABI carries ngroups and no
 * list, so the record reports that the set changed and by how much it grew or
 * shrank; a change that keeps the count is reported as the act without the
 * magnitude, which is the granularity resolve.Observe already works at for this
 * domain. The list itself is not carried and the argument is not read. */
ALLSEER_PRIV_PAIR(setgroups, ALLSEER_PRIV_OP_SETGROUPS, -1)

/* capset writes the effective, permitted and inheritable sets from a user-space
 * struct this probe does not read. Both snapshots carry all five sets, so the
 * delta is recoverable without trusting the caller's buffer — which would also
 * have been a user-memory read on a path that can fail after it. */
ALLSEER_PRIV_PAIR(capset, ALLSEER_PRIV_OP_CAPSET, -1)

/* unshare(int flags) — args[0]. Of its flags only CLONE_NEWUSER touches
 * credentials; the rest swap task->nsproxy and leave both snapshots identical,
 * which is why ns_flags is the only thing in such a record that reports what
 * happened. */
ALLSEER_PRIV_PAIR(unshare, ALLSEER_PRIV_OP_UNSHARE, 0)

/* setns(int fd, int nstype) — args[1]. The fd is not resolved: doing so means
 * walking task->files to a struct ns_common, and the userns_inum pair already
 * answers the question that walk would be for, from observed state rather than
 * from a descriptor the caller could have closed. */
ALLSEER_PRIV_PAIR(setns, ALLSEER_PRIV_OP_SETNS, 1)

/* seccomp(2) only. prctl(PR_SET_SECCOMP) is deliberately not hooked — the ABI
 * says so and the reason is that prctl is the hottest syscall of the candidates
 * and its privilege-relevant effects are already visible as snapshot deltas.
 *
 * seccomp_mode comes from task->seccomp.mode on both sides rather than from
 * args[0], so a SECCOMP_SET_MODE_FILTER that installed a filter arrives as
 * 0 -> 2 and a SECCOMP_GET_NOTIF_SIZES that asked a question arrives with both
 * snapshots equal and a non-negative ret. The one case the mode cannot separate
 * is a second filter added to a task already at mode 2, which the ABI decided
 * not to carry a filter count for. */
ALLSEER_PRIV_PAIR(seccomp, ALLSEER_PRIV_OP_SECCOMP, -1)

/* --- Privileges gained without one of those calls ------------------------------
 *
 * The pairs above name the call, and see only the calls they are attached to.
 * The kernel does not run syscall tracepoints for a 32-bit system call, which
 * any 64-bit program can make, and a program whose file is set-user-ID gets its
 * rights from execve. Every change to a process's credentials goes through
 * commit_creds, so that is where the rest is caught. An exec is taken one hook
 * earlier, because there it is known to be one. */

/* differs says whether a field of two credentials has another value. */
#define ALLSEER_CRED_DIFFERS(old, new, field)	(BPF_CORE_READ(old, field) != BPF_CORE_READ(new, field))

/* gains says whether new credentials may hold something the old ones do not. An
 * identity that only changed counts: user space, which has both sets, decides
 * whether the process held it already. */
static __always_inline int gains(const struct cred *old, const struct cred *new)
{
	__u64 held, had, has;

	if (!old || !new)
		return 0;
	if (ALLSEER_CRED_DIFFERS(old, new, uid.val) || ALLSEER_CRED_DIFFERS(old, new, euid.val) ||
	    ALLSEER_CRED_DIFFERS(old, new, suid.val) || ALLSEER_CRED_DIFFERS(old, new, fsuid.val) ||
	    ALLSEER_CRED_DIFFERS(old, new, gid.val) || ALLSEER_CRED_DIFFERS(old, new, egid.val) ||
	    ALLSEER_CRED_DIFFERS(old, new, sgid.val) || ALLSEER_CRED_DIFFERS(old, new, fsgid.val) ||
	    ALLSEER_CRED_DIFFERS(old, new, user_ns) || ALLSEER_CRED_DIFFERS(old, new, group_info))
		return 1;

	ALLSEER_READ_CAP_SET(held, old, cap_permitted);
	ALLSEER_READ_CAP_SET(has, new, cap_permitted);
	if (has & ~held)
		return 1;
	ALLSEER_READ_CAP_SET(has, new, cap_effective);
	if (has & ~held)
		return 1;
	ALLSEER_READ_CAP_SET(has, new, cap_ambient);
	if (has & ~held)
		return 1;
	ALLSEER_READ_CAP_SET(had, old, cap_inheritable);
	ALLSEER_READ_CAP_SET(has, new, cap_inheritable);
	if (has & ~(held | had))
		return 1;
	ALLSEER_READ_CAP_SET(had, old, cap_bset);
	ALLSEER_READ_CAP_SET(has, new, cap_bset);
	return (has & ~had) != 0;
}

/* exec_creds: fentry on security_bprm_committing_creds, which the kernel calls
 * just before an exec takes its new credentials into use. The old ones are kept
 * for proc_exec, which reports the change after the exec it belongs to. An exec
 * that gains nothing, which is nearly all of them, leaves no entry. */
SEC("fentry/security_bprm_committing_creds")
int BPF_PROG(exec_creds, struct linux_binprm *bprm)
{
	struct allseer_priv_scratch s;
	allseer_cgroup_id_t cgroup_id;
	allseer_syscall_key_t key;
	struct task_struct *task;

	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;
	task = (struct task_struct *)bpf_get_current_task();
	if (!gains(BPF_CORE_READ(task, cred), BPF_CORE_READ(bprm, cred)))
		return 0;

	__builtin_memset(&s, 0, sizeof(s));
	s.task_start_time = BPF_CORE_READ(task, start_boottime);
	s.operation = ALLSEER_PRIV_OP_EXEC;
	s.fields_present = capture_priv_state(task, &s.before);
	key = bpf_get_current_pid_tgid();
	bpf_map_update_elem(&priv_scratch, &key, &s, BPF_ANY);
	return 0;
}

static __always_inline void report_privileged_exec(struct task_struct *task, allseer_cgroup_id_t cgroup_id)
{
	allseer_syscall_key_t key = bpf_get_current_pid_tgid();
	struct allseer_priv_scratch *s;
	struct allseer_event *e;

	s = bpf_map_lookup_elem(&priv_scratch, &key);
	if (!s || s->operation != ALLSEER_PRIV_OP_EXEC)
		return;
	if (BPF_CORE_READ(task, start_boottime) == s->task_start_time) {
		e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (e) {
			begin_record(e, ALLSEER_EVT_PRIV_CHANGE, cgroup_id);
			e->flags = 0;
			ALLSEER_CLEAR_PAYLOAD(e);
			e->payload.priv.operation = ALLSEER_PRIV_OP_EXEC;
			e->payload.priv.before = s->before;
			e->payload.priv.fields_present = s->fields_present |
				capture_priv_state(task, &e->payload.priv.after) << ALLSEER_PRIV_AFTER_SHIFT;
			bpf_ringbuf_submit(e, allseer_submit_flags());
		} else {
			count_ringbuf_drop(cgroup_id);
		}
	}
	bpf_map_delete_elem(&priv_scratch, &key);
}

/* cred_commit: fentry on commit_creds. A scratch entry of this thread means one
 * of the calls above, or an exec, is under way and will be reported by its own
 * program. commit_creds does not fail, so the record says what happened. */
SEC("fentry/commit_creds")
int BPF_PROG(cred_commit, struct cred *new)
{
	struct allseer_priv_scratch *s;
	allseer_cgroup_id_t cgroup_id;
	allseer_syscall_key_t key;
	struct task_struct *task;
	struct allseer_event *e;

	cgroup_id = bpf_get_current_cgroup_id();
	if (!bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id))
		return 0;
	task = (struct task_struct *)bpf_get_current_task();
	if (!gains(BPF_CORE_READ(task, cred), new))
		return 0;
	key = bpf_get_current_pid_tgid();
	s = bpf_map_lookup_elem(&priv_scratch, &key);
	if (s && s->task_start_time == BPF_CORE_READ(task, start_boottime))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_ringbuf_drop(cgroup_id);
		return 0;
	}
	begin_record(e, ALLSEER_EVT_PRIV_CHANGE, cgroup_id);
	e->flags = 0;
	ALLSEER_CLEAR_PAYLOAD(e);
	e->payload.priv.operation = ALLSEER_PRIV_OP_COMMIT;
	e->payload.priv.fields_present = capture_priv_state(task, &e->payload.priv.before) |
		capture_creds(task, new, &e->payload.priv.after) << ALLSEER_PRIV_AFTER_SHIFT;
	bpf_ringbuf_submit(e, allseer_submit_flags());
	return 0;
}

/* --- BTF anchor -------------------------------------------------------------
 *
 * Not read by anything in the kernel. It exists so that `struct allseer_event`
 * reaches the object's BTF, where the loader reads its size before it attaches
 * a probe.
 *
 * The file preamble above already explains why BTF alone would not carry it:
 * "BTF carries only types something references", and a local variable in one
 * program is not a reference BTF records. So without this declaration the
 * record type is absent from the compiled object, and telemetry's startup check
 * — the one internal/telemetry/abi describes as reading the object "through BTF
 * before it attaches anything", because that is "the only point at which a
 * mismatch costs nothing" — has nothing to compare against and must refuse to
 * start.
 *
 * A pointer rather than an instance: it costs 8 bytes of .bss instead of 856,
 * and BTF describes the pointee either way. libbpf turns that .bss into a small
 * internal map alongside the two declared here, which is expected rather than a
 * third map of ALLSEER's own.
 *
 * This is half of the TODO in allseer_event.h, which asks for the ABI version
 * to be exposed the same way. The size is the half a struct declaration can
 * give for free; the version needed a read-only global carrying a value, and
 * `allseer_abi_version` above is now that global. The two are complementary and
 * neither subsumes the other: this anchor catches a layout that changed size,
 * and the version catches one that kept its size and changed meaning. */
struct allseer_event *_allseer_record_btf_anchor;

/* --- Open items -------------------------------------------------------------
 *
 * Architecture: one object, and no split is scheduled. The mandatory milestone
 * that used to sit here - split this object into independently loadable
 * telemetry modules after M5 - was reversed on 2026-09-11 and is now an
 * evidence-triggered contingency. The decision, the mechanism that replaces it
 * (family-granular reactive autoload degradation, planned for M6/M7), the M7
 * fail-closed requirement and the two triggers that would reopen it are
 * recorded once, in internal/telemetry/telemetry.go. This pointer stays because
 * this file is the one a split would change most.
 *
 * The capability compatibility macro above used to be cited here as the first
 * accumulated workaround forcing that split. It is better read as what it is: a
 * CO-RE flavor absorbing a field-shape change, which is the mechanism working
 * rather than failing. Two divergences were named in advance as the kind that
 * would force the split - the 6.3 kernel_cap_t change and BPF LSM
 * unavailability - and neither did.
 *
 * TODO(bpf): carry a task's exit status. proc_exit writes ret = 0 because the
 * header defines `ret` as "syscall return; negative is -errno" and a process
 * exit is not a syscall return: task->exit_code is an encoded wait status, and
 * writing it into that field would make exit(1) decode as ReturnCode 256 with
 * Succeeded true. Whether a governed agent's build failed is a governance fact
 * worth having, so this wants a field of its own — a __s32 exit_status, or an
 * exit payload member — which is a record-layout change and so belongs with the
 * other open ABI edits rather than inside a probe issue.
 *
 * TODO(bpf): use `group_dead` to decide when a process has exited. proc_exit
 * emits on the thread group leader, which is one record per process and the
 * right identity, but fires early in the one case where the leader exits and
 * its siblings keep running. The tracepoint context carries `group_dead`, true
 * only on the last thread of the group, which answers the question exactly.
 * Reading it needs a bpf_core_field_exists guard and a fallback for kernels
 * whose context predates the field — and the fallback is the comparison already
 * written — so it is a portability decision with a measurable cost, not a
 * one-line fix.
 */
