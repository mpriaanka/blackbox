// BlackBox eBPF program (BCC). Kept deliberately small so it is easy to audit.
//   * scheduler run-queue latency per task  (sched_wakeup -> sched_switch)
//   * block-layer bytes per issuing task    (block_rq_issue)
//   * OOM victim notification               (oom:mark_victim)
// Only counters are aggregated in-kernel; userspace drains + clears them once
// per tick, so overhead is a few hash updates per scheduler/IO event.
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct lat_t { u64 total_ns; u64 max_ns; u32 count; char comm[16]; };
struct io_t  { u64 rd; u64 wr; u32 ops; char comm[16]; };
struct oom_t { u32 pid; };

BPF_HASH(wake_ts, u32, u64, 16384);
BPF_HASH(lat, u32, struct lat_t, 8192);
BPF_HASH(io,  u32, struct io_t, 8192);
BPF_PERF_OUTPUT(oom_events);

static inline void queued(u32 pid) {
    u64 ts = bpf_ktime_get_ns();
    wake_ts.update(&pid, &ts);
}

TRACEPOINT_PROBE(sched, sched_wakeup)     { queued(args->pid); return 0; }
TRACEPOINT_PROBE(sched, sched_wakeup_new) { queued(args->pid); return 0; }

TRACEPOINT_PROBE(sched, sched_switch) {
    if (args->prev_state == TASK_RUNNING)   // preempted: back on the run queue
        queued(args->prev_pid);
    u32 pid = args->next_pid;
    if (pid == 0) return 0;
    u64 *tsp = wake_ts.lookup(&pid);
    if (!tsp) return 0;
    u64 delta = bpf_ktime_get_ns() - *tsp;
    wake_ts.delete(&pid);
    struct lat_t zero = {};
    struct lat_t *l = lat.lookup_or_try_init(&pid, &zero);
    if (!l) return 0;
    l->total_ns += delta;
    if (delta > l->max_ns) l->max_ns = delta;
    l->count += 1;
    bpf_probe_read_kernel(&l->comm, sizeof(l->comm), args->next_comm);
    return 0;
}

TRACEPOINT_PROBE(block, block_rq_issue) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct io_t zero = {};
    struct io_t *s = io.lookup_or_try_init(&pid, &zero);
    if (!s) return 0;
    char c = args->rwbs[0];
    if (c == 'W') s->wr += args->bytes;
    else if (c == 'R') s->rd += args->bytes;
    s->ops += 1;
    bpf_get_current_comm(&s->comm, sizeof(s->comm));
    return 0;
}

TRACEPOINT_PROBE(oom, mark_victim) {
    struct oom_t d = {};
    d.pid = args->pid;
    oom_events.perf_submit(args, &d, sizeof(d));
    return 0;
}
