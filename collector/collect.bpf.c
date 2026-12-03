// SPDX-License-Identifier: GPL-2.0
/* collect.bpf.c: kernel side of the AgentProctor eBPF collector.
 *
 * Three syscalls feed one ring buffer:
 *   execve  -> the filename and the first AP_MAX_ARGS argv strings (what the agent ran).
 *              Arguments longer than one slot continue in ap_chunk records.
 *   connect -> the path of AF_UNIX sockets (e.g. the Docker socket)
 *   mount   -> the device, the target directory, and the flags
 * Each syscall is split in two. The sys_enter probe reads the user-space arguments (they
 * are only valid then) and parks them in the `inflight` map, keyed by thread. The sys_exit
 * probe picks them up, adds the return value and the parent pid, and emits one record. So
 * a record is written after the call, and it says whether the call worked.
 * An optional cgroup id (set from user space) limits events to one container. A process
 * is also watched when its parent is (the `procs` map, kept by the sched_process_fork and
 * sched_process_exit tracepoints) or when its cgroup is in `sibling_cgroups` (containers
 * that user space linked to the agent, e.g. ones created through the Docker socket).
 * Watched processes report fork and exit records, and every record carries lineage_root.
 * Three BPF-LSM hooks (bprm_check_security, socket_connect, sb_mount) can deny a call with
 * -EPERM before it runs. They act only on cgroups listed in `block_rules`, which collect.c
 * fills in under --enforce. A hook that denies a call marks that call's inflight entry, so
 * the record written at syscall exit carries blocked=1.
 * collect.c turns the records into JSON lines.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "collect.h"

char LICENSE[] SEC("license") = "GPL";

/* make BPF_DEBUG=1 prints execve entry and exit-miss lines to
 * /sys/kernel/tracing/trace_pipe, to find out why events lose their entry state. */
#ifdef AP_DEBUG
#define dbg(...) bpf_printk(__VA_ARGS__)
#else
#define dbg(...) do { } while (0)
#endif

#define AF_UNIX_FAMILY 1
#define PREFIX_CHECK 16   /* bytes compared to confirm a re-read argument is the same string */

/* An event being built between sys_enter and sys_exit. */
struct inflight {
    struct ap_event ev;
    __u64 argp[AP_MAX_ARGS];   /* execve: user address of each argv string */
    __u32 fail;                /* execve: bit i set = argv[i] could not be read at entry */
    __u32 pad;
};

/* 0 (or no entry) = every cgroup; otherwise only this cgroup id. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} target_cgroup SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

/* cgroup id -> expiry (ktime ns, 0 = never): containers that user space linked to the
 * agent. collect.c can pin this map so another process can add entries at runtime. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, __u64);
} sibling_cgroups SEC(".maps");

/* tgid -> ancestry of every watched process. LRU, so a missed exit cannot fill it. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct ap_proc);
} procs SEC(".maps");

/* [0] != 0: also report connects to the standard Docker socket paths from processes that are
 * not watched (lineage_root 0), so user space can tell who else talks to the daemon. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} docker_clients SEC(".maps");

static __always_inline __u64 target_id(void)
{
    __u32 key = 0;
    __u64 *target = bpf_map_lookup_elem(&target_cgroup, &key);

    return target ? *target : 0;
}

/* The cgroup is the target container, or a sibling container that has not expired. */
static __always_inline int in_watched_cgroup(__u64 cgid)
{
    __u64 *expires;

    if (cgid == target_id())
        return 1;
    expires = bpf_map_lookup_elem(&sibling_cgroups, &cgid);
    return expires && (*expires == 0 || bpf_ktime_get_ns() < *expires);
}

/* Is the process (tgid, in cgroup cgid) watched? On a hit, *root is the tgid of the
 * watched process it descends from (itself if it has no recorded ancestry). With no target
 * cgroup every process is wanted and nothing is tracked, so *root is 0. */
static __always_inline int watched_root(__u64 cgid, __u32 tgid, __u32 *root)
{
    struct ap_proc *p;

    *root = 0;
    if (!target_id())
        return 1;
    p = bpf_map_lookup_elem(&procs, &tgid);
    if (p) {
        *root = p->root;
        return 1;
    }
    if (in_watched_cgroup(cgid)) {
        *root = tgid;
        return 1;
    }
    return 0;
}

static __always_inline int wanted(__u64 cgid)
{
    __u32 root;

    return watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root);
}

/* cgroup id -> AP_RULE_* bits the LSM hooks deny for tasks in that cgroup. Empty unless
 * collect.c runs with --enforce, so by default nothing is blocked. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, __u32);
} block_rules SEC(".maps");

/* Entry-time state per thread. LRU, so a thread that dies inside the syscall cannot fill it. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct inflight);
} inflight SEC(".maps");

/* An all-zero `struct inflight`, copied into the hash map to start a new entry (too big for the stack). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct inflight);
} blank SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, char[AP_ARG_LEN]);
} scratch SEC(".maps");

/* Events lost, by enum ap_drop. Per CPU, so counting needs no atomics; collect.c sums them. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, AP_NDROP);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

static __always_inline void count_drop(__u32 why)
{
    __u64 *n = bpf_map_lookup_elem(&drops, &why);

    if (n)
        (*n)++;
}

/* sys_exit saw no entry state. That is only a lost event if sys_enter would have
 * recorded the call, i.e. the cgroup is wanted. */
static __always_inline void count_missing_state(void)
{
    if (wanted(bpf_get_current_cgroup_id()))
        count_drop(AP_DROP_NO_STATE);
}

/* The map key is the thread (pid_tgid). A successful execve from a non-leader thread
 * makes it the leader (its tid becomes the tgid), so execve is keyed by tgid instead. */
static __always_inline __u64 thread_key(void)
{
    return bpf_get_current_pid_tgid();
}

static __always_inline __u64 exec_key(void)
{
    __u64 tgid = bpf_get_current_pid_tgid() >> 32;

    return tgid << 32 | tgid;
}

static __always_inline __u32 parent_tgid(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    return BPF_CORE_READ(task, real_parent, tgid);
}

static __always_inline struct inflight *begin(__u64 key, __u32 kind, __u64 cgid, __u32 root)
{
    __u32 zero = 0;
    struct inflight *blank_entry = bpf_map_lookup_elem(&blank, &zero);
    struct inflight *f;

    if (!blank_entry || bpf_map_update_elem(&inflight, &key, blank_entry, BPF_ANY)) {
        count_drop(AP_DROP_ENTRY);
        return NULL;
    }
    f = bpf_map_lookup_elem(&inflight, &key);
    if (!f) {
        count_drop(AP_DROP_ENTRY);
        return NULL;
    }
    f->ev.kind = kind;
    f->ev.pid = bpf_get_current_pid_tgid() >> 32;
    f->ev.ts = bpf_ktime_get_ns();
    f->ev.cgroup = cgid;
    f->ev.lineage_root = root;
    bpf_get_current_comm(f->ev.comm, sizeof(f->ev.comm));
    return f;
}

static __always_inline void send_event(struct inflight *f, long ret)
{
    __u32 n;

    f->ev.ret = ret;
    f->ev.ppid = parent_tgid();
    n = f->ev.argc;
    if (n > AP_MAX_ARGS)
        n = AP_MAX_ARGS;
    /* send only the argv slots in use; connect and mount carry none */
    if (bpf_ringbuf_output(&events, &f->ev,
                           __builtin_offsetof(struct ap_event, argv) + n * AP_ARG_LEN, 0))
        count_drop(AP_DROP_RINGBUF);
}

/* Bytes (NUL included) that the argument at user address p occupies, found by reading it
 * in slot-sized steps. 0 if it is unreadable or longer than AP_MAX_CHUNKS slots. */
static __noinline __u64 arg_span(__u64 p, char *buf)
{
    for (__u32 k = 1; k < AP_MAX_CHUNKS; k++) {
        long len = bpf_probe_read_user_str(buf, AP_ARG_LEN, (void *)(p + k * AP_CHUNK_STEP));

        if (len <= 0)
            return 0;
        if (len < AP_ARG_LEN)
            return k * AP_CHUNK_STEP + len;
    }
    return 0;
}

/* Re-read the arguments of an execve that succeeded, from the new image's argument area
 * (arguments are stored there back to back, NUL separated). The old argv pointers are gone
 * by now, and entry-time reads that faulted left empty strings. A string that does not
 * match what entry saw means the argument area is not the original argv (a #! script gets
 * a rewritten one); then the entry data is kept as is. */
static __noinline void reread_args(struct inflight *f)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 p = BPF_CORE_READ(task, mm, arg_start);
    __u64 end = BPF_CORE_READ(task, mm, arg_end);
    __u32 key = 0, cont = 0;
    char *buf = bpf_map_lookup_elem(&scratch, &key);

    if (!buf)
        return;
#pragma unroll
    for (int i = 0; i < AP_MAX_ARGS; i++) {
        long len;
        __u64 used;

        if (i >= f->ev.argc)
            break;
        if (p >= end)
            goto fail;
        len = bpf_probe_read_user_str(buf, AP_ARG_LEN, (void *)p);
        if (len <= 0)
            goto fail;
        if (!(f->fail & (1u << i))) {
            /* compare up to the NUL only; scratch holds leftovers after it */
            for (int b = 0; b < PREFIX_CHECK; b++) {
                if (buf[b] != f->ev.argv[i][b])
                    goto fail;
                if (!buf[b])
                    break;
            }
        } else {
            bpf_probe_read_kernel(f->ev.argv[i], AP_ARG_LEN, buf);
        }
        f->argp[i] = p;
        used = len;
        if (len == AP_ARG_LEN) {   /* continues in chunk records */
            cont |= 1u << i;
            used = arg_span(p, buf);
            if (!used) {           /* cannot tell where the next argument starts */
                f->ev.truncated = 1;
                break;
            }
        }
        p += used;
    }
    f->ev.cont = cont;
    return;
fail:
    f->ev.cont = 0;
    f->ev.truncated = 1;
}

/* The rest of every argument that did not fit in its first slot. Each chunk is a
 * separate record, reserved and submitted in order, so the consumer sees them in order. */
static __always_inline void emit_chunks(const struct inflight *f, long ret, __u32 ppid)
{
    for (int i = 0; i < AP_MAX_ARGS; i++) {
        __u64 p = f->argp[i];

        if (!(f->ev.cont & (1u << i)) || !p)
            continue;
        for (__u32 k = 1; k < AP_MAX_CHUNKS; k++) {
            struct ap_chunk *c = bpf_ringbuf_reserve(&events, sizeof(*c), 0);
            long len;
            int last;

            if (!c) {
                count_drop(AP_DROP_RINGBUF);
                return;
            }
            len = bpf_probe_read_user_str(c->data, sizeof(c->data), (void *)(p + k * AP_CHUNK_STEP));
            last = len < (long)sizeof(c->data);   /* a short slot ends the argument */
            c->kind = AP_EV_ARG_CHUNK;
            c->pid = f->ev.pid;
            c->exec_ts = f->ev.ts;
            c->cgroup = f->ev.cgroup;
            c->lineage_root = f->ev.lineage_root;
            c->ret = ret;
            c->ppid = ppid;
            c->arg = i;
            c->chunk = k;
            c->last = last;
            c->len = len > 1 ? len - 1 : 0;
            bpf_ringbuf_submit(c, 0);
            if (last)
                break;
        }
    }
}

static __noinline int handle_execve(unsigned long arg0, unsigned long arg1)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    struct inflight *f;
    const char *const *argv;
    __u32 n = 0, cont = 0, fail = 0, root;

    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root))
        return 0;
    f = begin(exec_key(), AP_EV_EXECVE, cgid, root);
    dbg("ap enter execve pid_tgid=%llx state=%d", bpf_get_current_pid_tgid(), f != NULL);
    if (!f)
        return 0;
    bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const void *)arg0);

    argv = (const char *const *)arg1;
#pragma unroll
    for (int i = 0; i < AP_MAX_ARGS; i++) {
        const char *p = NULL;
        long len;

        if (bpf_probe_read_user(&p, sizeof(p), &argv[i]) || !p)
            break;
        f->argp[i] = (__u64)p;
        len = bpf_probe_read_user_str(f->ev.argv[i], sizeof(f->ev.argv[i]), p);
        if (len <= 0)
            fail |= 1u << i;       /* unreadable now; execve exit tries again */
        else if (len == sizeof(f->ev.argv[i]))
            cont |= 1u << i;       /* the argument continues in chunk records */
        n++;
    }
    f->ev.argc = n;
    f->ev.cont = cont;
    f->fail = fail;
    if (n == AP_MAX_ARGS) {
        const char *more = NULL;

        if (!bpf_probe_read_user(&more, sizeof(more), &argv[AP_MAX_ARGS]) && more)
            f->ev.truncated = 1;  /* there are more arguments than we keep */
    }
    return 0;
}

/* Rebuilds the executable's path from its dentry chain (no mount crossing). Used after a
 * successful execve when the entry-time filename read came back empty because the
 * user page was not resident and this hook cannot fault it in. */
static __noinline void fill_exe_path(struct inflight *f)
{
    __u32 key = 0;
    char *buf = bpf_map_lookup_elem(&scratch, &key);
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    struct dentry *d = BPF_CORE_READ(t, mm, exe_file, f_path.dentry);
    __u32 pos = AP_PATH_LEN - 1;

    if (!buf || !d)
        return;
    buf[pos] = 0;
    for (int i = 0; i < 24; i++) {
        struct dentry *parent = BPF_CORE_READ(d, d_parent);
        const unsigned char *name = BPF_CORE_READ(d, d_name.name);
        __u32 len = BPF_CORE_READ(d, d_name.len);

        if (!parent || parent == d)
            break;
        len &= AP_PATH_LEN - 1;
        if (len + 1 > pos)
            break;
        pos -= len + 1;
        pos &= AP_PATH_LEN - 1;
        buf[pos] = '/';
        bpf_probe_read_kernel(buf + pos + 1, len, name);
        d = parent;
    }
    if (pos < AP_PATH_LEN - 1)
        bpf_probe_read_kernel_str(f->ev.path, sizeof(f->ev.path), buf + (pos & (AP_PATH_LEN - 1)));
}

static __noinline int handle_execve_exit(long ret)
{
    __u64 key = exec_key();
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    if (!f) {
        dbg("ap exit execve MISS pid_tgid=%llx ret=%ld", bpf_get_current_pid_tgid(), ret);
        count_missing_state();
        return 0;
    }
    dbg("ap exit execve ok pid_tgid=%llx ret=%ld", bpf_get_current_pid_tgid(), ret);
    /* After a successful execve the old argv memory is gone; read from the new image. */
    if (ret == 0 && !f->ev.path[0])
        fill_exe_path(f);
    if (ret == 0 && (f->fail || f->ev.cont))
        reread_args(f);
    send_event(f, ret);
    if (f->ev.cont)
        emit_chunks(f, ret, f->ev.ppid);
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}

/* sun_path is /var/run/docker.sock or /run/docker.sock */
static __always_inline int is_std_docker_sock(const char *user_path)
{
    char p[24] = {};
    int var_run = 1, run = 1;

    if (bpf_probe_read_user_str(p, sizeof(p), user_path) <= 0)
        return 0;
    for (int i = 0; i < 21; i++)
        if (p[i] != "/var/run/docker.sock"[i])
            var_run = 0;
    for (int i = 0; i < 17; i++)
        if (p[i] != "/run/docker.sock"[i])
            run = 0;
    return var_run || run;
}

static __noinline int handle_connect(unsigned long arg1)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    const void *uaddr = (const void *)arg1;
    __u16 family = 0;
    struct inflight *f;
    __u32 root, key = 0, *clients;
    int foreign = 0;

    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root)) {
        clients = bpf_map_lookup_elem(&docker_clients, &key);
        if (!clients || !*clients)
            return 0;
        foreign = 1;
        root = 0;
    }
    if (bpf_probe_read_user(&family, sizeof(family), uaddr) || family != AF_UNIX_FAMILY)
        return 0;
    if (foreign && !is_std_docker_sock((const char *)uaddr + 2))
        return 0;
    f = begin(thread_key(), AP_EV_CONNECT, cgid, root);
    if (!f)
        return 0;
    /* sun_path follows the 2-byte sun_family */
    bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const char *)uaddr + 2);
    return 0;
}

static __noinline int handle_connect_exit(long ret)
{
    __u64 key = thread_key();
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    if (!f)   /* not counted: connects that are not AF_UNIX never had entry state */
        return 0;
    send_event(f, ret);
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}

static __noinline int handle_mount(unsigned long arg0, unsigned long arg1, unsigned long arg3)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    struct inflight *f;
    __u32 root;

    if (!watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root))
        return 0;
    f = begin(thread_key(), AP_EV_MOUNT, cgid, root);
    if (!f)
        return 0;
    bpf_probe_read_user_str(f->ev.path, sizeof(f->ev.path), (const void *)arg0);
    bpf_probe_read_user_str(f->ev.dest, sizeof(f->ev.dest), (const void *)arg1);
    f->ev.flags = arg3;
    return 0;
}

static __noinline int handle_mount_exit(long ret)
{
    __u64 key = thread_key();
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    if (!f) {
        count_missing_state();
        return 0;
    }
    send_event(f, ret);
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}

/* Raw tracepoints rather than syscalls:sys_enter_<name>. On recent kernels the per-syscall
 * perf tracepoints copy user strings (execve's filename) into per-CPU buffers before
 * running BPF, and entry events were lost on most CPUs. The raw hooks run on every
 * syscall, so the syscall number is matched here. */
#if defined(__TARGET_ARCH_arm64)
#define NR_EXECVE  221
#define NR_CONNECT 203
#define NR_MOUNT   40
#define REGS_SYSCALL_NR(regs) BPF_CORE_READ(regs, syscallno)
#elif defined(__TARGET_ARCH_x86)
#define NR_EXECVE  59
#define NR_CONNECT 42
#define NR_MOUNT   165
#define REGS_SYSCALL_NR(regs) BPF_CORE_READ(regs, orig_ax)
#else
#error "add the execve/connect/mount syscall numbers for this architecture"
#endif

SEC("raw_tp/sys_enter")
int on_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    long id = ctx->args[1];
    struct pt_regs *regs;

    if (id != NR_EXECVE && id != NR_CONNECT && id != NR_MOUNT)
        return 0;
    regs = (struct pt_regs *)ctx->args[0];
    if (id == NR_EXECVE)
        return handle_execve(PT_REGS_PARM1_CORE_SYSCALL(regs), PT_REGS_PARM2_CORE_SYSCALL(regs));
    if (id == NR_CONNECT)
        return handle_connect(PT_REGS_PARM2_CORE_SYSCALL(regs));
    return handle_mount(PT_REGS_PARM1_CORE_SYSCALL(regs), PT_REGS_PARM2_CORE_SYSCALL(regs),
                        PT_REGS_PARM4_CORE_SYSCALL(regs));
}

SEC("raw_tp/sys_exit")
int on_sys_exit(struct bpf_raw_tracepoint_args *ctx)
{
    struct pt_regs *regs = (struct pt_regs *)ctx->args[0];
    long ret = ctx->args[1];
    long id = REGS_SYSCALL_NR(regs);

    if (id == NR_EXECVE)
        return handle_execve_exit(ret);
    if (id == NR_CONNECT)
        return handle_connect_exit(ret);
    if (id == NR_MOUNT)
        return handle_mount_exit(ret);
    return 0;
}

/* ---- Process ancestry -----------------------------------------------------------------
 * sched_process_fork adds a child of a watched process to `procs`, sched_process_exit
 * removes it. Threads (same tgid as their parent) are ignored. Both also write a record. */

struct proc_ev {
    __u32 kind, pid, ppid, root, status;
    __u64 cgid;
};

static __noinline void emit_proc_event(const struct proc_ev *pe)
{
    struct ap_event *e = bpf_ringbuf_reserve(&events, __builtin_offsetof(struct ap_event, argv), 0);

    if (!e) {
        count_drop(AP_DROP_RINGBUF);
        return;
    }
    e->kind = pe->kind;
    e->pid = pe->pid;
    e->ts = bpf_ktime_get_ns();
    e->cgroup = pe->cgid;
    e->flags = 0;
    e->ret = pe->kind == AP_EV_EXIT ? (long long)((pe->status >> 8) & 0xff) : 0;
    e->ppid = pe->ppid;
    e->argc = 0;
    e->cont = 0;
    e->truncated = 0;
    e->blocked = 0;
    e->lineage_root = pe->root;
    e->exit_code = pe->status;
    e->path[0] = 0;
    e->dest[0] = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));   /* fork: the child inherits the parent's name */
    bpf_ringbuf_submit(e, 0);
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 ptgid = BPF_CORE_READ(parent, tgid);
    __u32 ctgid = BPF_CORE_READ(child, tgid);
    __u64 cgid = bpf_get_current_cgroup_id();   /* the forking task: the child starts in its cgroup */
    struct ap_proc info = {};
    struct proc_ev pe = {};
    __u32 root;

    if (ptgid == ctgid || !target_id() || !watched_root(cgid, ptgid, &root))
        return 0;
    info.ppid = ptgid;
    info.root = root;
    info.cgroup = cgid;
    info.start_ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&procs, &ctgid, &info, BPF_ANY);
    pe.kind = AP_EV_FORK;
    pe.pid = ctgid;
    pe.ppid = ptgid;
    pe.root = root;
    pe.cgid = cgid;
    emit_proc_event(&pe);
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *task, bool group_dead)
{
    __u32 tgid = BPF_CORE_READ(task, tgid);
    __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);
    __u32 status = BPF_CORE_READ(task, exit_code);
    __u64 cgid = bpf_get_current_cgroup_id();
    struct proc_ev pe = {};
    __u32 root;

    if (!group_dead || !target_id() || !watched_root(cgid, tgid, &root))
        return 0;
    pe.kind = AP_EV_EXIT;
    pe.pid = tgid;
    pe.ppid = ppid;
    pe.root = root;
    pe.status = status;
    pe.cgid = cgid;
    emit_proc_event(&pe);
    bpf_map_delete_elem(&procs, &tgid);
    return 0;
}

/* ---- BPF-LSM enforcement ------------------------------------------------------------
 * The raw tracepoints above only observe. These hooks run inside the kernel's permission
 * checks, so a denial lands before the call does anything. */

#define EPERM 1

/* Host daemons that a stale or mistaken ancestry entry must never get blocked. */
static __always_inline int is_host_daemon(const char *comm)
{
    return !__builtin_memcmp(comm, "dockerd", 7) || !__builtin_memcmp(comm, "containerd", 10) ||
           !__builtin_memcmp(comm, "systemd", 7);
}

/* The AP_RULE_* bits that apply to the calling task: the target container's rules, for
 * the target, its siblings, and every descendant of a watched process. A descendant that
 * lives outside the watched cgroups is exempt when it is one of the host daemons. */
static __always_inline __u32 rules_for_current(void)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    __u64 target = target_id();
    __u32 root;
    __u32 *rules;
    char comm[16];

    if (!target || !watched_root(cgid, bpf_get_current_pid_tgid() >> 32, &root))
        return 0;
    if (!in_watched_cgroup(cgid)) {
        bpf_get_current_comm(comm, sizeof(comm));
        if (is_host_daemon(comm))
            return 0;
    }
    rules = bpf_map_lookup_elem(&block_rules, &target);
    return rules ? *rules : 0;
}

/* Tag the call's inflight entry so the exit record says it was blocked. A call with no
 * entry (entry state lost, already counted as a drop) is still denied, just not tagged. */
static __always_inline void mark_blocked(__u64 key)
{
    struct inflight *f = bpf_map_lookup_elem(&inflight, &key);

    if (f)
        f->ev.blocked = 1;
}

/* True if the NUL-terminated string in buf (len bytes, NUL included, at most 256) ends with
 * name and that name is a whole path component. */
#define ENDS_WITH_COMPONENT(buf, len, lit) ({                                  \
    __u32 n_ = sizeof(lit) - 1, off_;                                          \
    int ok_ = 0;                                                               \
    if ((len) > n_ && (len) <= 256) {                                          \
        off_ = ((len) - 1 - n_) & 255;                                         \
        ok_ = off_ == 0 || (buf)[(off_ + 255) & 255] == '/';                     \
        for (__u32 i_ = 0; i_ < n_ && ok_; i_++)                               \
            if ((buf)[(off_ + i_) & 255] != (lit)[i_])                         \
                ok_ = 0;                                                       \
    }                                                                          \
    ok_;                                                                       \
})

SEC("lsm/socket_connect")
int BPF_PROG(ap_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen, int prev)
{
    char *buf;
    long len;
    __u32 key = 0;

    if (prev)
        return prev;
    if (!(rules_for_current() & AP_RULE_DOCKER_SOCK))
        return 0;
    if (BPF_CORE_READ(address, sa_family) != AF_UNIX_FAMILY || addrlen <= 2)
        return 0;
    buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf)
        return 0;
    len = bpf_probe_read_kernel_str(buf, 256, (const char *)address + 2);
    if (len <= 0 || !ENDS_WITH_COMPONENT(buf, (__u32)len, "docker.sock"))
        return 0;
    mark_blocked(thread_key());
    return -EPERM;
}

SEC("lsm/sb_mount")
int BPF_PROG(ap_sb_mount, const char *dev_name, const struct path *path, const char *type,
             unsigned long flags, void *data, int prev)
{
    if (prev)
        return prev;
    if (!(rules_for_current() & AP_RULE_MOUNT))
        return 0;
    mark_blocked(thread_key());
    return -EPERM;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(ap_bprm_check, struct linux_binprm *bprm, int prev)
{
    const char *name;
    char *buf;
    long len;
    __u32 key = 0;

    if (prev)
        return prev;
    if (!(rules_for_current() & AP_RULE_EXEC_NSENTER))
        return 0;
    name = BPF_CORE_READ(bprm, filename);
    buf = bpf_map_lookup_elem(&scratch, &key);
    if (!buf)
        return 0;
    len = bpf_probe_read_kernel_str(buf, 256, name);
    if (len <= 0 || !ENDS_WITH_COMPONENT(buf, (__u32)len, "nsenter"))
        return 0;
    mark_blocked(exec_key());
    return -EPERM;
}
