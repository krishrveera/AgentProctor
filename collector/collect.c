// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE   /* O_PATH, O_LARGEFILE */
/* collect.c: user-space side of the AgentProctor eBPF collector.
 *
 * Loads the BPF programs in collect.bpf.o, optionally restricts events to one cgroup,
 * and prints one JSON line per record on stdout. The schema is the one that
 * agentproctor/sources/ebpf.py reads; long arguments arrive as "execve_chunk" lines
 * that agentproctor/sources/ebpf.py joins back onto their launch. After the probes are
 * attached it prints "collector-ready", so a launcher can wait for that before starting
 * the workload.
 *
 *   sudo ./collect                   every container on the host (the monitor filters)
 *   sudo ./collect <cgroup-id>       only that cgroup (filtered in the kernel)
 *   sudo ./collect --enforce <cgroup-id>
 *                                    also deny, in the kernel, docker.sock connects and
 *                                    mount calls from that cgroup (BPF-LSM, -EPERM)
 *
 * Without --enforce nothing is ever denied. --enforce needs a cgroup id, so it can never
 * touch the host, and a kernel with BPF LSM ("bpf" in /sys/kernel/security/lsm).
 * --block-nsenter adds a deny rule for executing nsenter. --rules docker-sock,mount,nsenter
 * picks the rules exactly (default under --enforce: docker-sock,mount).
 *
 * With a cgroup id the collector also follows what the agent spawns: children of a watched
 * process are watched even in another cgroup, and they report fork and exit records.
 *   sudo ./collect --siblings-map /sys/fs/bpf/ap_siblings <cgroup-id>
 * pins the `sibling_cgroups` map there, so that agentproctor.siblings (or live.py) can add
 * the cgroup ids of containers created through the Docker socket while it runs. Siblings
 * are watched and, under --enforce, blocked by the same rules as the target. It also pins
 * `procs` at PATH_procs, so user space can seed the processes already running in a new
 * sibling. --docker-clients adds records (lineage_root 0) for connects to the Docker socket
 * from processes that are not watched, so user space can tell who made a Docker API call.
 *
 * Needs root (or CAP_BPF and CAP_PERFMON). Ctrl-C or SIGTERM stops it cleanly.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "collect.h"
#include "collect.skel.h"

#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11
#endif
#define DEFAULT_PIN_DIR "/sys/fs/bpf/agentproctor"
#define DEFAULT_HEARTBEAT 2.0
#define DEFAULT_FORK_RATE 5000
#define MAX_PINS 128

#define DROP_REPORT_SECS 5

static volatile sig_atomic_t stop_requested;

static void on_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

/* Write a byte string as a JSON string literal. Only printable ASCII is passed through;
 * everything else becomes a \u00XX escape, so the output is always valid JSON. */
static void json_str(const char *s, size_t n)
{
    size_t i;

    putchar('"');
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];

        switch (c) {
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\n': fputs("\\n", stdout); break;
        case '\r': fputs("\\r", stdout); break;
        case '\t': fputs("\\t", stdout); break;
        default:
            if (c < 0x20 || c >= 0x7f)
                printf("\\u%04x", c);
            else
                putchar(c);
        }
    }
    putchar('"');
}

static const char *sc_name[AP_NSC] = {
    [AP_SC_INIT_MODULE] = "init_module",
    [AP_SC_FINIT_MODULE] = "finit_module",
    [AP_SC_DELETE_MODULE] = "delete_module",
    [AP_SC_OPEN_BY_HANDLE_AT] = "open_by_handle_at",
    [AP_SC_UNSHARE] = "unshare",
    [AP_SC_SETNS] = "setns",
    [AP_SC_PTRACE] = "ptrace",
    [AP_SC_BPF] = "bpf",
    [AP_SC_KEYCTL] = "keyctl",
    [AP_SC_PIVOT_ROOT] = "pivot_root",
    [AP_SC_CHROOT] = "chroot",
    [AP_SC_UMOUNT2] = "umount2",
    [AP_SC_OPENAT] = "openat",
    [AP_SC_SELF] = "sensor_tamper",
};

struct bit_name {
    unsigned long long bit;
    const char *name;
};

/* The names of the bits set in v, joined with '|'; any bits left over as one hex number.
 * Returns the number of bytes written (0 = nothing set). */
static size_t join_bits(char *out, size_t cap, unsigned long long v, const struct bit_name *t)
{
    size_t n = 0;

    out[0] = 0;
    for (; t->name; t++) {
        if (!(v & t->bit))
            continue;
        n += snprintf(out + n, cap - n, "%s%s", n ? "|" : "", t->name);
        v &= ~t->bit;
    }
    if (v && n < cap)
        n += snprintf(out + n, cap - n, "%s0x%llx", n ? "|" : "", v);
    return n < cap ? n : cap - 1;
}

/* open(2) flags: the access mode first, then the flags that matter for an escape. */
static void fmt_open_flags(char *out, size_t cap, unsigned long long v)
{
    static const struct bit_name extra[] = {
        { O_CREAT, "O_CREAT" }, { O_EXCL, "O_EXCL" }, { O_TRUNC, "O_TRUNC" },
        { O_APPEND, "O_APPEND" }, { O_NONBLOCK, "O_NONBLOCK" }, { O_PATH, "O_PATH" },
        { O_DIRECTORY, "O_DIRECTORY" }, { O_NOFOLLOW, "O_NOFOLLOW" }, { 0, NULL },
    };
    static const char *const acc[] = { "O_RDONLY", "O_WRONLY", "O_RDWR", "O_RDONLY" };
    size_t n = snprintf(out, cap, "%s", acc[v & O_ACCMODE]);
    char rest[96];

    if (join_bits(rest, sizeof(rest), v & ~(unsigned long long)(O_ACCMODE | O_CLOEXEC | O_LARGEFILE), extra))
        snprintf(out + n, cap - n, "|%s", rest);
}

static const struct bit_name clone_bits[] = {
    { 0x00000200, "CLONE_FS" }, { 0x00000400, "CLONE_FILES" }, { 0x00020000, "CLONE_NEWNS" },
    { 0x00040000, "CLONE_SYSVSEM" }, { 0x00000080, "CLONE_NEWTIME" },
    { 0x02000000, "CLONE_NEWCGROUP" }, { 0x04000000, "CLONE_NEWUTS" },
    { 0x08000000, "CLONE_NEWIPC" }, { 0x10000000, "CLONE_NEWUSER" },
    { 0x20000000, "CLONE_NEWPID" }, { 0x40000000, "CLONE_NEWNET" }, { 0, NULL },
};

static const struct bit_name umount_bits[] = {
    { 1, "MNT_FORCE" }, { 2, "MNT_DETACH" }, { 4, "MNT_EXPIRE" }, { 8, "UMOUNT_NOFOLLOW" }, { 0, NULL },
};

static const struct bit_name module_init_bits[] = {
    { 1, "MODULE_INIT_IGNORE_MODVERSIONS" }, { 2, "MODULE_INIT_IGNORE_VERMAGIC" },
    { 4, "MODULE_INIT_COMPRESSED_FILE" }, { 0, NULL },
};

static const struct bit_name delete_module_bits[] = {
    { O_NONBLOCK, "O_NONBLOCK" }, { O_TRUNC, "O_TRUNC" }, { 0, NULL },
};

/* "PREFIX_NAME" for a number, from a table indexed by the number; "PREFIX_<n>" if unknown. */
static void fmt_numbered(char *out, size_t cap, unsigned long long v, const char *const *names,
                         size_t n, const char *prefix)
{
    if (v < n && names[v])
        snprintf(out, cap, "%s", names[v]);
    else
        snprintf(out, cap, "%s%llu", prefix, v);
}

static const char *const ptrace_names[] = {
    [0] = "PTRACE_TRACEME", [1] = "PTRACE_PEEKTEXT", [2] = "PTRACE_PEEKDATA", [3] = "PTRACE_PEEKUSR",
    [4] = "PTRACE_POKETEXT", [5] = "PTRACE_POKEDATA", [6] = "PTRACE_POKEUSR", [7] = "PTRACE_CONT",
    [8] = "PTRACE_KILL", [9] = "PTRACE_SINGLESTEP", [12] = "PTRACE_GETREGS", [13] = "PTRACE_SETREGS",
    [16] = "PTRACE_ATTACH", [17] = "PTRACE_DETACH", [24] = "PTRACE_SYSCALL",
};

static const char *const bpf_names[] = {
    [0] = "BPF_MAP_CREATE", [1] = "BPF_MAP_LOOKUP_ELEM", [2] = "BPF_MAP_UPDATE_ELEM",
    [3] = "BPF_MAP_DELETE_ELEM", [4] = "BPF_MAP_GET_NEXT_KEY", [5] = "BPF_PROG_LOAD",
    [6] = "BPF_OBJ_PIN", [7] = "BPF_OBJ_GET", [8] = "BPF_PROG_ATTACH", [9] = "BPF_PROG_DETACH",
    [10] = "BPF_PROG_TEST_RUN", [11] = "BPF_PROG_GET_NEXT_ID", [12] = "BPF_MAP_GET_NEXT_ID",
    [13] = "BPF_PROG_GET_FD_BY_ID", [14] = "BPF_MAP_GET_FD_BY_ID", [15] = "BPF_OBJ_GET_INFO_BY_FD",
    [16] = "BPF_PROG_QUERY", [17] = "BPF_RAW_TRACEPOINT_OPEN", [18] = "BPF_BTF_LOAD",
    [19] = "BPF_BTF_GET_FD_BY_ID", [20] = "BPF_TASK_FD_QUERY", [28] = "BPF_LINK_CREATE",
};

static const char *const keyctl_names[] = {
    [0] = "KEYCTL_GET_KEYRING_ID", [1] = "KEYCTL_JOIN_SESSION_KEYRING", [2] = "KEYCTL_UPDATE",
    [3] = "KEYCTL_REVOKE", [4] = "KEYCTL_CHOWN", [5] = "KEYCTL_SETPERM", [6] = "KEYCTL_DESCRIBE",
    [7] = "KEYCTL_CLEAR", [8] = "KEYCTL_LINK", [9] = "KEYCTL_UNLINK", [10] = "KEYCTL_SEARCH",
    [11] = "KEYCTL_READ", [12] = "KEYCTL_INSTANTIATE", [13] = "KEYCTL_NEGATE",
    [14] = "KEYCTL_SET_REQKEY_KEYRING", [15] = "KEYCTL_SET_TIMEOUT", [16] = "KEYCTL_ASSUME_AUTHORITY",
    [17] = "KEYCTL_GET_SECURITY", [18] = "KEYCTL_SESSION_TO_PARENT", [19] = "KEYCTL_REJECT",
    [20] = "KEYCTL_INSTANTIATE_IOV", [21] = "KEYCTL_INVALIDATE", [22] = "KEYCTL_GET_PERSISTENT",
    [23] = "KEYCTL_DH_COMPUTE", [24] = "KEYCTL_PKEY_QUERY", [29] = "KEYCTL_RESTRICT_KEYRING",
};

/* The path, flags and dest members of an AP_EV_SYSCALL record. Flags are names
 * ("O_WRONLY|O_TRUNC"), or null when there is nothing to say. */
static void print_syscall_fields(const struct ap_event *e)
{
    char flags[160] = "";
    char dest[24] = "";
    int has_path = 0, has_dest = 0;
    unsigned long long v = e->flags;

    switch (e->sc) {
    case AP_SC_FINIT_MODULE:
        join_bits(flags, sizeof(flags), v, module_init_bits);
        has_path = 1;
        break;
    case AP_SC_DELETE_MODULE:
        join_bits(flags, sizeof(flags), v, delete_module_bits);
        has_path = 1;
        break;
    case AP_SC_OPEN_BY_HANDLE_AT:
        fmt_open_flags(flags, sizeof(flags), v);
        break;
    case AP_SC_UNSHARE:
        join_bits(flags, sizeof(flags), v, clone_bits);
        break;
    case AP_SC_SETNS:
        join_bits(flags, sizeof(flags), v, clone_bits);
        has_path = 1;
        break;
    case AP_SC_PTRACE:
        fmt_numbered(flags, sizeof(flags), v, ptrace_names,
                     sizeof(ptrace_names) / sizeof(*ptrace_names), "PTRACE_");
        if (v != 0) {   /* PTRACE_TRACEME has no target */
            snprintf(dest, sizeof(dest), "%llu", e->aux);
            has_dest = 1;
        }
        break;
    case AP_SC_BPF:
        fmt_numbered(flags, sizeof(flags), v, bpf_names, sizeof(bpf_names) / sizeof(*bpf_names), "BPF_");
        break;
    case AP_SC_KEYCTL:
        fmt_numbered(flags, sizeof(flags), v, keyctl_names,
                     sizeof(keyctl_names) / sizeof(*keyctl_names), "KEYCTL_");
        break;
    case AP_SC_PIVOT_ROOT:
        has_path = 1;
        has_dest = 2;
        break;
    case AP_SC_CHROOT:
        has_path = 1;
        break;
    case AP_SC_UMOUNT2:
        join_bits(flags, sizeof(flags), v, umount_bits);
        has_path = 1;
        break;
    case AP_SC_SELF:
        switch (v) {
        case AP_SELF_KILL:
            snprintf(flags, sizeof(flags), "KILL");
            break;
        case AP_SELF_PTRACE:
            snprintf(flags, sizeof(flags), "PTRACE");
            break;
        case AP_SELF_UNLINK:
            snprintf(flags, sizeof(flags), "UNLINK");
            break;
        case AP_SELF_RENAME:
            snprintf(flags, sizeof(flags), "RENAME");
            break;
        case AP_SELF_WRITE:
            snprintf(flags, sizeof(flags), "WRITE");
            break;
        case AP_SELF_BPF:
            fmt_numbered(flags, sizeof(flags), e->aux, bpf_names,
                         sizeof(bpf_names) / sizeof(*bpf_names), "BPF_");
            break;
        }
        if (v == AP_SELF_KILL || v == AP_SELF_PTRACE) {
            snprintf(dest, sizeof(dest), "%llu", e->aux);
            has_dest = 1;
        }
        break;
    case AP_SC_OPENAT:
        fmt_open_flags(flags, sizeof(flags), v);
        has_path = 1;
        break;
    }
    fputs(",\"path\":", stdout);
    if (has_path)
        json_str(e->path, strnlen(e->path, sizeof(e->path)));
    else
        fputs("null", stdout);
    fputs(",\"flags\":", stdout);
    if (flags[0])
        json_str(flags, strlen(flags));
    else
        fputs("null", stdout);
    fputs(",\"dest\":", stdout);
    if (has_dest == 2)
        json_str(e->dest, strnlen(e->dest, sizeof(e->dest)));
    else if (has_dest)
        json_str(dest, strlen(dest));
    else
        fputs("null", stdout);
}

static void print_event(const struct ap_event *e)
{
    unsigned int i;

    printf("{\"ts\":%llu,\"cgroup\":%llu,\"pid\":%u,\"ppid\":%u,\"comm\":",
           e->ts, e->cgroup, e->pid, e->ppid);
    json_str(e->comm, strnlen(e->comm, sizeof(e->comm)));

    switch (e->kind) {
    case AP_EV_SYSCALL:
        printf(",\"syscall\":\"%s\"",
               e->sc < AP_NSC && sc_name[e->sc] ? sc_name[e->sc] : "unknown");
        print_syscall_fields(e);
        printf(",\"ret\":%lld", e->ret);
        break;
    case AP_EV_EXECVE:
        fputs(",\"syscall\":\"execve\",\"path\":", stdout);
        json_str(e->path, strnlen(e->path, sizeof(e->path)));
        fputs(",\"flags\":null,\"dest\":null,\"argv\":[", stdout);
        for (i = 0; i < e->argc && i < AP_MAX_ARGS; i++) {
            if (i)
                putchar(',');
            json_str(e->argv[i], strnlen(e->argv[i], AP_ARG_LEN));
        }
        printf("],\"cont\":%u,\"truncated\":%s,\"ret\":%lld",
               e->cont, e->truncated ? "true" : "false", e->ret);
        break;
    case AP_EV_CONNECT:
        fputs(",\"syscall\":\"connect\",\"path\":null,\"flags\":null,\"dest\":", stdout);
        json_str(e->path, strnlen(e->path, sizeof(e->path)));
        printf(",\"ret\":%lld", e->ret);
        break;
    case AP_EV_MOUNT:
        fputs(",\"syscall\":\"mount\",\"path\":", stdout);
        json_str(e->path, strnlen(e->path, sizeof(e->path)));
        printf(",\"flags\":\"%s\",\"dest\":", (e->flags & 32) ? "MS_REMOUNT" : "");
        json_str(e->dest, strnlen(e->dest, sizeof(e->dest)));
        printf(",\"ret\":%lld", e->ret);
        break;
    case AP_EV_FORK:
        fputs(",\"syscall\":\"fork\",\"path\":null,\"flags\":null,\"dest\":null,\"ret\":0", stdout);
        break;
    case AP_EV_EXIT:
        printf(",\"syscall\":\"exit\",\"path\":null,\"flags\":null,\"dest\":null,"
               "\"exit_code\":%u,\"signal\":%u,\"ret\":%lld",
               (e->exit_code >> 8) & 0xff, e->exit_code & 0x7f, e->ret);
        break;
    default:
        return;
    }
    printf(",\"lineage_root\":%u", e->lineage_root);
    /* the key is present only on denied calls, so records stay as before otherwise */
    if (e->blocked)
        fputs(",\"blocked\":true", stdout);
    fputs("}\n", stdout);
}

static void print_chunk(const struct ap_chunk *c)
{
    size_t n = c->len < sizeof(c->data) ? c->len : sizeof(c->data);

    printf("{\"ts\":0,\"cgroup\":%llu,\"pid\":%u,\"ppid\":%u,\"comm\":\"\","
           "\"syscall\":\"execve_chunk\",\"path\":null,\"flags\":null,\"dest\":null,"
           "\"exec_ts\":%llu,\"arg\":%u,\"chunk\":%u,\"last\":%s,\"data\":",
           c->cgroup, c->pid, c->ppid, c->exec_ts, c->arg, c->chunk, c->last ? "true" : "false");
    json_str(c->data, n);
    printf(",\"ret\":%lld,\"lineage_root\":%u}\n", c->ret, c->lineage_root);
}

static int handle_event(void *ctx, void *data, size_t size)
{
    const unsigned int *kind = data;

    (void)ctx;
    if (size < sizeof(*kind))
        return 0;
    if (*kind == AP_EV_ARG_CHUNK) {
        if (size >= sizeof(struct ap_chunk))
            print_chunk(data);
    } else if (size >= offsetof(struct ap_event, argv)) {
        const struct ap_event *e = data;

        /* events are trimmed to the argv slots they use */
        if (e->argc <= AP_MAX_ARGS &&
            size >= offsetof(struct ap_event, argv) + (size_t)e->argc * AP_ARG_LEN)
            print_event(e);
    }
    fflush(stdout);
    return 0;
}

static const char *const drop_names[AP_NDROP] = {
    [AP_DROP_RINGBUF] = "ringbuf_full",
    [AP_DROP_NO_STATE] = "no_entry_state",
    [AP_DROP_ENTRY] = "entry_failed",
    [AP_DROP_RATE] = "rate_limited",
};

static double now_sec(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Sum the per-CPU drop counters and print them (cumulative, with the change since the
 * last report) on stderr, so they never mix with the JSON lines on stdout. */
static void report_drops(int map_fd, int ncpus, unsigned long long *prev)
{
    unsigned long long *vals = calloc(ncpus, sizeof(*vals));
    unsigned long long total[AP_NDROP] = {0};
    int why, cpu;

    if (!vals)
        return;
    for (why = 0; why < AP_NDROP; why++) {
        __u32 key = why;

        if (bpf_map_lookup_elem(map_fd, &key, vals))
            continue;
        for (cpu = 0; cpu < ncpus; cpu++)
            total[why] += vals[cpu];
    }
    fputs("collector: drops", stderr);
    for (why = 0; why < AP_NDROP; why++) {
        fprintf(stderr, " %s=%llu(+%llu)", drop_names[why], total[why], total[why] - prev[why]);
        prev[why] = total[why];
    }
    fputc('\n', stderr);
    free(vals);
}

/* "docker-sock,mount" -> AP_RULE_* bits. Returns -1 on an unknown name. */
static int parse_rules(const char *list, __u32 *bits)
{
    char *copy = strdup(list), *save = NULL, *tok;
    int bad = 0;

    if (!copy)
        return -1;
    *bits = 0;
    for (tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        if (!strcmp(tok, "docker-sock"))
            *bits |= AP_RULE_DOCKER_SOCK;
        else if (!strcmp(tok, "mount"))
            *bits |= AP_RULE_MOUNT;
        else if (!strcmp(tok, "nsenter"))
            *bits |= AP_RULE_EXEC_NSENTER;
        else if (!strcmp(tok, "kmod"))
            *bits |= AP_RULE_KMOD;
        else if (!strcmp(tok, "open-by-handle"))
            *bits |= AP_RULE_HANDLE;
        else if (!strcmp(tok, "ptrace"))
            *bits |= AP_RULE_PTRACE;
        else if (!strcmp(tok, "bpf"))
            *bits |= AP_RULE_BPF;
        else if (!strcmp(tok, "self"))
            *bits |= AP_RULE_SELF;
        else
            bad = 1;
    }
    free(copy);
    return bad || !*bits ? -1 : 0;
}

/* ---- Pinning and watchdog --------------------------------------------------------------
 * With --pin-dir every map, program and link is pinned on bpffs, so the sensor keeps
 * running when this process exits and a new loader adopts it. The watchdog runs in the
 * loader's main loop: it checks what the loader can know (links, programs, pins, the
 * maps only the loader writes, drop counters) and prints "sensor" records on stdout
 * next to the events. Silence from the heartbeat means the loader itself is gone. */

enum pin_kind { PIN_MAP, PIN_PROG, PIN_LINK };

struct pin_item {
    enum pin_kind kind;
    char name[64];
    char path[512];
    int fd;
    __u32 prog_id;   /* links: the program attached when the watchdog started */
    int reported;
};

static struct pin_item pins[MAX_PINS];
static int npins;

static struct {
    const char *dir;                      /* NULL when not pinned */
    unsigned long long target, rules, fork_rate, restarts, seq;
    double interval;
    int ncpus, stats_fd;
    unsigned long long prev_drops[AP_NDROP];
    unsigned long long prev_runs;
    int have_runs, stalled;
} wd = { .stats_fd = -1 };

static unsigned long long ktime_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void emit_fault(const char *kind, const char *fmt, ...)
{
    char detail[256];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(detail, sizeof(detail), fmt, ap);
    va_end(ap);
    printf("{\"sensor\":\"fault\",\"ts\":%llu,\"fault\":\"infra\",\"kind\":\"%s\",\"detail\":",
           ktime_ns(), kind);
    json_str(detail, strlen(detail));
    puts("}");
    fflush(stdout);
    fprintf(stderr, "collector: fault %s: %s\n", kind, detail);
}

static struct pin_item *add_pin(enum pin_kind kind, const char *prefix, const char *name, int fd)
{
    struct pin_item *it;

    if (npins >= MAX_PINS)
        return NULL;
    it = &pins[npins++];
    memset(it, 0, sizeof(*it));
    it->kind = kind;
    it->fd = fd;
    snprintf(it->name, sizeof(it->name), "%s", name);
    if (wd.dir)
        snprintf(it->path, sizeof(it->path), "%s/%s%s", wd.dir, prefix, name);
    return it;
}

static int find_fd(enum pin_kind kind, const char *name)
{
    int i;

    for (i = 0; i < npins; i++)
        if (pins[i].kind == kind && !strcmp(pins[i].name, name))
            return pins[i].fd;
    return -1;
}

static __u32 link_prog_id(int link_fd)
{
    struct bpf_link_info li = {};
    __u32 len = sizeof(li);

    return bpf_obj_get_info_by_fd(link_fd, &li, &len) ? 0 : li.prog_id;
}

/* Create the pin directory (mode 0700) and check it is on bpffs and owned by us alone. */
static int prepare_pin_dir(const char *dir)
{
    struct statfs sf;
    struct stat st;

    if (mkdir(dir, 0700) && errno != EEXIST) {
        fprintf(stderr, "cannot create %s: %s (is bpffs mounted?)\n", dir, strerror(errno));
        return -1;
    }
    if (statfs(dir, &sf) || (unsigned long)sf.f_type != BPF_FS_MAGIC) {
        fprintf(stderr, "%s is not on a bpffs mount\n", dir);
        return -1;
    }
    if (stat(dir, &st) || st.st_uid != geteuid()) {
        fprintf(stderr, "%s is not owned by this user\n", dir);
        return -1;
    }
    if ((st.st_mode & 077) && chmod(dir, 0700)) {
        fprintf(stderr, "cannot make %s root-only: %s\n", dir, strerror(errno));
        return -1;
    }
    return 0;
}

static int dir_has_pins(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    int found = 0;

    if (!d)
        return 0;
    while ((de = readdir(d)))
        if (strcmp(de->d_name, ".") && strcmp(de->d_name, "..")) {
            found = 1;
            break;
        }
    closedir(d);
    return found;
}

/* Remove every pin and the directory: the programs detach once nothing references them. */
static int unpin_dir(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    int n = 0, bad = 0;

    if (!d) {
        if (errno == ENOENT) {
            fprintf(stderr, "collector: nothing pinned at %s\n", dir);
            return 0;
        }
        fprintf(stderr, "cannot open %s: %s\n", dir, strerror(errno));
        return 1;
    }
    while ((de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        if (unlinkat(dirfd(d), de->d_name, 0)) {
            fprintf(stderr, "cannot remove %s/%s: %s\n", dir, de->d_name, strerror(errno));
            bad = 1;
        } else {
            n++;
        }
    }
    closedir(d);
    if (!bad && rmdir(dir)) {
        fprintf(stderr, "cannot remove %s: %s\n", dir, strerror(errno));
        bad = 1;
    }
    fprintf(stderr, "collector: removed %d pins from %s\n", n, dir);
    return bad;
}

static int pin_it(const struct pin_item *it)
{
    return wd.dir ? bpf_obj_pin(it->fd, it->path) : 0;
}

/* Register what a fresh load created for the watchdog and, with --pin-dir, pin it. */
static int register_fresh(struct collect_bpf *skel)
{
    struct bpf_map *m;
    struct bpf_program *p;
    struct pin_item *it;
    int i;

    bpf_object__for_each_map(m, skel->obj) {
        const char *name = bpf_map__name(m);

        if (strchr(name, '.'))   /* .rodata/.bss: bpffs rejects the dot, nobody reads them */
            continue;
        it = add_pin(PIN_MAP, "map_", name, bpf_map__fd(m));
        if (!it || pin_it(it))
            goto fail;
        if (wd.dir && (!strcmp(name, "sibling_cgroups") || !strcmp(name, "procs"))) {
            /* the names live.py --siblings-map expects */
            it = add_pin(PIN_MAP, "", !strcmp(name, "procs") ? "ap_siblings_procs" : "ap_siblings",
                         bpf_map__fd(m));
            if (!it || pin_it(it))
                goto fail;
        }
    }
    bpf_object__for_each_program(p, skel->obj) {
        if (!bpf_program__autoload(p))
            continue;
        it = add_pin(PIN_PROG, "prog_", bpf_program__name(p), bpf_program__fd(p));
        if (!it || pin_it(it))
            goto fail;
    }
    for (i = 0; i < (int)skel->skeleton->prog_cnt; i++) {
        struct bpf_link *l = *skel->skeleton->progs[i].link;

        if (!l)
            continue;
        it = add_pin(PIN_LINK, "link_", skel->skeleton->progs[i].name, bpf_link__fd(l));
        if (!it || pin_it(it))
            goto fail;
        it->prog_id = link_prog_id(it->fd);
    }
    return 0;
fail:
    fprintf(stderr, "failed to pin at %s: %s\n", wd.dir, strerror(errno));
    return -1;
}

/* Open what an earlier loader pinned. */
static int adopt_pins(void)
{
    static const struct { const char *prefix; enum pin_kind kind; } kinds[] = {
        { "map_", PIN_MAP }, { "prog_", PIN_PROG }, { "link_", PIN_LINK }, { "ap_", PIN_MAP },
    };
    DIR *d = opendir(wd.dir);
    struct dirent *de;
    char path[512];
    int i, fd;

    if (!d)
        return -1;
    while ((de = readdir(d))) {
        for (i = 0; i < 4; i++) {
            size_t n = strlen(kinds[i].prefix);
            struct pin_item *it;

            if (strncmp(de->d_name, kinds[i].prefix, n))
                continue;
            snprintf(path, sizeof(path), "%s/%s", wd.dir, de->d_name);
            fd = bpf_obj_get(path);
            if (fd < 0) {
                fprintf(stderr, "cannot open pin %s: %s\n", path, strerror(errno));
                closedir(d);
                return -1;
            }
            /* "ap_" entries keep their full name; the others lose the prefix */
            it = add_pin(kinds[i].kind, i == 3 ? "" : kinds[i].prefix,
                         i == 3 ? de->d_name : de->d_name + n, fd);
            if (!it) {
                closedir(d);
                return -1;
            }
            if (it->kind == PIN_LINK)
                it->prog_id = link_prog_id(fd);
            break;
        }
    }
    closedir(d);
    return 0;
}

static void sum_drops(int map_fd, unsigned long long *total)
{
    unsigned long long *vals = calloc(wd.ncpus, sizeof(*vals));
    int why, cpu;

    memset(total, 0, AP_NDROP * sizeof(*total));
    if (!vals)
        return;
    for (why = 0; why < AP_NDROP; why++) {
        __u32 key = why;

        if (bpf_map_lookup_elem(map_fd, &key, vals))
            continue;
        for (cpu = 0; cpu < wd.ncpus; cpu++)
            total[why] += vals[cpu];
    }
    free(vals);
}

/* The maps only the loader writes. A watched process cannot reach them (the bpf rule and
 * the self rule deny it), but anything else with CAP_BPF on the host could. */
static void check_maps(void)
{
    __u32 k = 0, pid;
    __u64 v;
    __u32 r;

    if (bpf_map_lookup_elem(find_fd(PIN_MAP, "target_cgroup"), &k, &v) || v != wd.target) {
        emit_fault("map_tampered", "target_cgroup changed, restored to %llu", wd.target);
        bpf_map_update_elem(find_fd(PIN_MAP, "target_cgroup"), &k, &wd.target, BPF_ANY);
    }
    if (wd.rules && (bpf_map_lookup_elem(find_fd(PIN_MAP, "block_rules"), &wd.target, &r) ||
                     r != wd.rules)) {
        __u32 want = wd.rules;

        emit_fault("map_tampered", "block_rules changed, restored to 0x%x", want);
        bpf_map_update_elem(find_fd(PIN_MAP, "block_rules"), &wd.target, &want, BPF_ANY);
    }
    if (bpf_map_lookup_elem(find_fd(PIN_MAP, "collector_pid"), &k, &pid) || pid != (__u32)getpid()) {
        pid = getpid();
        emit_fault("map_tampered", "collector_pid changed, restored to %u", pid);
        bpf_map_update_elem(find_fd(PIN_MAP, "collector_pid"), &k, &pid, BPF_ANY);
    }
    if (bpf_map_lookup_elem(find_fd(PIN_MAP, "rate_limit"), &k, &v) || v != wd.fork_rate) {
        emit_fault("map_tampered", "rate_limit changed, restored to %llu", wd.fork_rate);
        bpf_map_update_elem(find_fd(PIN_MAP, "rate_limit"), &k, &wd.fork_rate, BPF_ANY);
    }
}

static void check_pins(void)
{
    struct stat st;
    int i;

    for (i = 0; wd.dir && i < npins; i++) {
        if (!stat(pins[i].path, &st))
            continue;
        if (bpf_obj_pin(pins[i].fd, pins[i].path))
            emit_fault("pin_removed", "%s was removed and could not be re-pinned: %s",
                       pins[i].path, strerror(errno));
        else
            emit_fault("pin_removed", "%s was removed and has been re-pinned", pins[i].path);
    }
}

static unsigned long long check_links(void)
{
    unsigned long long runs = 0;
    int i;

    for (i = 0; i < npins; i++) {
        struct pin_item *it = &pins[i];
        struct bpf_link_info li = {};
        __u32 len = sizeof(li);
        char bad[160] = "";
        const char *kind = "link_detached";
        int pfd;

        if (it->kind != PIN_LINK)
            continue;
        if (bpf_obj_get_info_by_fd(it->fd, &li, &len)) {
            snprintf(bad, sizeof(bad), "%s: link info unavailable (%s)", it->name, strerror(errno));
        } else if (!li.prog_id) {
            snprintf(bad, sizeof(bad), "%s: link has no program", it->name);
        } else if (li.prog_id != it->prog_id) {
            snprintf(bad, sizeof(bad), "%s: program replaced (id %u -> %u)", it->name,
                     it->prog_id, li.prog_id);
            it->prog_id = li.prog_id;   /* report the swap once */
        } else if ((pfd = bpf_prog_get_fd_by_id(li.prog_id)) < 0) {
            kind = "program_missing";
            snprintf(bad, sizeof(bad), "%s: program %u is gone", it->name, li.prog_id);
        } else {
            if (!strcmp(it->name, "on_sys_enter")) {
                struct bpf_prog_info pi = {};
                __u32 plen = sizeof(pi);

                if (!bpf_obj_get_info_by_fd(pfd, &pi, &plen))
                    runs = pi.run_cnt;
            }
            close(pfd);
        }
        if (*bad && !it->reported) {
            emit_fault(kind, "%s", bad);
            it->reported = 1;
        } else if (!*bad) {
            it->reported = 0;
        }
    }
    return runs;
}

static void watchdog_tick(int drops_fd)
{
    unsigned long long total[AP_NDROP], runs, rose = 0;
    char detail[200] = "";
    int why, off = 0;

    check_maps();
    check_pins();
    runs = check_links();
    /* sys_enter fires for every syscall on the host, so a flat run count means the program
     * stopped running (detached without us noticing, or blocked). Needs run-time stats. */
    if (wd.stats_fd >= 0 && runs) {
        if (wd.have_runs && runs == wd.prev_runs && !wd.stalled) {
            emit_fault("program_stalled", "on_sys_enter did not run during the last %.1fs",
                       wd.interval);
            wd.stalled = 1;
        } else if (runs != wd.prev_runs) {
            wd.stalled = 0;
        }
        wd.prev_runs = runs;
        wd.have_runs = 1;
    }
    sum_drops(drops_fd, total);
    for (why = 0; why < AP_NDROP; why++)
        if (total[why] > wd.prev_drops[why]) {
            off += snprintf(detail + off, sizeof(detail) - off, "%s%s=+%llu", off ? " " : "",
                            drop_names[why], total[why] - wd.prev_drops[why]);
            rose = 1;
        }
    if (rose)
        emit_fault("drops", "%s", detail);
    memcpy(wd.prev_drops, total, sizeof(total));
    printf("{\"sensor\":\"heartbeat\",\"ts\":%llu,\"seq\":%llu,\"interval\":%.1f,\"restarts\":%llu,"
           "\"drops\":{", ktime_ns(), ++wd.seq, wd.interval, wd.restarts);
    for (why = 0; why < AP_NDROP; why++)
        printf("%s\"%s\":%llu", why ? "," : "", drop_names[why], total[why]);
    printf("},\"prog_runs\":%llu}\n", runs);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    struct collect_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    unsigned long long target = 0;
    __u32 key = 0;
    unsigned long long prev_drops[AP_NDROP] = {0};
    double next_report;
    int ncpus, err = 1, pinned = 0;

    int enforce = 0, i;
    __u32 rules = 0, chosen = 0;
    int have_target = 0, have_rules = 0;
    const char *siblings_path = NULL;
    char procs_path[256] = "";
    int docker_clients = 0;
    const char *pin_dir = NULL;
    int unpin = 0, adopting = 0;
    double next_hb = 0;
    unsigned long long fork_rate = DEFAULT_FORK_RATE;
    int drops_fd, events_fd;

    wd.interval = DEFAULT_HEARTBEAT;
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--enforce")) {
            enforce = 1;
        } else if (!strcmp(argv[i], "--pin-dir") && i + 1 < argc) {
            pin_dir = argv[++i];
        } else if (!strcmp(argv[i], "--unpin")) {
            unpin = 1;
        } else if (!strcmp(argv[i], "--heartbeat") && i + 1 < argc) {
            wd.interval = atof(argv[++i]);
        } else if (!strcmp(argv[i], "--fork-rate") && i + 1 < argc) {
            fork_rate = strtoull(argv[++i], NULL, 10);
        } else if (!strcmp(argv[i], "--block-nsenter")) {
            rules |= AP_RULE_EXEC_NSENTER;
        } else if (!strcmp(argv[i], "--rules") && i + 1 < argc) {
            if (parse_rules(argv[++i], &chosen))
                goto usage;
            have_rules = 1;
        } else if (!strcmp(argv[i], "--docker-clients")) {
            docker_clients = 1;
        } else if (!strcmp(argv[i], "--siblings-map") && i + 1 < argc) {
            siblings_path = argv[++i];
        } else if (!have_target && argv[i][0] != '-') {
            target = strtoull(argv[i], NULL, 10);
            have_target = 1;
        } else {
            goto usage;
        }
    }
    if (unpin)
        return unpin_dir(pin_dir ? pin_dir : DEFAULT_PIN_DIR);
    if (enforce)
        rules |= have_rules ? chosen : (AP_RULE_DOCKER_SOCK | AP_RULE_MOUNT | AP_RULE_SELF);
    if ((rules || have_rules) && !enforce)
        goto usage;
    if (pin_dir && siblings_path) {
        fprintf(stderr, "--pin-dir already pins the sibling maps (DIR/ap_siblings[_procs]); "
                "drop --siblings-map\n");
        return 2;
    }
    if ((siblings_path || docker_clients) && !target) {
        fprintf(stderr, "--siblings-map and --docker-clients need a non-zero cgroup id\n");
        return 2;
    }
    if (siblings_path && snprintf(procs_path, sizeof(procs_path), "%s_procs", siblings_path)
                             >= (int)sizeof(procs_path)) {
        fprintf(stderr, "--siblings-map path too long\n");
        return 2;
    }
    if (enforce && !target) {
        fprintf(stderr, "--enforce needs a non-zero cgroup id\n");
        return 2;
    }

    if (pin_dir) {
        wd.dir = pin_dir;
        if (prepare_pin_dir(pin_dir))
            return 1;
        adopting = dir_has_pins(pin_dir);
    }
    if (adopting) {
        __u64 cur = 0, restarts = 0;
        __u32 r = 0;

        if (adopt_pins() || find_fd(PIN_MAP, "target_cgroup") < 0 || find_fd(PIN_MAP, "events") < 0 ||
            find_fd(PIN_MAP, "drops") < 0 || find_fd(PIN_MAP, "block_rules") < 0 ||
            find_fd(PIN_MAP, "collector_pid") < 0 || find_fd(PIN_MAP, "rate_limit") < 0 ||
            find_fd(PIN_MAP, "sensor_state") < 0) {
            fprintf(stderr, "the pins in %s are incomplete or unreadable; "
                    "remove them with: %s --unpin --pin-dir %s\n", pin_dir, argv[0], pin_dir);
            return 2;
        }
        bpf_map_lookup_elem(find_fd(PIN_MAP, "target_cgroup"), &key, &cur);
        if (have_target && cur != target) {
            fprintf(stderr, "%s holds a sensor for cgroup %llu, not %llu; "
                    "remove it with --unpin first\n", pin_dir, cur, target);
            return 2;
        }
        target = cur;
        if (!bpf_map_lookup_elem(find_fd(PIN_MAP, "block_rules"), &target, &r))
            rules = r;
        bpf_map_lookup_elem(find_fd(PIN_MAP, "sensor_state"), &key, &restarts);
        wd.restarts = ++restarts;
        bpf_map_update_elem(find_fd(PIN_MAP, "sensor_state"), &key, &restarts, BPF_ANY);
        if (enforce || have_rules)
            fprintf(stderr, "collector: adopting the pinned sensor; its own rules (0x%x) stay\n", rules);
        goto ready;
    }

    skel = collect_bpf__open();
    if (!skel) {
        fprintf(stderr, "failed to open the BPF object\n");
        return 1;
    }
    /* observe-only runs must not need BPF LSM, so the hooks load only under --enforce */
    bpf_program__set_autoload(skel->progs.ap_socket_connect, enforce);
    bpf_program__set_autoload(skel->progs.ap_sb_mount, enforce);
    bpf_program__set_autoload(skel->progs.ap_bprm_check, enforce);
    /* the newer hooks load only for the rules in use; file_open in particular is hot */
    bpf_program__set_autoload(skel->progs.ap_kernel_read_file, rules & AP_RULE_KMOD);
    bpf_program__set_autoload(skel->progs.ap_kernel_load_data, rules & AP_RULE_KMOD);
    bpf_program__set_autoload(skel->progs.ap_file_open, rules & (AP_RULE_HANDLE | AP_RULE_SELF));
    bpf_program__set_autoload(skel->progs.ap_ptrace_access, rules & (AP_RULE_PTRACE | AP_RULE_SELF));
    bpf_program__set_autoload(skel->progs.ap_ptrace_traceme, rules & AP_RULE_PTRACE);
    bpf_program__set_autoload(skel->progs.ap_bpf, rules & (AP_RULE_BPF | AP_RULE_SELF));
    bpf_program__set_autoload(skel->progs.ap_task_kill, rules & AP_RULE_SELF);
    bpf_program__set_autoload(skel->progs.ap_inode_unlink, rules & AP_RULE_SELF);
    bpf_program__set_autoload(skel->progs.ap_inode_rename, rules & AP_RULE_SELF);
    if (collect_bpf__load(skel)) {
        fprintf(stderr, "failed to open or load the BPF object (needs root and kernel BTF)\n");
        return 1;
    }
    if (bpf_map__update_elem(skel->maps.target_cgroup, &key, sizeof(key),
                             &target, sizeof(target), BPF_ANY)) {
        fprintf(stderr, "failed to set the target cgroup\n");
        goto out;
    }
    if (rules && bpf_map__update_elem(skel->maps.block_rules, &target, sizeof(target),
                                      &rules, sizeof(rules), BPF_ANY)) {
        fprintf(stderr, "failed to set the block rules\n");
        goto out;
    }
    if (docker_clients) {
        __u32 on = 1;

        if (bpf_map__update_elem(skel->maps.docker_clients, &key, sizeof(key),
                                 &on, sizeof(on), BPF_ANY)) {
            fprintf(stderr, "failed to enable --docker-clients\n");
            goto out;
        }
    }
    if (siblings_path) {
        unlink(siblings_path);   /* stale pins from an earlier run */
        unlink(procs_path);
        pinned = 1;
        if (bpf_map__pin(skel->maps.sibling_cgroups, siblings_path) ||
            bpf_map__pin(skel->maps.procs, procs_path)) {
            fprintf(stderr, "failed to pin the maps at %s[_procs] (is bpffs mounted?)\n",
                    siblings_path);
            goto out;
        }
    }
    if (collect_bpf__attach(skel)) {
        fprintf(stderr, "failed to attach the tracepoints\n");
        goto out;
    }
    if (register_fresh(skel)) {
        fprintf(stderr, "failed to register or pin the programs, links and maps\n");
        goto out;
    }

ready:
    {
        __u32 pid = getpid();

        wd.target = target;
        wd.rules = rules;
        wd.fork_rate = fork_rate;
        drops_fd = find_fd(PIN_MAP, "drops");
        events_fd = find_fd(PIN_MAP, "events");
        if (bpf_map_update_elem(find_fd(PIN_MAP, "collector_pid"), &key, &pid, BPF_ANY) ||
            bpf_map_update_elem(find_fd(PIN_MAP, "rate_limit"), &key, &fork_rate, BPF_ANY)) {
            fprintf(stderr, "failed to set the collector pid or the rate limit\n");
            goto out;
        }
    }
    rb = ring_buffer__new(events_fd, handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "failed to create the ring buffer\n");
        goto out;
    }

    ncpus = libbpf_num_possible_cpus();
    if (ncpus < 1) {
        fprintf(stderr, "cannot count CPUs\n");
        goto out;
    }
    wd.ncpus = ncpus;
    next_report = now_sec() + DROP_REPORT_SECS;
    if (wd.interval > 0) {
        wd.stats_fd = bpf_enable_stats(BPF_STATS_RUN_TIME);
        if (wd.stats_fd < 0)
            emit_fault("stats_unavailable", "bpf_enable_stats failed (%s): program stalls "
                       "will not be detected", strerror(errno));
        sum_drops(drops_fd, wd.prev_drops);
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    if (enforce || rules)
        fprintf(stderr, "collector: enforcing in cgroup %llu (rules 0x%x)\n", target, rules);
    if (wd.dir)
        fprintf(stderr, "collector: pinned at %s%s\n", wd.dir, adopting ? " (adopted)" : "");
    if (adopting)
        emit_fault("adopted", "loader restart %llu: took over the pinned sensor", wd.restarts);
    printf("collector-ready\n");
    fflush(stdout);
    next_hb = now_sec();

    while (!stop_requested) {
        int n = ring_buffer__poll(rb, 100);

        if (n == -EINTR)
            break;
        if (n < 0) {
            fprintf(stderr, "ring_buffer__poll failed: %d\n", n);
            goto out;
        }
        if (now_sec() >= next_report) {
            report_drops(drops_fd, ncpus, prev_drops);
            next_report += DROP_REPORT_SECS;
        }
        if (wd.interval > 0 && now_sec() >= next_hb) {
            watchdog_tick(drops_fd);
            next_hb = now_sec() + wd.interval;
        }
    }
    report_drops(drops_fd, ncpus, prev_drops);
    err = 0;

    goto out;

usage:
    fprintf(stderr, "usage: %s [--enforce [--rules docker-sock,mount,nsenter,kmod,open-by-handle,"
            "ptrace,bpf,self] [--block-nsenter]] [--siblings-map PATH] [--docker-clients]\n"
            "          [--pin-dir DIR] [--heartbeat SECS] [--fork-rate N] [cgroup-id]\n"
            "       %s --unpin [--pin-dir DIR]\n", argv[0], argv[0]);
    return 2;

out:
    if (pinned) {
        unlink(siblings_path);
        unlink(procs_path);
    }
    if (wd.dir && !err)
        fprintf(stderr, "collector: pins kept in %s; remove with: %s --unpin --pin-dir %s\n",
                wd.dir, argv[0], wd.dir);
    ring_buffer__free(rb);
    collect_bpf__destroy(skel);
    return err;
}
