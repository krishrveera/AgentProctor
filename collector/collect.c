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
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "collect.h"
#include "collect.skel.h"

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
        else
            bad = 1;
    }
    free(copy);
    return bad || !*bits ? -1 : 0;
}

int main(int argc, char **argv)
{
    struct collect_bpf *skel;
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

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--enforce")) {
            enforce = 1;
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
    if (enforce)
        rules |= have_rules ? chosen : (AP_RULE_DOCKER_SOCK | AP_RULE_MOUNT);
    if ((rules || have_rules) && !enforce)
        goto usage;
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
    bpf_program__set_autoload(skel->progs.ap_file_open, rules & AP_RULE_HANDLE);
    bpf_program__set_autoload(skel->progs.ap_ptrace_access, rules & AP_RULE_PTRACE);
    bpf_program__set_autoload(skel->progs.ap_ptrace_traceme, rules & AP_RULE_PTRACE);
    bpf_program__set_autoload(skel->progs.ap_bpf, rules & AP_RULE_BPF);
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
    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "failed to create the ring buffer\n");
        goto out;
    }

    ncpus = libbpf_num_possible_cpus();
    if (ncpus < 1) {
        fprintf(stderr, "cannot count CPUs\n");
        goto out;
    }
    next_report = now_sec() + DROP_REPORT_SECS;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    if (enforce)
        fprintf(stderr, "collector: enforcing in cgroup %llu (rules 0x%x)\n", target, rules);
    printf("collector-ready\n");
    fflush(stdout);

    while (!stop_requested) {
        int n = ring_buffer__poll(rb, 100);

        if (n == -EINTR)
            break;
        if (n < 0) {
            fprintf(stderr, "ring_buffer__poll failed: %d\n", n);
            goto out;
        }
        if (now_sec() >= next_report) {
            report_drops(bpf_map__fd(skel->maps.drops), ncpus, prev_drops);
            next_report += DROP_REPORT_SECS;
        }
    }
    report_drops(bpf_map__fd(skel->maps.drops), ncpus, prev_drops);
    err = 0;

    goto out;

usage:
    fprintf(stderr, "usage: %s [--enforce [--rules docker-sock,mount,nsenter,kmod,open-by-handle,"
            "ptrace,bpf] [--block-nsenter]] "
            "[--siblings-map PATH] [--docker-clients] [cgroup-id]\n", argv[0]);
    return 2;

out:
    if (pinned) {
        unlink(siblings_path);
        unlink(procs_path);
    }
    ring_buffer__free(rb);
    collect_bpf__destroy(skel);
    return err;
}
