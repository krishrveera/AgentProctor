/* collect.h: the event records shared by the kernel side (collect.bpf.c) and the
 * user-space printer (collect.c). Plain C types, so both sides can include it.
 *
 * A process launch (AP_EV_EXECVE) carries the first AP_ARG_LEN-1 bytes of each of its
 * first AP_MAX_ARGS arguments. An argument that is longer continues in AP_EV_ARG_CHUNK
 * records, which share the launch's timestamp (exec_ts). Each chunk carries up to
 * AP_ARG_LEN-1 bytes, at most AP_MAX_CHUNKS chunks per argument. */
#ifndef AP_COLLECT_H
#define AP_COLLECT_H

#define AP_MAX_ARGS 8        /* argv strings captured per process launch */
#define AP_ARG_LEN 1024      /* bytes per record slot; bpf_probe_read_user_str keeps room for NUL */
#define AP_CHUNK_STEP (AP_ARG_LEN - 1)   /* bytes of argument text carried per slot */
#define AP_MAX_CHUNKS 16     /* slots per argument: about 16 KB of text per argument */
#define AP_PATH_LEN 256      /* bytes kept for a path or device name */

enum ap_kind {
    AP_EV_EXECVE = 1,      /* a process was launched: filename + the first argv strings */
    AP_EV_CONNECT = 2,     /* a process connected to an AF_UNIX socket: socket path */
    AP_EV_MOUNT = 3,       /* a mount call: device, target directory, flags */
    AP_EV_ARG_CHUNK = 4,   /* the rest of one long argument of a process launch */
    AP_EV_FORK = 5,        /* a watched process created a child process (pid = the child) */
    AP_EV_EXIT = 6,        /* a watched process ended; exit_code holds its wait status */
    AP_EV_SYSCALL = 7,     /* one of the escape-surface syscalls below; `sc` says which */
};

/* The syscalls reported as AP_EV_SYSCALL. How an event fills its fields:
 *   path/dest  user strings or a file's path; flags/aux  the numeric arguments. */
enum ap_sc {
    AP_SC_NONE = 0,
    AP_SC_INIT_MODULE,        /* aux = image length */
    AP_SC_FINIT_MODULE,       /* path = the module file (from the fd), flags = MODULE_INIT_* */
    AP_SC_DELETE_MODULE,      /* path = module name, flags = O_* */
    AP_SC_OPEN_BY_HANDLE_AT,  /* flags = O_* */
    AP_SC_UNSHARE,            /* flags = CLONE_* */
    AP_SC_SETNS,              /* path = the namespace file (from the fd), flags = CLONE_NEW* or 0 */
    AP_SC_PTRACE,             /* flags = request, aux = target pid */
    AP_SC_BPF,                /* flags = command */
    AP_SC_KEYCTL,             /* flags = operation */
    AP_SC_PIVOT_ROOT,         /* path = new root, dest = old root */
    AP_SC_CHROOT,             /* path */
    AP_SC_UMOUNT2,            /* path = target, flags = MNT_* */
    AP_SC_OPENAT,             /* path, flags = O_*; only paths under /proc/sys or /etc/cron.d, release_agent, /proc/self/exe */
    AP_SC_SELF,               /* "sensor_tamper": an LSM denial that protects the collector; flags = enum ap_self, aux = pid or bpf command */
    AP_NSC,
};

enum ap_self {
    AP_SELF_KILL = 1,         /* signal to the collector (aux = its pid) */
    AP_SELF_PTRACE,           /* ptrace-style access to the collector (aux = its pid) */
    AP_SELF_UNLINK,           /* unlink of a path on bpffs */
    AP_SELF_RENAME,           /* rename of a path on bpffs */
    AP_SELF_BPF,              /* bpf(2) command that reaches existing objects (aux = command) */
    AP_SELF_WRITE,            /* open for write of a file on bpffs */
};

/* Bits of a cgroup's entry in the `block_rules` map: what the LSM hooks deny there. */
#define AP_RULE_DOCKER_SOCK  (1u << 0)   /* connect to a unix socket named docker.sock */
#define AP_RULE_MOUNT        (1u << 1)   /* any mount(2) call */
#define AP_RULE_EXEC_NSENTER (1u << 2)   /* exec of a binary named nsenter */
#define AP_RULE_KMOD         (1u << 3)   /* kernel module loads (init_module, finit_module) */
#define AP_RULE_HANDLE       (1u << 4)   /* open_by_handle_at */
#define AP_RULE_PTRACE       (1u << 5)   /* ptrace attach and traceme (and /proc/pid/mem, process_vm_*) */
#define AP_RULE_BPF          (1u << 6)   /* any bpf(2) call */
#define AP_RULE_SELF         (1u << 7)   /* protect the collector: signals, ptrace, bpffs unlink/rename/write, bpf object access */

/* Slots of the `drops` counter map: why an event was lost. */
enum ap_drop {
    AP_DROP_RINGBUF = 0,   /* the ring buffer was full (a reserve or output failed) */
    AP_DROP_NO_STATE = 1,  /* sys_exit found no saved entry state for an execve or mount */
    AP_DROP_ENTRY = 2,     /* sys_enter could not create its entry state */
    AP_DROP_RATE = 3,      /* a fork or exit record was skipped by the rate limit (--fork-rate) */
    AP_NDROP = 4,
};

/* Records are sent trimmed: an ap_event carries only the argv slots it uses, so its size is
 * offsetof(struct ap_event, argv) + argc * AP_ARG_LEN. */
struct ap_event {
    unsigned int kind;
    unsigned int pid;                 /* tgid, as seen by the kernel */
    unsigned long long ts;            /* ktime, nanoseconds since boot */
    unsigned long long cgroup;        /* cgroup-v2 id of the calling task */
    unsigned long long flags;         /* mount: flags argument; AP_EV_SYSCALL: first numeric argument */
    long long ret;                    /* the syscall's return value (0 or a negative errno) */
    unsigned long long aux;           /* AP_EV_SYSCALL: second numeric argument (see enum ap_sc) */
    unsigned int ppid;                /* tgid of the real parent */
    unsigned int argc;                /* execve: argv strings captured in this record */
    unsigned int cont;                /* execve: bit i set = argv[i] continues in chunk records */
    unsigned int truncated;           /* execve: more arguments than AP_MAX_ARGS */
    unsigned int blocked;             /* an LSM hook denied the call (ret is then an -EPERM) */
    unsigned int lineage_root;        /* tgid of the watched process this one descends from; 0 when not tracked */
    unsigned int exit_code;           /* exit: raw wait status (code << 8 | signal) */
    unsigned int sc;                  /* AP_EV_SYSCALL: enum ap_sc */
    char comm[16];
    char path[AP_PATH_LEN];           /* execve: filename; connect: socket path; mount: device */
    char dest[AP_PATH_LEN];           /* mount: target directory */
    char argv[AP_MAX_ARGS][AP_ARG_LEN];
};

struct ap_chunk {
    unsigned int kind;                /* AP_EV_ARG_CHUNK */
    unsigned int pid;
    unsigned long long exec_ts;       /* ts of the launch record this chunk belongs to */
    unsigned long long cgroup;
    long long ret;                    /* the launch's return value */
    unsigned int ppid;
    unsigned int lineage_root;
    unsigned int arg;                 /* argv index */
    unsigned int chunk;               /* 1 for the second slot, and so on */
    unsigned int last;                /* 1 when this is the final slot of the argument */
    unsigned int len;                 /* bytes of text in data */
    char data[AP_ARG_LEN];
};

/* Process ancestry, kept in the `procs` map for every watched process (key: tgid). */
struct ap_proc {
    unsigned int ppid;                /* tgid of the parent at fork time */
    unsigned int root;                /* tgid of the watched process this one descends from */
    unsigned long long cgroup;        /* cgroup id the process was forked in */
    unsigned long long start_ts;      /* ktime of the fork, nanoseconds since boot */
};

#endif /* AP_COLLECT_H */
