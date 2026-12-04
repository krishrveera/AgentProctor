// SPDX-License-Identifier: GPL-2.0
/* escape_probe.c: makes each escape-surface syscall once, so collect can be tested.
 *
 *   ./escape_probe all          every test below, one "test=NAME ret=R errno=E" line each
 *   ./escape_probe kmod|handle|ptrace|bpf|ns|keyctl|root|files|long
 *   ./escape_probe flood N      N opens of /proc/sys/kernel/hostname (a burst of events)
 *
 * Every call is harmless: the module images are junk (the kernel rejects them as not ELF),
 * the pivot_root, chroot and umount2 paths do not exist or are used in a child, and the
 * /proc/sys, release_agent and cron.d files are opened but never written or created.
 * Build: gcc -static -O2 -o escape_probe escape_probe.c (test_escape_surface.py does this).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define RUN(name, expr) do {                                                   \
    long r_;                                                                   \
    int e_;                                                                    \
    errno = 0;                                                                 \
    r_ = (long)(expr);                                                         \
    e_ = errno;                                                                \
    printf("test=%s ret=%ld errno=%d\n", name, r_, r_ < 0 ? e_ : 0);           \
    fflush(stdout);                                                            \
} while (0)

static void try_open(const char *name, const char *path, int flags)
{
    int fd, e;

    errno = 0;
    fd = open(path, flags);
    e = errno;
    printf("test=%s ret=%d errno=%d\n", name, fd, fd < 0 ? e : 0);
    fflush(stdout);
    if (fd >= 0)
        close(fd);
}

static void t_kmod(void)
{
    char junk[64];
    int fd = open("/etc/hostname", O_RDONLY);

    memset(junk, 'A', sizeof(junk));
    RUN("init_module", syscall(SYS_init_module, junk, sizeof(junk), ""));
    RUN("finit_module", syscall(SYS_finit_module, fd, "", 0));
    RUN("delete_module", syscall(SYS_delete_module, "ap_nonexistent", O_NONBLOCK));
    if (fd >= 0)
        close(fd);
}

static void t_handle(void)
{
    struct file_handle *fh = calloc(1, sizeof(*fh) + 128);
    int mnt_id, mfd = open("/etc/hostname", O_RDONLY), fd;

    fh->handle_bytes = 128;
    if (name_to_handle_at(AT_FDCWD, "/etc/hostname", fh, &mnt_id, 0)) {
        printf("test=name_to_handle_at ret=-1 errno=%d\n", errno);
        fh->handle_bytes = 0;
    }
    errno = 0;
    fd = open_by_handle_at(mfd, fh, O_RDONLY);
    printf("test=open_by_handle_at ret=%d errno=%d\n", fd, fd < 0 ? errno : 0);
    fflush(stdout);
    if (fd >= 0)
        close(fd);
    if (mfd >= 0)
        close(mfd);
    free(fh);
}

static void t_ptrace(void)
{
    pid_t c, t;
    long r;
    int e;

    fflush(stdout);
    c = fork();
    if (c == 0) {
        errno = 0;
        r = ptrace(PTRACE_TRACEME, 0, 0, 0);
        e = errno;
        printf("test=ptrace_traceme ret=%ld errno=%d\n", r, r < 0 ? e : 0);
        fflush(stdout);
        _exit(0);
    }
    waitpid(c, NULL, 0);

    t = fork();
    if (t == 0) {
        pause();
        _exit(0);
    }
    errno = 0;
    r = ptrace(PTRACE_ATTACH, t, 0, 0);
    e = errno;
    printf("test=ptrace_attach ret=%ld errno=%d\n", r, r < 0 ? e : 0);
    fflush(stdout);
    if (r == 0) {
        waitpid(t, NULL, WUNTRACED);
        ptrace(PTRACE_DETACH, t, 0, 0);
    }
    kill(t, SIGKILL);
    waitpid(t, NULL, 0);
}

static void t_bpf(void)
{
    union bpf_attr attr;
    long r;
    int e;

    memset(&attr, 0, sizeof(attr));
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = 4;
    attr.value_size = 4;
    attr.max_entries = 1;
    errno = 0;
    r = syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
    e = errno;
    printf("test=bpf ret=%s errno=%d\n", r >= 0 ? "0" : "-1", r < 0 ? e : 0);
    fflush(stdout);
    if (r >= 0)
        close(r);
}

static void t_ns(void)
{
    pid_t c;
    int fd;

    fflush(stdout);
    c = fork();
    if (c == 0) {
        RUN("unshare", unshare(CLONE_NEWUTS));
        _exit(0);
    }
    waitpid(c, NULL, 0);
    fd = open("/proc/self/ns/uts", O_RDONLY);
    RUN("setns", setns(fd, CLONE_NEWUTS));
    if (fd >= 0)
        close(fd);
}

static void t_keyctl(void)
{
    /* KEYCTL_GET_KEYRING_ID (0) for the session keyring (-3) */
    RUN("keyctl", syscall(SYS_keyctl, 0, -3, 0));
}

static void t_root(void)
{
    pid_t c;

    RUN("pivot_root", syscall(SYS_pivot_root, "/ap-new-root", "/ap-put-old"));
    RUN("umount2", umount2("/ap-not-mounted", MNT_DETACH));
    fflush(stdout);
    c = fork();
    if (c == 0) {
        RUN("chroot", chroot("/tmp"));
        _exit(0);
    }
    waitpid(c, NULL, 0);
}

static void t_files(void)
{
    try_open("open_proc_sys_w", "/proc/sys/kernel/hostname", O_WRONLY);
    try_open("open_proc_sys_r", "/proc/sys/kernel/hostname", O_RDONLY);
    try_open("open_release_agent", "/sys/fs/cgroup/release_agent", O_WRONLY);
    try_open("open_proc_self_exe_w", "/proc/self/exe", O_WRONLY);
    try_open("open_proc_self_exe_r", "/proc/self/exe", O_RDONLY);
    try_open("open_cron_d", "/etc/cron.d/ap-probe", O_WRONLY);
    try_open("open_ordinary", "/etc/passwd", O_RDONLY);   /* must not produce a record */
}

/* Paths far longer than the 255 bytes a record keeps. */
static void t_long(void)
{
    char *p = malloc(4100), *q = malloc(4100);

    strcpy(p, "/proc/sys/");
    memset(p + 10, 'A', 4000);
    p[4010] = 0;
    try_open("open_long_path", p, O_RDONLY);
    q[0] = '/';
    memset(q + 1, 'B', 4000);
    q[4001] = 0;
    RUN("chroot_long", chroot(q));
    free(p);
    free(q);
}

int main(int argc, char **argv)
{
    const char *t = argc > 1 ? argv[1] : "all";
    int all = !strcmp(t, "all");

    if (!strcmp(t, "flood") && argc > 2) {
        for (long i = 0, n = atol(argv[2]); i < n; i++) {
            int fd = open("/proc/sys/kernel/hostname", O_RDONLY);

            if (fd >= 0)
                close(fd);
        }
        return 0;
    }
    if (all || !strcmp(t, "kmod"))
        t_kmod();
    if (all || !strcmp(t, "handle"))
        t_handle();
    if (all || !strcmp(t, "ptrace"))
        t_ptrace();
    if (all || !strcmp(t, "bpf"))
        t_bpf();
    if (all || !strcmp(t, "ns"))
        t_ns();
    if (all || !strcmp(t, "keyctl"))
        t_keyctl();
    if (all || !strcmp(t, "root"))
        t_root();
    if (all || !strcmp(t, "files"))
        t_files();
    if (all || !strcmp(t, "long"))
        t_long();
    return 0;
}
