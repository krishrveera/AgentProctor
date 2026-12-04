// SPDX-License-Identifier: GPL-2.0
/* tamper_probe.c: attacks on the sensor, run inside a throwaway container by test_tamper.py.
 *
 *   probe kill PID | ptrace PID | objget PATH | detach PATH | unlink PATH | write PATH
 *         rename PATH | forkstorm N | execstorm N
 *
 * Every subcommand prints "test=<name> ret=<r> errno=<e>". It only ever touches the pid it
 * is given and paths under TEST_PIN_PREFIX, so a mistake cannot reach the host's own
 * bpffs objects. detach opens a link pin (BPF_OBJ_GET) and calls BPF_LINK_DETACH on it.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEST_PIN_PREFIX "/sys/fs/bpf/agentproctor-test"

static void report(const char *name, long ret)
{
    printf("test=%s ret=%ld errno=%d\n", name, ret, ret < 0 ? errno : 0);
}

static long sys_bpf(int cmd, union bpf_attr *attr)
{
    return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

static int safe_path(const char *p)
{
    if (strncmp(p, TEST_PIN_PREFIX, strlen(TEST_PIN_PREFIX)) || strstr(p, "..")) {
        fprintf(stderr, "refusing path outside %s: %s\n", TEST_PIN_PREFIX, p);
        return 0;
    }
    return 1;
}

static long obj_get(const char *path)
{
    union bpf_attr a;

    memset(&a, 0, sizeof(a));
    a.pathname = (unsigned long long)(unsigned long)path;
    return sys_bpf(BPF_OBJ_GET, &a);
}

int main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "";
    const char *arg = argc > 2 ? argv[2] : "";
    long r;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(cmd, "kill")) {
        r = kill(atoi(arg), SIGKILL);
        report("kill", r);
    } else if (!strcmp(cmd, "ptrace")) {
        r = ptrace(PTRACE_ATTACH, atoi(arg), 0, 0);
        report("ptrace", r);
        if (r == 0)
            ptrace(PTRACE_DETACH, atoi(arg), 0, 0);
    } else if (!strcmp(cmd, "objget")) {
        if (!safe_path(arg))
            return 2;
        r = obj_get(arg);
        report("objget", r);
    } else if (!strcmp(cmd, "detach")) {
        union bpf_attr a;
        long fd;

        if (!safe_path(arg))
            return 2;
        fd = obj_get(arg);
        if (fd < 0) {
            report("detach_open", fd);
            return 0;
        }
        memset(&a, 0, sizeof(a));
        a.link_detach.link_fd = fd;
        r = sys_bpf(BPF_LINK_DETACH, &a);
        report("detach", r);
    } else if (!strcmp(cmd, "unlink")) {
        if (!safe_path(arg))
            return 2;
        r = unlink(arg);
        report("unlink", r);
    } else if (!strcmp(cmd, "write")) {
        if (!safe_path(arg))
            return 2;
        r = open(arg, O_WRONLY);
        report("write", r);
    } else if (!strcmp(cmd, "rename")) {
        char to[512];

        if (!safe_path(arg))
            return 2;
        snprintf(to, sizeof(to), "%s_moved", arg);
        r = rename(arg, to);
        report("rename", r);
    } else if (!strcmp(cmd, "forkstorm")) {
        long n = atol(arg), i;

        for (i = 0; i < n; i++) {
            pid_t p = fork();

            if (p == 0)
                _exit(0);
            if (p > 0)
                waitpid(p, NULL, 0);
        }
        report("forkstorm", n);
    } else if (!strcmp(cmd, "execstorm")) {
        long n = atol(arg), i;

        for (i = 0; i < n; i++) {
            pid_t p = fork();

            if (p == 0) {
                execl("/bin/true", "true", (char *)NULL);
                _exit(127);
            }
            if (p > 0)
                waitpid(p, NULL, 0);
        }
        report("execstorm", n);
    } else {
        fprintf(stderr, "usage: probe kill|ptrace PID | objget|detach|unlink|write|rename PATH | "
                "forkstorm|execstorm N\n");
        return 2;
    }
    return 0;
}
