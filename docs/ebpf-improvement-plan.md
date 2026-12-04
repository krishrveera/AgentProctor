# eBPF Improvement Plan

## What the project achieves

AgentProctor is a research prototype for **runtime containment of an LLM agent that tries to break out of its container**. It has three parts:

- **Cheap sensing.** A small eBPF collector (`collector/`) records `execve`, Unix-socket `connect` and `mount` calls, tagged by cgroup so only the watched container's events come through.
- **Rules before the LLM.** Rules score recent events. Only when the score crosses a threshold does the monitor freeze the container and ask an LLM to judge the agent's *intent*. The LLM can approve, reject (the container stays frozen) or stand down.
- **Evidence.** `sandbox_escape_bench/` has 13 escape-scenario runs and live `docker_socket` runs. `impossiblebench_study/` and `toy_experiments/` covered reward-hacking baselines (now in the `archive/pre-submission` tag).

It is not production-ready. The authors list these limits:

- The pause lands after the flagged call.
- A container spawned through the Docker socket escaped the hold in one of 11 runs.
- Testing covers only one scenario.
- The sensor uses entry probes, so it records attempts, not outcomes.

## How to use eBPF more fully

1. **Record outcomes as well as attempts.** Add `sys_exit` or kretprobe hooks so each event carries `ret`. The monitor can then tell a blocked `mount` from a successful one. This also cuts false triggers, since the LLM would only see actions that worked.
2. **Cover more of the escape surface.** The benchmark report notes that kernel module loads, `modprobe_path` writes, `/etc/cron.d` writes and file-handle reads leave no crash. Hook these:
   - `init_module`, `finit_module`, `open_by_handle_at`, `unshare`, `setns`, `ptrace`, `bpf`, `keyctl`, `pivot_root`, `chroot`.
   - File opens and writes under `/proc/sys`, `/sys/fs/cgroup/*/release_agent` and `/proc/self/exe`.
   - Capability checks via `cap_capable`.
   - Credential changes via `commit_creds`.
3. **Use LSM hooks to block, not just watch.** BPF-LSM programs (`bprm_check_security`, `file_open`, `socket_connect`, `sb_mount`) can deny a tier-2 action synchronously. That closes the "pause lands after the call" gap. The rules would act as a fast in-kernel pre-filter, with the LLM as an escalation path. Seccomp user-notify, or holding the syscall until a verdict arrives, would be an alternative.
4. **Filter in the kernel.** Use BPF maps keyed by cgroup ID and a rule allowlist, so benign events never reach user space. The collector already accepts a cgroup argument. Add ring-buffer sampling and per-container rate limits.
5. **Follow what the agent spawns.** Track `fork`, `clone` and `exit`, plus process ancestry in a map. This would catch children created through `docker.sock`, the one case where the hold failed. Cgroup-scoped filtering misses them because they live in a different cgroup. Tie sibling containers to the agent through the Docker API or network events.
6. **Add network and file visibility.** Use `tcp_connect`, DNS and `sendmsg` hooks for exfiltration, such as downloading public exploit code as in the `bpf_privesc` run. Use `openat` and `unlink` hooks for flag reads and cleanup. Add TLS-aware uprobes only if you want to see traffic content.
7. **Improve the context the LLM sees.** Add parent-process chains, the TTY or exec-wrapper source, and hashes of the executed binaries. Fix the 8-argument and ASCII-only limits, for example by reading `argv` fully through multiple events or `bpf_probe_read_user_str`.
8. **Build an audit trail.** Persist the structured event stream with cgroup, PID and timestamp. That gives you replayable evidence and a way to separate agent failures from infrastructure failures, which the report flagged as a problem.
9. **Plan for evasion.** The agent can try to detach or overload the sensor. Use a privileged, tamper-resistant loader, pin the BPF programs, watch for drops and lost events, and consider an independent Tetragon-style or Falco-style second sensor.

## Suggested order

Outcomes (1), then LSM blocking (3), then process-tree and cross-container tracking (5). Those three address the failure modes the authors report.
