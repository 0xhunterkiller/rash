# Security

`rash` is a security tool, and an early one. This document is honest about what
it defends, what it does not, and what has been hardened so far. If you are
evaluating `rash`, read this before the README's feature list.

## Threat model

**What `rash` is.** A gate that lets a single, non-root, anchored user launch
only a fixed set of command names, with a reset environment and an audit trail.
It runs as that same user and holds no privilege of its own (it is not setuid).

**What `rash` assumes.**
- `/etc/rash/rash.toml` is owned by root and not group/world-writable. Whoever
  can write the config controls the whitelist and therefore the machine.
- Directories on `syspath` (if used) are root-owned and not writable by the
  anchored user.

**What `rash` does *not* provide (today).**
- **Kernel hardening.** A kernel bug reachable through an allowed syscall
  still escapes; the filter shrinks that surface, it doesn't remove it.
- **Protection against interpreters.** Any whitelisted program that runs
  arbitrary code (`bash`, `sh`, `python`, `env`, `find -exec`, …) defeats the
  gate entirely. Name-filtering has a ceiling; this is it.
- **Argument policy.** A permitted `cat`/`cp`/`tee` still acts on any path the
  user can reach.

With namespaces and seccomp in place, the name filter is a first hurdle rather
than the whole defense. Treat rash as an early sandbox, not an audited one.

## Hardening done so far

This project has been developed with an adversarial, "try to break it, then fix
it" loop. Fixes below were verified with AddressSanitizer and/or direct exploit
reproduction.

**Memory safety (AddressSanitizer-verified):**
- Wild pointer from a non-string whitelist entry — fixed (count only filled slots).
- Heap overflow from an over-long `sysuser` — fixed (`strdup`, no fixed buffer).
- Uninitialized config struct on parse failure — fixed (`{0}` + `toml_free`).
- Leaks in `free_config` — fixed (arrays freed unconditionally).

**Execution integrity:**
- **cwd-hijack closed.** With `syspath` unset, a bare-name whitelist entry used
  to resolve against the caller's working directory (`execv("echo")` → `./echo`).
  A parent-side guard now refuses any non-absolute command, so a planted `./echo`
  can no longer run. Bad config now fails *safe* (deny), not dangerous (execute).
- **Environment reset.** The child starts from an empty environment; only an
  explicit allowlist (and, when `syspath` is set, that `PATH`) is reapplied.

**Audit integrity:**
- **Symlink-safe, non-inherited log.** The log is opened `O_NOFOLLOW | O_CLOEXEC`,
  so it cannot be redirected through a planted symlink and the child does not
  inherit the log file descriptor (which previously allowed a permitted command
  to forge or read the audit trail).
- **Configurable log location** so the admin can place it in a root-owned dir.
- **Denials are logged.** Wrong-user, unknown-command, and non-absolute
  rejections are all recorded, not just successful runs.

**Resource limits and timeout (on by default):**
- `RLIMIT_NPROC`, `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE` are set (soft and
  hard, so the command can't raise them) and core dumps are disabled.
- The command runs in its own process group. A wall-clock timeout kills the
  whole group, and so does a clean exit, so background children can't linger.
- Verified: `sleep 10` killed at 2s (exit 137); a CPU spin killed by
  `RLIMIT_CPU`; a 500 MB allocation fails; a 5 MB write stops at the 1 MB cap
  (exit 153, `SIGXFSZ`); a 50-way fork stops at the process cap; `sleep &`
  children are gone after exit.

**Namespaces (on by default):**
- User, PID, mount, IPC, UTS and network namespaces. The user namespace maps
  only the anchored uid/gid one to one, so the command is never root inside.
- New root built on a tmpfs: read-only binds of `/usr`, `/etc` and libraries, a
  private `/tmp`, a minimal `/dev`, a fresh `/proc`, and an optional writable
  `workdir`. The old root is detached after `pivot_root`, and `/` is read-only.
- `PR_SET_NO_NEW_PRIVS` before exec.
- If the namespaces can't be created, rash fails closed (125); it never falls
  back to running the command on the host.
- Verified: a canary in `$HOME` is "No such file"; writes to `/usr` and `/etc`
  fail (read-only); `/proc` shows only the sandbox's 4 processes; outbound TCP
  gets "Network is unreachable"; a `setsid` child is gone after exit (this
  escaped the process-group cleanup before); effective capabilities are 0;
  AddressSanitizer and UBSan clean on the main paths.

**Syscall filter (on by default):**
- seccomp-BPF, installed last before exec, after `no_new_privs`. Wrong
  architecture and x32 calls kill the process; denied calls return `EPERM`.
- `clone3` returns `ENOSYS` (its flags live in memory BPF can't read), so libc
  falls back to `clone`, whose namespace flags are checked.
- Verified, namespaces alone vs. namespaces + filter: nested `unshare(NEWUSER)`,
  `clone(NEWNS)` and `io_uring_setup` went from **allowed** to blocked;
  `keyctl`, `bpf` and `TIOCSTI` went from failing for incidental reasons to an
  explicit `EPERM`. `fork`, `sh`, `python3` and subprocesses still work.

**Correctness that affects trust:**
- **Signalled children reported correctly.** A command killed by a signal now
  exits `128 + signum` and is logged as such, instead of silently reporting
  success.
- **`rash`'s failures are distinguishable** from the command's via reserved exit
  codes `125`/`126`/`127` (see the README).

## Known limitations / open issues

These are known and tracked; do not deploy `rash` where they matter.

- **No isolation** — interpreters and argument abuse bypass the gate (see threat
  model). *This is the headline gap.*
- **Denylist, not allowlist** — the seccomp filter blocks known-dangerous
  syscalls; anything new or unlisted is allowed.
- **Inside the sandbox, the workdir is fair game** — the name filter still
  doesn't stop an interpreter or a permitted `rm` from acting on it.
- **Environment value passthrough** — the `env` allowlist forwards caller-set
  *values*; a dangerous entry (e.g. `LD_PRELOAD`, `BASH_ENV`) can influence a
  whitelisted interpreter. Deferred: a reliable generic denylist isn't feasible;
  the intended fix is fixed values / a small safe allowlist.
- **Audit-log line injection** — a denied command name containing a newline can
  forge an additional log line, because the name is logged without escaping.
- **No runtime config-ownership check** — `rash` trusts that the config is
  root-owned rather than verifying it (`fstat`) at load. The ownership is
  currently correct, but drift would not be caught.

## Reporting a vulnerability

Please report security issues privately via GitHub's
[security advisories](https://github.com/0xhunterkiller/rash/security/advisories/new)
rather than a public issue. Given the project's early status, the limitations
listed above are known — new findings beyond them are very welcome.
