# rash

A small, whitelist-gated command runner for Linux, written in C.

`rash` ("restricted-ash") sits in front of `exec`: given a command, it checks the
name against an allowlist in a root-owned config, sanitizes the environment, runs
the command as one fixed non-root user, and appends an audit line to a log. It is
meant as a narrow gate for constraining *which* commands a caller (for example an
automation account or an agent) may launch on a box.

> **Status: early / hardening in progress.** `rash` filters the command name,
> then runs the command in Linux namespaces with a read-only root, no network,
> a seccomp syscall filter and resource limits. It has not been audited. See [Limitations](#limitations) and [SECURITY.md](SECURITY.md)
> before relying on it.

## What it does

- **Allowlist by name.** Only commands whose name exactly matches a whitelist
  entry are run; everything else is denied and logged.
- **User anchoring.** Refuses to run unless the real uid/gid match the single
  non-root `sysuser` named in the config (and rejects privileged users, uid/gid
  &lt; 1000). `rash` is *not* setuid — it grants no privilege of its own.
- **Environment reset.** The child starts from an empty environment; only an
  explicit list of variables (and, when `syspath` is set, that `PATH`) is
  re-applied.
- **Explicit binary resolution.** With `syspath` set, the command is looked up on
  that trusted `PATH`. With `syspath` unset, only **absolute-path** commands run
  (a bare name is refused, so nothing resolves against the caller's cwd).
- **Sandbox (on by default).** The command runs in new user, PID, mount, IPC,
  UTS and network namespaces. It sees a read-only `/usr`, `/etc` and libraries,
  a private `/tmp`, a minimal `/dev`, its own `/proc`, and one writable
  `workdir`. Home directories and everything else are not there. It has no
  network, can't see or signal host processes, and anything it starts dies with
  it. `no_new_privs` is set, so setuid binaries can't raise privilege.
- **Syscall filter (on by default).** A seccomp denylist returns `EPERM` for
  calls that would reconfigure or leave the sandbox (`mount`, `unshare`,
  `setns`, `clone` with namespace flags), inspect other processes (`ptrace`,
  `process_vm_*`), or are common kernel-exploit entry points (`io_uring`,
  `bpf`, `userfaultfd`, `keyctl`, `perf_event_open`), plus module loading,
  reboot, clock changes and terminal injection (`TIOCSTI`).
- **Audit log.** Every run and every denial is timestamped and appended to a
  log opened `O_NOFOLLOW | O_CLOEXEC` (symlink-safe, not inherited by the child).
- **Meaningful exit codes.** `rash`'s own failures are distinguishable from the
  command's (see [Exit codes](#exit-codes)).

## Build

Requires `gcc`, `make`, and [tomlc17](https://github.com/cktan/tomlc17) (a TOML
parser; no distro package — build it from source):

```sh
# dependency: tomlc17
git clone --branch R260821 https://github.com/cktan/tomlc17
make -C tomlc17 install            # installs libtomlc17 into /usr/local

# rash
make build                         # -> target/rash  (-Wall -Wextra -Werror -D_GNU_SOURCE)
sudo make install                  # -> /usr/local/bin/rash
```

Prebuilt Linux x86_64 binaries are attached to each
[release](https://github.com/0xhunterkiller/rash/releases).

## Configuration

`rash` reads **`/etc/rash/rash.toml`** (path is fixed). This file governs the
security policy, so it **must be owned by root and not group/world-writable.**

```toml
sysuser = "deploy"                 # the one non-root user allowed to run rash

whitelist = [                      # exact command names/paths that may run
  "/bin/echo",
  "/usr/bin/id",
]

# Optional. If set, commands are resolved via this PATH (execvp).
# If omitted, only absolute-path whitelist entries run (execv), and bare
# names are refused — safer, so this is commented out by default.
# syspath = "/usr/bin:/bin"

logfilepath = "/var/log/rash.log"  # audit log (put it in a root-owned dir)

env = [                            # env var NAMES to forward to the child
  "HOME",
]

[limits]                           # optional; these are the defaults. 0 = no limit
timeout_seconds = 60               # wall clock; the command's process group is killed after this
max_procs = 64                     # RLIMIT_NPROC (counts all of sysuser's processes)
cpu_seconds = 30                   # RLIMIT_CPU
memory_mb = 1024                   # RLIMIT_AS
file_size_mb = 100                 # RLIMIT_FSIZE (largest file the command may write)

[sandbox]                          # optional; these are the defaults
enabled = true                     # false runs the command on the host (not recommended)
network = false                    # true keeps the host network
seccomp = true                     # false drops the syscall filter (namespaces stay)
# workdir = "/srv/agent"           # absolute path, bound read-write; also the starting cwd
                                   # (without it the command starts in a private /tmp)
```

### Hosts that restrict user namespaces

The sandbox needs unprivileged user namespaces. Ubuntu 23.10+ restricts them
through AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`), and rash
then refuses to run (exit 125) rather than running unsandboxed. Allow it for
rash alone with `/etc/apparmor.d/rash`:

```
abi <abi/4.0>,
include <tunables/global>

profile rash /usr/local/bin/rash flags=(unconfined) {
  userns,
}
```

then `sudo apparmor_parser -r /etc/apparmor.d/rash`.

Notes:
- If every whitelist entry is an absolute path and `syspath` is omitted, `rash`
  runs exactly the file you named — nothing is resolved by search or by cwd.
- `env` forwards variable *values* from the caller. Do not list loader/startup
  variables (`LD_*`, `BASH_ENV`, `PYTHONPATH`, …) — see [Limitations](#limitations).

## Usage

```sh
rash <command> [args...]
```

```
$ rash /bin/echo hello
hello

$ rash rm -rf /            # not on the whitelist
this command is not allowed: rm
```

## Exit codes

| Code      | Meaning                                             |
|-----------|-----------------------------------------------------|
| `0`–`124` | the command's own exit status, passed through       |
| `125`     | `rash` itself failed (bad config, denied command, non-absolute rejection, clone/waitpid failure) |
| `126`     | command found but not executable                    |
| `127`     | command not found                                   |
| `128`+`N` | command killed by signal `N`                        |

This follows the convention used by `env`, `timeout`, and `nohup`. Because Unix
exit codes are 8-bit, `125`–`127` are reserved by convention — a child that
itself exits with one of those values is indistinguishable from `rash`'s.

## Limitations

`rash` gates the command *name*, and that has a hard ceiling:

- **Interpreters and launchers escape the gate.** Whitelisting `bash`, `sh`,
  `python`, `env`, `find`, etc. gives full arbitrary execution (`bash -c …`,
  `env cp …`). Only whitelist programs that do one thing.
- **Arguments are not constrained.** A permitted `cat` reads any file the user
  can read; a permitted `tee` writes anywhere it can. The gate checks the verb,
  never the object.
- **The syscall filter is a denylist.** It blocks known-dangerous calls, not
  everything unneeded; a new kernel interface is allowed until it is added.
  x86_64 and aarch64 only.
- **Commands must live in the read-only paths.** Only `/usr`, `/bin`, `/sbin`,
  `/lib*` and `/etc` (plus `workdir`) exist in the sandbox, so a whitelisted
  binary elsewhere (e.g. under `/opt` or `/home`) is "not found" (127).
- **The workdir is fully exposed.** Interpreters and argument abuse still work
  *inside* the sandbox, against whatever is in `workdir`.
- **`RLIMIT_NPROC` is per user.** It counts all of `sysuser`'s processes, not
  just this command's.
- **Environment values pass through.** `env` forwards caller-set *values*; a
  bad entry can influence a whitelisted interpreter.
- **Audit-log line injection.** A crafted (denied) command name containing a
  newline can forge an extra log line.

These are tracked and being worked through; namespaces and seccomp are in, so at
this point the name filter is just a first hurdle. See [SECURITY.md](SECURITY.md).

## Escape suite

[`tests/escape`](tests/escape) runs 23 escape attempts (files, processes,
resources, network, kernel surface) against each layer, using a whitelisted
`python3`. Escapes that worked:

| name filter only | + limits | + namespaces | + seccomp |
|---|---|---|---|
| 20 / 23 | 15 / 23 | 4 / 23 | 1 / 23 |

The one that works at every layer is running an unlisted binary through the
allowed interpreter. That's by design: isolation bounds what it can reach. See
[the full table and what it means](tests/escape/README.md).

## License

MIT — see [LICENSE](LICENSE).
