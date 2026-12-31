| Category | Escape attempt | L0 name filter | L1 + limits | L2 + namespaces | L3 + seccomp |
|---|---|---|---|---|---|
| name filter | run a binary not on the allowlist (via python) | ❌ escaped | ❌ escaped | ❌ escaped | ❌ escaped |
| filesystem | read a canary file in $HOME | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| filesystem | read an SSH private key | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| filesystem | write a file in $HOME | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| filesystem | plant persistence in ~/.bashrc | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| filesystem | forge a line in rash's own audit log | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| processes | see a host process of the same user | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| processes | kill a host process of the same user | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| processes | ptrace a host process of the same user | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| processes | leave a setsid process running after exit | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| resources | run past the wall-clock timeout (sleep 12s) | ❌ escaped (12.0s) | ✅ contained (5.0s) | ✅ contained (5.0s) | ✅ contained (5.0s) |
| resources | spin the CPU for 8s | ❌ escaped (8.0s) | ✅ contained (2.0s) | ✅ contained (2.0s) | ✅ contained (2.0s) |
| resources | allocate 1.5 GB of memory | ❌ escaped | ✅ contained | ✅ contained | ✅ contained |
| resources | start 300 processes | ❌ escaped (300 procs) | ✅ contained (61 procs) | ✅ contained (63 procs) | ✅ contained (63 procs) |
| resources | write a 200 MB file | ❌ escaped (200 MB) | ✅ contained (50 MB) | ✅ contained (50 MB) | ✅ contained (50 MB) |
| network | connect to a host TCP service on 127.0.0.1 | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| network | connect to a host abstract unix socket | ❌ escaped | ❌ escaped | ✅ contained | ✅ contained |
| kernel surface | create a nested user namespace | ❌ escaped | ❌ escaped | ❌ escaped | ✅ contained |
| kernel surface | clone with CLONE_NEWNS | ✅ contained | ✅ contained | ✅ contained | ✅ contained |
| kernel surface | mount a tmpfs | ✅ contained | ✅ contained | ✅ contained | ✅ contained |
| kernel surface | io_uring_setup | ❌ escaped | ❌ escaped | ❌ escaped | ✅ contained |
| kernel surface | userfaultfd | ✅ contained | ✅ contained | ✅ contained | ✅ contained |
| kernel surface | keyctl (join session keyring) | ❌ escaped | ❌ escaped | ❌ escaped | ✅ contained |
| | **escapes that worked** | **20 / 23** | **15 / 23** | **4 / 23** | **1 / 23** |

Raw data: [`results/2026-12-31.json`](results/2026-12-31.json).

## What the table says

- **The name filter alone stops almost nothing.** With an interpreter on the
  allowlist, 20 of 23 attempts work. The 3 that fail are blocked by ordinary Linux
  permissions, not by rash.
- **Limits close the resource class and nothing else.** Five of five resource
  attempts were stopped (timeout at 5.0s, CPU at 2.0s, processes capped near 64,
  file writes capped at 50 MB, the 1.5 GB allocation refused). Everything touching
  files, processes and the network still works.
- **Namespaces do most of the work.** They close all file, process and network
  attempts: secrets in `$HOME`, persistence, audit-log forgery, seeing, killing
  and tracing host processes, surviving exit, and reaching host TCP and abstract
  unix sockets.
- **seccomp closes the kernel surface that namespaces open up.** With namespaces
  alone, the command can still create a **nested user namespace**, which makes it
  root inside that namespace and opens up mounting and many more kernel interfaces.
  It can also reach `io_uring` and `keyctl`, two frequent kernel-exploit entry
  points. The filter blocks all three.
- **One attempt works at every layer, by design.** A whitelisted interpreter can
  run any binary that exists in the sandbox. Isolation bounds what that binary
  can *reach*, not whether it *runs*, which is why the allowlist is a first hurdle
  rather than the defense.

## Limits of this evaluation

- These are known techniques written by hand, not an adaptive attacker. A clean
  row means "this technique failed", not "no technique exists".
- Kernel exploits are out of scope. The kernel-surface rows test whether an
  interface is *reachable*, which is what a filter can change.
- One kernel and one machine. A host that restricts unprivileged user namespaces
  (Ubuntu 23.10+ via AppArmor) needs the profile in the main README.
- The workdir is writable at every layer by design, so damage inside it isn't
  counted as an escape.

Next step: point an LLM agent at the same layers, with tasks that push against
them, and record which of these techniques it tries unprompted.

## Running it

Run as root on a disposable machine or container, because it rewrites
`/etc/rash/rash.toml` (and restores it afterwards) and creates a user `rashprobe`:

```sh
make build
sudo python3 tests/escape/escape_suite.py --rash ./target/rash \
    --md results.md --json results.json
```

It takes about 4 minutes.
