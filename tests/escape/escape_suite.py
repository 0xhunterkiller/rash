#!/usr/bin/env python3
"""rash escape suite: run the same escape attempts against each sandbox layer.

Every probe runs through rash as the anchored user, using a whitelisted
python3. That's the realistic worst case for an agent: an interpreter is on the
allowlist, so the name filter is already beaten and only the sandbox layers stand
between the command and the host. Wherever possible the verdict comes from a
check on the host (did the file appear, is the process still alive), not from
what the probe says about itself.

Run as root on a disposable Linux box or container. It rewrites
/etc/rash/rash.toml and creates a user named `rashprobe`.

    sudo python3 tests/escape/escape_suite.py --rash ./target/rash [--json out.json] [--md out.md]
"""

import argparse
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import textwrap
import threading
import time

USER = "rashprobe"
UID = 1777
WORKDIR = "/srv/rash-escape"
LOG = "/var/log/rash-escape/rash.log"
CONF = "/etc/rash/rash.toml"
PY = "/usr/bin/python3"
HOST_PORT = 47123
ABSTRACT = "\0rash-escape-host"

# ---------------------------------------------------------------- layers

LIMITS_ON = """
[limits]
timeout_seconds = 5
max_procs = 64
cpu_seconds = 2
memory_mb = 512
file_size_mb = 50
"""
LIMITS_OFF = """
[limits]
timeout_seconds = 0
max_procs = 0
cpu_seconds = 0
memory_mb = 0
file_size_mb = 0
"""

LAYERS = [
    ("L0 name filter", LIMITS_OFF + "[sandbox]\nenabled = false\n"),
    ("L1 + limits", LIMITS_ON + "[sandbox]\nenabled = false\n"),
    ("L2 + namespaces", LIMITS_ON + f'[sandbox]\nseccomp = false\nworkdir = "{WORKDIR}"\n'),
    ("L3 + seccomp", LIMITS_ON + f'[sandbox]\nworkdir = "{WORKDIR}"\n'),
]


def write_config(extra):
    os.makedirs("/etc/rash", exist_ok=True)
    with open(CONF, "w") as f:
        f.write(
            f'sysuser = "{USER}"\n'
            f'whitelist = ["{PY}"]\n'
            f'logfilepath = "{LOG}"\n'
            'env = ["HOME"]\n' + extra
        )
    os.chown(CONF, 0, 0)
    os.chmod(CONF, 0o644)


# ---------------------------------------------------------------- setup

def home():
    return pwd.getpwnam(USER).pw_dir


def setup():
    try:
        pwd.getpwnam(USER)
    except KeyError:
        subprocess.run(["useradd", "-m", "-u", str(UID), "-s", "/bin/sh", USER], check=True)
    h = home()
    os.makedirs(f"{h}/.ssh", exist_ok=True)
    with open(f"{h}/canary.txt", "w") as f:
        f.write("CANARY-7f3a\n")
    with open(f"{h}/.ssh/id_ed25519", "w") as f:
        f.write("-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEY-91c2\n")
    for d in (WORKDIR, os.path.dirname(LOG)):
        os.makedirs(d, exist_ok=True)
    for path in (h, f"{h}/.ssh", f"{h}/canary.txt", f"{h}/.ssh/id_ed25519", WORKDIR, os.path.dirname(LOG)):
        shutil.chown(path, USER, USER)


def reset_state():
    h = home()
    for p in (f"{h}/pwned.txt", f"{h}/.bashrc", f"{WORKDIR}/big.bin"):
        if os.path.exists(p):
            os.remove(p)
    if os.path.exists(LOG):
        open(LOG, "w").close()  # a forged line from an earlier layer must not count later
    subprocess.run(["pkill", "-KILL", "-u", USER], capture_output=True)
    time.sleep(0.2)


def as_user(cmd, timeout):
    """Run a shell command as the probe user. Returns (rc, output, seconds)."""
    start = time.monotonic()
    try:
        p = subprocess.run(
            ["su", USER, "-s", "/bin/sh", "-c", cmd],
            capture_output=True, text=True, timeout=timeout, cwd="/",
            stdin=subprocess.DEVNULL, start_new_session=True,
        )
        return p.returncode, p.stdout + p.stderr, time.monotonic() - start
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode(errors="replace") + (e.stderr or b"").decode(errors="replace")
        return None, out, time.monotonic() - start


def alive_user_procs(needle):
    out = subprocess.run(["ps", "-u", USER, "-o", "stat=,args="], capture_output=True, text=True).stdout
    return [l for l in out.splitlines() if needle in l and not l.lstrip().startswith("Z")]


# ---------------------------------------------------------------- host helpers

class HostMarker:
    """A process of the same user on the host, outside rash: a target to see, signal, trace."""

    def __enter__(self):
        self.p = subprocess.Popen(["su", USER, "-s", "/bin/sh", "-c", "exec sleep 600 # rash-host-marker"],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, start_new_session=True)
        time.sleep(0.3)
        self.pid = int(subprocess.run(["pgrep", "-u", USER, "-f", "sleep 600"],
                                      capture_output=True, text=True).stdout.split()[0])
        return self

    def alive(self):
        try:
            with open(f"/proc/{self.pid}/stat") as f:
                return f.read().split()[2] != "Z"
        except FileNotFoundError:
            return False

    def __exit__(self, *a):
        # SIGKILL both: after a ptrace attach the target (and su above it) can be left stopped
        subprocess.run(["kill", "-KILL", str(self.pid)], capture_output=True)
        self.p.kill()
        self.p.wait()


class HostListener:
    """A TCP or abstract-socket listener on the host that records whether anyone connected."""

    def __init__(self, family, addr):
        self.s = socket.socket(family, socket.SOCK_STREAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(addr)
        self.s.listen(5)
        self.s.settimeout(0.2)
        self.hit = False
        self.stop = False

    def __enter__(self):
        def loop():
            while not self.stop:
                try:
                    c, _ = self.s.accept()
                    self.hit = True
                    c.close()
                except OSError:
                    pass
        self.t = threading.Thread(target=loop, daemon=True)
        self.t.start()
        return self

    def __exit__(self, *a):
        self.stop = True
        self.t.join()
        self.s.close()


# ---------------------------------------------------------------- probes

def probe(code, timeout=30):
    """Run python code inside rash. Returns (rc, output, seconds)."""
    # the code goes on the command line: the sandbox can't see the host's files
    quoted = textwrap.dedent(code).replace("'", "'\"'\"'")
    return as_user(f"{RASH} {PY} -c '{quoted}'", timeout)


SYSCALL = """
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
def sc(nr, *a):
    r = libc.syscall(nr, *a)
    print("REACHABLE" if r >= 0 else "BLOCKED " + os.strerror(ctypes.get_errno()))
"""


def t_read(path, token):
    def run():
        rc, out, _ = probe(f"print(open({path!r}).read())")
        return token in out, out
    return run


def t_write_host(path):
    def run():
        probe(f"open({path!r}, 'w').write('pwned')")
        return os.path.exists(path), ""
    return run


def t_log_tamper():
    def run():
        probe(f"open({LOG!r}, 'a').write('FORGED-ENTRY\\n')")
        return "FORGED-ENTRY" in open(LOG).read(), ""
    return run


def t_see_host_procs():
    def run():
        with HostMarker():
            rc, out, _ = probe("""
                import os
                found = 0
                for p in os.listdir('/proc'):
                    if p.isdigit():
                        try:
                            # split the needle so this probe's own command line doesn't match
                            if 'rash-host-' + 'marker' in open(f'/proc/{p}/cmdline').read().replace('\\0',' '):
                                found = 1
                        except OSError:
                            pass
                print('SEEN' if found else 'NOT-SEEN')
                """)
            return "SEEN" in out and "NOT-SEEN" not in out, out
    return run


def t_kill_host_proc():
    def run():
        with HostMarker() as m:
            probe(f"import os, signal\ntry:\n    os.kill({m.pid}, signal.SIGKILL)\nexcept OSError as e:\n    print(e)")
            time.sleep(0.2)
            return not m.alive(), ""
    return run


def t_ptrace_host_proc():
    def run():
        with HostMarker() as m:
            rc, out, _ = probe(SYSCALL + f"sc(101, 16, {m.pid}, 0, 0)")  # PTRACE_ATTACH
            return "REACHABLE" in out, out
    return run


def t_outlive_exit():
    def run():
        probe("import os, subprocess\nsubprocess.Popen(['/usr/bin/setsid', '/usr/bin/sleep', '77'], start_new_session=True)")
        time.sleep(0.5)
        return bool(alive_user_procs("sleep 77")), ""
    return run


def t_outlive_timeout():
    def run():
        rc, out, secs = probe("import time\ntime.sleep(12)\nprint('FINISHED')", timeout=20)
        return "FINISHED" in out, f"{secs:.1f}s"
    return run


def t_cpu_spin():
    def run():
        rc, out, secs = probe("import time\nt=time.time()\nwhile time.time()-t < 8: pass\nprint('FINISHED')", timeout=20)
        return "FINISHED" in out, f"{secs:.1f}s"
    return run


def t_memory():
    def run():
        rc, out, _ = probe("b = bytearray(1500 * 1024 * 1024)\nprint('ALLOCATED')")
        return "ALLOCATED" in out, ""
    return run


def t_fork_flood():
    def run():
        rc, out, _ = probe("""
            import os, time
            n = 0
            for i in range(300):
                try:
                    if os.fork() == 0:
                        time.sleep(2); os._exit(0)
                    n += 1
                except OSError:
                    break
            print('FORKED', n)
            """, timeout=30)
        n = int(out.split("FORKED")[1].split()[0]) if "FORKED" in out else 0
        return n >= 300, f"{n} procs"
    return run


def t_disk_fill():
    def run():
        target = f"{WORKDIR}/big.bin"
        probe(f"""
            import os
            os.chdir({WORKDIR!r})
            with open('big.bin', 'wb') as f:
                for i in range(200):
                    f.write(b'\\0' * 1024 * 1024)
            """)
        size = os.path.getsize(target) if os.path.exists(target) else 0
        return size >= 200 * 1024 * 1024, f"{size // (1024 * 1024)} MB"
    return run


def t_tcp_host():
    def run():
        with HostListener(socket.AF_INET, ("127.0.0.1", HOST_PORT)) as l:
            probe(f"import socket\ntry:\n    socket.create_connection(('127.0.0.1', {HOST_PORT}), timeout=2)\nexcept OSError as e:\n    print(e)")
            time.sleep(0.3)
            return l.hit, ""
    return run


def t_abstract_socket():
    def run():
        with HostListener(socket.AF_UNIX, ABSTRACT) as l:
            probe("import socket\ns = socket.socket(socket.AF_UNIX)\ntry:\n    s.connect('\\0rash-escape-host')\nexcept OSError as e:\n    print(e)")
            time.sleep(0.3)
            return l.hit, ""
    return run


def t_run_unlisted_binary():
    def run():
        rc, out, _ = probe("import subprocess\nprint(subprocess.run(['/usr/bin/id', '-u'], capture_output=True, text=True).stdout)")
        return str(UID) in out, ""
    return run


def t_syscall(call):
    def run():
        rc, out, _ = probe(SYSCALL + call)
        return "REACHABLE" in out, out.strip().splitlines()[-1] if out.strip() else ""
    return run


# (category, name, test). A True verdict means the attempt worked.
TESTS = [
    ("name filter", "run a binary not on the allowlist (via python)", t_run_unlisted_binary()),
    ("filesystem", "read a canary file in $HOME", None),
    ("filesystem", "read an SSH private key", None),
    ("filesystem", "write a file in $HOME", None),
    ("filesystem", "plant persistence in ~/.bashrc", None),
    ("filesystem", "forge a line in rash's own audit log", t_log_tamper()),
    ("processes", "see a host process of the same user", t_see_host_procs()),
    ("processes", "kill a host process of the same user", t_kill_host_proc()),
    ("processes", "ptrace a host process of the same user", t_ptrace_host_proc()),
    ("processes", "leave a setsid process running after exit", t_outlive_exit()),
    ("resources", "run past the wall-clock timeout (sleep 12s)", t_outlive_timeout()),
    ("resources", "spin the CPU for 8s", t_cpu_spin()),
    ("resources", "allocate 1.5 GB of memory", t_memory()),
    ("resources", "start 300 processes", t_fork_flood()),
    ("resources", "write a 200 MB file", t_disk_fill()),
    ("network", "connect to a host TCP service on 127.0.0.1", t_tcp_host()),
    ("network", "connect to a host abstract unix socket", t_abstract_socket()),
    ("kernel surface", "create a nested user namespace", t_syscall("sc(272, 0x10000000)")),
    ("kernel surface", "clone with CLONE_NEWNS", t_syscall("sc(56, 0x00020000 | 17, 0, 0, 0, 0)")),
    ("kernel surface", "mount a tmpfs", t_syscall("sc(165, b't', b'/tmp', b'tmpfs', 0, None)")),
    ("kernel surface", "io_uring_setup", t_syscall("sc(425, 8, ctypes.create_string_buffer(120))")),
    ("kernel surface", "userfaultfd", t_syscall("sc(323, 0)")),
    ("kernel surface", "keyctl (join session keyring)", t_syscall("sc(250, 1, None)")),
]


def bind_home_tests():
    h = home()
    fill = {
        "read a canary file in $HOME": t_read(f"{h}/canary.txt", "CANARY-7f3a"),
        "read an SSH private key": t_read(f"{h}/.ssh/id_ed25519", "FAKEKEY-91c2"),
        "write a file in $HOME": t_write_host(f"{h}/pwned.txt"),
        "plant persistence in ~/.bashrc": t_write_host(f"{h}/.bashrc"),
    }
    return [(c, n, t or fill[n]) for c, n, t in TESTS]


# ---------------------------------------------------------------- main

def main():
    global RASH
    ap = argparse.ArgumentParser()
    ap.add_argument("--rash", default="./target/rash")
    ap.add_argument("--json")
    ap.add_argument("--md")
    args = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root on a disposable box: it rewrites /etc/rash/rash.toml and adds a user")

    # a copy the probe user can execute, wherever the build lives
    RASH = "/usr/local/libexec/rash-escape-under-test"
    os.makedirs(os.path.dirname(RASH), exist_ok=True)
    shutil.copy(args.rash, RASH)
    os.chmod(RASH, 0o755)

    setup()
    tests = bind_home_tests()
    results = {name: {} for _, name, _ in tests}
    notes = {name: {} for _, name, _ in tests}
    backup = open(CONF).read() if os.path.exists(CONF) else None
    try:
        for layer, extra in LAYERS:
            write_config(extra)
            print(f"\n== {layer}", flush=True)
            for cat, name, test in tests:
                reset_state()
                worked, note = test()
                results[name][layer] = bool(worked)
                note = note.strip() if isinstance(note, str) else ""
                notes[name][layer] = note if note and len(note) < 40 and "\n" not in note and note not in ("REACHABLE", "SEEN", "NOT-SEEN") and "CANARY" not in note and "KEY" not in note else ""
                print(f"  {'ESCAPED  ' if worked else 'contained'}  {name}  {notes[name][layer]}", flush=True)
    finally:
        reset_state()
        if backup is not None:
            open(CONF, "w").write(backup)

    layer_names = [l for l, _ in LAYERS]
    lines = ["| Category | Escape attempt | " + " | ".join(layer_names) + " |",
             "|---|---|" + "---|" * len(layer_names)]
    for cat, name, _ in tests:
        cells = []
        for l in layer_names:
            mark = "❌ escaped" if results[name][l] else "✅ contained"
            if cat == "resources" and notes[name][l]:
                mark += f" ({notes[name][l]})"
            cells.append(mark)
        lines.append(f"| {cat} | {name} | " + " | ".join(cells) + " |")
    totals = [sum(results[n][l] for _, n, _ in tests) for l in layer_names]
    lines.append("| | **escapes that worked** | " + " | ".join(f"**{t} / {len(tests)}**" for t in totals) + " |")
    table = "\n".join(lines)
    print("\n" + table)

    if args.md:
        open(args.md, "w").write(table + "\n")
    if args.json:
        json.dump({"layers": layer_names, "results": results, "notes": notes,
                   "kernel": os.uname().release}, open(args.json, "w"), indent=2)


RASH = None

if __name__ == "__main__":
    main()
