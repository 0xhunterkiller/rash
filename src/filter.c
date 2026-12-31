// A seccomp-BPF denylist for the sandboxed command.
//
// The namespaces decide what the command can see; this decides which kernel
// interfaces it can reach. Denied calls fail with EPERM (not a kill), so a
// blocked attempt shows up as an ordinary error the caller can log and count.
// The list targets syscalls that escape or reconfigure the sandbox, inspect
// other processes, or are common kernel-exploit entry points.

#include "filter.h"

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#if defined(__x86_64__)
#define RASH_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define RASH_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "rash's syscall filter supports x86_64 and aarch64 only"
#endif

#define X32_SYSCALL_BIT 0x40000000

static const int denied[] = {
    // reconfiguring or leaving the sandbox
    __NR_mount, __NR_umount2, __NR_pivot_root, __NR_chroot, __NR_unshare, __NR_setns,
#ifdef __NR_open_tree
    __NR_open_tree, __NR_move_mount, __NR_fsopen, __NR_fsconfig, __NR_fsmount, __NR_fspick,
#endif
#ifdef __NR_mount_setattr
    __NR_mount_setattr,
#endif
    __NR_open_by_handle_at, __NR_name_to_handle_at,
    // looking into or controlling other processes
    __NR_ptrace, __NR_process_vm_readv, __NR_process_vm_writev,
#ifdef __NR_pidfd_getfd
    __NR_pidfd_getfd,
#endif
    __NR_kcmp,
    // kernel attack surface with no use for an agent command
    __NR_bpf, __NR_perf_event_open, __NR_userfaultfd, __NR_keyctl, __NR_add_key, __NR_request_key,
    __NR_io_uring_setup, __NR_io_uring_enter, __NR_io_uring_register,
    __NR_fanotify_init, __NR_syslog, __NR_vhangup,
    // host administration
    __NR_init_module, __NR_finit_module, __NR_delete_module, __NR_kexec_load,
#ifdef __NR_kexec_file_load
    __NR_kexec_file_load,
#endif
    __NR_reboot, __NR_swapon, __NR_swapoff, __NR_acct, __NR_quotactl,
    __NR_settimeofday, __NR_clock_settime, __NR_clock_adjtime, __NR_adjtimex,
    __NR_sethostname, __NR_setdomainname,
#ifdef __NR_iopl
    __NR_iopl, __NR_ioperm,
#endif
};

#define N_DENIED (sizeof(denied) / sizeof(denied[0]))

#define LOAD_NR BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr))
#define LOAD_ARG_LO(i) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[i]))
#define RET(v) BPF_STMT(BPF_RET | BPF_K, (v))
#define DENY RET(SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))
#define ALLOW RET(SECCOMP_RET_ALLOW)

int install_syscall_filter(void)
{
    // header (arch checks) + one compare/deny pair per syscall + special cases + allow
    struct sock_filter prog[8 + 2 * N_DENIED + 16];
    size_t n = 0;

    // 1. wrong architecture: kill (a 32-bit or x32 entry would bypass the numbers below)
    prog[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, RASH_AUDIT_ARCH, 1, 0);
    prog[n++] = (struct sock_filter)RET(SECCOMP_RET_KILL_PROCESS);
    prog[n++] = (struct sock_filter)LOAD_NR;
#if defined(__x86_64__)
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, 0, 1);
    prog[n++] = (struct sock_filter)RET(SECCOMP_RET_KILL_PROCESS);
#endif

    // 2. plain denylist
    for (size_t i = 0; i < N_DENIED; i++)
    {
        prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, denied[i], 0, 1);
        prog[n++] = (struct sock_filter)DENY;
    }

    // 3. clone3 passes flags in memory, which BPF can't read: say ENOSYS so libc
    //    falls back to clone(), whose flags we can check
#ifdef __NR_clone3
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1);
    prog[n++] = (struct sock_filter)RET(SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA));
#endif

    // 4. clone() that asks for any new namespace (flags are the low 32 bits of arg 0)
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 4);
    prog[n++] = (struct sock_filter)LOAD_ARG_LO(0);
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K,
                                             CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET |
                                                 CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP,
                                             0, 1);
    prog[n++] = (struct sock_filter)DENY;
    prog[n++] = (struct sock_filter)ALLOW;

    // 5. ioctl(TIOCSTI / TIOCLINUX): typing into the controlling terminal
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioctl, 0, 5);
    prog[n++] = (struct sock_filter)LOAD_ARG_LO(1);
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TIOCSTI, 2, 0);
    prog[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TIOCLINUX, 1, 0);
    prog[n++] = (struct sock_filter)ALLOW;
    prog[n++] = (struct sock_filter)DENY;

    prog[n++] = (struct sock_filter)ALLOW;

    struct sock_fprog fprog = {.len = (unsigned short)n, .filter = prog};
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog) < 0)
    {
        perror("rash: install syscall filter");
        return -1;
    }
    return 0;
}
