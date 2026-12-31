#ifndef RASH_FILTER_H
#define RASH_FILTER_H

// Child side, last step before exec: install the seccomp filter.
// Needs no_new_privs to be set first.
int install_syscall_filter(void);

#endif // RASH_FILTER_H
