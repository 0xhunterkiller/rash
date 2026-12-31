#ifndef RASH_ISOLATE_H
#define RASH_ISOLATE_H

#include <sys/types.h>
#include "config.h"

// clone() flags for the configured sandbox (0 when the sandbox is off).
int sandbox_clone_flags(const conf *config);

// Parent side: give the child's user namespace a one-to-one map of our own uid/gid.
int sandbox_write_id_maps(pid_t child);

// Child side, before exec: build a minimal read-only root and pivot into it.
int sandbox_enter(const conf *config);

#endif // RASH_ISOLATE_H
