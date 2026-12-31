#include "isolate.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

// Staging point for the new root. It sits on a fresh tmpfs inside our private
// mount namespace, so nothing here is visible outside the sandbox.
#define NEWROOT "/tmp"

static const char *default_ro_paths[] = {"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", NULL};
static const char *dev_nodes[] = {"null", "zero", "full", "random", "urandom", "tty", NULL};

int sandbox_clone_flags(const conf *config)
{
    if (!config->sandbox)
        return 0;
    int flags = CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS;
    if (!config->network)
        flags |= CLONE_NEWNET; // a new net namespace has only a downed loopback
    return flags;
}

static int write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n == (ssize_t)strlen(text) ? 0 : -1;
}

int sandbox_write_id_maps(pid_t child)
{
    char path[64], map[64];

    // map only our own ids, one to one: inside, the command is the same unprivileged user
    snprintf(path, sizeof path, "/proc/%d/uid_map", child);
    snprintf(map, sizeof map, "%d %d 1\n", getuid(), getuid());
    if (write_file(path, map) < 0)
        return -1;

    snprintf(path, sizeof path, "/proc/%d/setgroups", child);
    if (write_file(path, "deny") < 0)
        return -1;

    snprintf(path, sizeof path, "/proc/%d/gid_map", child);
    snprintf(map, sizeof map, "%d %d 1\n", getgid(), getgid());
    return write_file(path, map);
}

// mkdir -p, relative to an existing base
static int mkdirs(const char *path)
{
    char buf[PATH_MAX];
    if (snprintf(buf, sizeof buf, "%s", path) >= (int)sizeof buf)
        return -1;
    for (char *p = buf + 1; *p; p++)
    {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0755) < 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    return (mkdir(buf, 0755) < 0 && errno != EEXIST) ? -1 : 0;
}

// Flags the kernel locks on a mount inherited from a more privileged namespace.
// A remount must keep them, or it fails with EPERM.
static unsigned long locked_flags(const char *path)
{
    struct statvfs sv;
    unsigned long f = 0;
    if (statvfs(path, &sv) < 0)
        return 0;
    if (sv.f_flag & ST_NOSUID)
        f |= MS_NOSUID;
    if (sv.f_flag & ST_NODEV)
        f |= MS_NODEV;
    if (sv.f_flag & ST_NOEXEC)
        f |= MS_NOEXEC;
    if (sv.f_flag & ST_NOATIME)
        f |= MS_NOATIME;
    if (sv.f_flag & ST_NODIRATIME)
        f |= MS_NODIRATIME;
    if (sv.f_flag & ST_RELATIME)
        f |= MS_RELATIME;
    return f;
}

static int bind_into_root(const char *src, int readonly)
{
    char dst[PATH_MAX];
    struct stat st;

    if (lstat(src, &st) < 0)
        return errno == ENOENT ? 0 : -1; // a missing optional path is fine
    if (snprintf(dst, sizeof dst, NEWROOT "%s", src) >= (int)sizeof dst)
        return -1;

    if (S_ISLNK(st.st_mode))
    {
        // e.g. /bin -> usr/bin on merged-/usr systems: recreate the link
        char target[PATH_MAX];
        ssize_t n = readlink(src, target, sizeof target - 1);
        if (n < 0)
            return -1;
        target[n] = '\0';
        return symlink(target, dst);
    }

    if (S_ISDIR(st.st_mode))
    {
        if (mkdirs(dst) < 0)
            return -1;
    }
    else
    {
        int fd = open(dst, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
        if (fd < 0)
            return -1;
        close(fd);
    }

    if (mount(src, dst, NULL, MS_BIND | MS_REC, NULL) < 0)
        return -1;
    if (readonly && mount(NULL, dst, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | locked_flags(dst), NULL) < 0)
        return -1;
    return 0;
}

#define TRY(step, what)                                    \
    do                                                     \
    {                                                      \
        if ((step) < 0)                                    \
        {                                                  \
            fprintf(stderr, "rash: sandbox: %s: ", what);  \
            perror(NULL);                                  \
            return -1;                                     \
        }                                                  \
    } while (0)

int sandbox_enter(const conf *config)
{
    if (!config->sandbox)
        return 0;

    // no mount events leak back to the host
    TRY(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "make mounts private");
    TRY(mount("tmpfs", NEWROOT, "tmpfs", MS_NOSUID | MS_NODEV, "size=1m,mode=0755"), "mount new root");

    for (const char **p = default_ro_paths; *p; p++)
        TRY(bind_into_root(*p, 1), *p);

    // fresh, private /tmp
    TRY(mkdir(NEWROOT "/tmp", 01777), "mkdir /tmp");
    TRY(mount("tmpfs", NEWROOT "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=1777"), "mount /tmp");

    // a /proc that shows only this sandbox's processes
    TRY(mkdir(NEWROOT "/proc", 0555), "mkdir /proc");
    TRY(mount("proc", NEWROOT "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL), "mount /proc");

    // a minimal /dev: just the harmless character devices
    TRY(mkdir(NEWROOT "/dev", 0755), "mkdir /dev");
    TRY(mount("tmpfs", NEWROOT "/dev", "tmpfs", MS_NOSUID | MS_NOEXEC, "size=64k,mode=0755"), "mount /dev");
    for (const char **d = dev_nodes; *d; d++)
    {
        char src[64];
        snprintf(src, sizeof src, "/dev/%s", *d);
        if (access(src, F_OK) == 0)
            TRY(bind_into_root(src, 0), src);
    }

    // the one writable place the admin chose
    if (config->workdir != NULL)
        TRY(bind_into_root(config->workdir, 0), "bind workdir");

    // swap roots and drop the old one entirely
    TRY(chdir(NEWROOT), "chdir new root");
    TRY(syscall(SYS_pivot_root, ".", "."), "pivot_root");
    TRY(umount2(".", MNT_DETACH), "detach old root");
    TRY(chdir("/"), "chdir /");
    TRY(mount(NULL, "/", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL), "make root read-only");

    TRY(chdir(config->workdir != NULL ? config->workdir : "/tmp"), "chdir workdir");
    TRY(sethostname("rash", 4), "sethostname");
    return 0;
}
