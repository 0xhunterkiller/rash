#include "security.h"

#include <stdlib.h>
#include <stdio.h>
#include <pwd.h>
#include <sys/types.h>
#include <unistd.h>
#include <string.h>
#include <sys/resource.h>

static int _set_limit(int resource, long value)
{
    if (value <= 0)
        return 0;
    struct rlimit rl = {.rlim_cur = (rlim_t)value, .rlim_max = (rlim_t)value};
    return setrlimit(resource, &rl);
}

// Runs in the child, before exec. Hard limits are set too, so the command can't raise them back.
int apply_limits(const conf *config)
{
    const long MB = 1024L * 1024L;
    if (_set_limit(RLIMIT_NPROC, config->max_procs) < 0)
        return -1;
    if (_set_limit(RLIMIT_CPU, config->cpu_seconds) < 0)
        return -1;
    if (_set_limit(RLIMIT_AS, config->memory_mb * MB) < 0)
        return -1;
    if (_set_limit(RLIMIT_FSIZE, config->file_size_mb * MB) < 0)
        return -1;
    struct rlimit nocore = {0, 0}; // no core dumps: they could leak memory contents to disk
    if (setrlimit(RLIMIT_CORE, &nocore) < 0)
        return -1;
    return 0;
}

void setenvforchild(int env_count, char **env_names, char **env_values)
{
    if (env_names == NULL)
        return;
    if (env_values == NULL)
        return;
    if (env_count <= 0)
        return;

    for (int i = 0; i < env_count; i++)
    {
        if (env_names[i] == NULL || env_values[i] == NULL)
            continue;
        setenv(env_names[i], env_values[i], 1);
    }
}

void setpathforchild(char *path)
{
    setenv("PATH", path, 1);
}

int check_user(const char *sysuser)
{
    if (sysuser == NULL)
    {
        fprintf(stderr, "please configure a user\n");
        return -1;
    }

    struct passwd *pw = getpwnam(sysuser);
    if (pw == NULL)
    {
        fprintf(stderr, "no such user exists: %s\n", sysuser);
        return -1;
    }
    uid_t uid = pw->pw_uid;
    gid_t gid = pw->pw_gid;

    if (uid < 1000 || gid < 1000)
    {
        fprintf(stderr, "cannot use this user (priviledged user): name: %s, uid: %d, gid: %d\n", sysuser, uid, gid);
        return -1;
    }
    if (getuid() != uid || getgid() != gid)
    {
        fprintf(stderr, "you can only run rash as the user its anchored to [%s]\n", sysuser);
        return -1;
    }
    return 0;
}

int check_whitelist(conf *config, char *command)
{
    int found = 1;
    if (config->wl_size > 0)
    {
        for (int i = 0; i < config->wl_size; i++)
        {
            if (strcmp(config->wl[i], command) == 0)
            {
                found = 0;
                break;
            }
        }
    }
    return found;
}
