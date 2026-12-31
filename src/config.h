#ifndef RASH_CONFIG_H
#define RASH_CONFIG_H

#include <stdbool.h>

typedef struct Configuration {
    bool parse_success;
    char parser_feedback[200];

    char *command;
    char **command_args;

    int wl_size;
    char **wl;

    int env_count;
    char **env_names;
    char **env_values;

    char *path;
    char *logfilepath;

    char *sysuser;

    // [limits] -- 0 means "no limit" for that resource
    long timeout_seconds; // wall-clock; child's process group is SIGKILLed after this
    long max_procs;       // RLIMIT_NPROC (counts every process of the anchored user)
    long cpu_seconds;     // RLIMIT_CPU
    long memory_mb;       // RLIMIT_AS
    long file_size_mb;    // RLIMIT_FSIZE
} conf;

conf parse_config(char *configfilepath);

void free_config(conf rash_config);

#endif // RASH_CONFIG_H