#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <time.h>
#include "config.h"
#include "security.h"
#include "logging.h"

// default stack size = 8MB
#define CONTAINER_STACK_SIZE (1024 * 1024 * 8)
#define RASH_EXIT_FAILURE 125

extern char **environ;

int rashproc(void *arg)
{
    conf *rash_config = (conf *)arg;

    // own process group, so a timeout can kill the command and everything it forked
    if (setpgid(0, 0) < 0 || apply_limits(rash_config) < 0)
    {
        perror("rash: could not apply limits");
        exit(RASH_EXIT_FAILURE);
    }

    environ = NULL;
    setenvforchild(rash_config->env_count, rash_config->env_names, rash_config->env_values);
    if (rash_config->path != NULL)
    {
        setpathforchild(rash_config->path);
        execvp(rash_config->command, rash_config->command_args);
    }
    else
    {
        execv(rash_config->command, rash_config->command_args);
    }
    perror("rash");
    exit(errno == ENOENT ? 127 : 126);
}

// Wait for the child, killing its whole process group once the timeout passes.
// Returns waitpid's result; *timed_out is set if rash had to kill it.
static pid_t wait_with_timeout(pid_t child, int *status, long timeout_seconds, int *timed_out)
{
    *timed_out = 0;
    if (timeout_seconds <= 0)
        return waitpid(child, status, 0);

    struct timespec start, now, tick = {0, 10 * 1000 * 1000}; // poll every 10ms
    clock_gettime(CLOCK_MONOTONIC, &start);
    const long long limit_ns = (long long)timeout_seconds * 1000000000LL;
    for (;;)
    {
        pid_t r = waitpid(child, status, WNOHANG);
        if (r != 0)
            return r;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long long elapsed_ns = (now.tv_sec - start.tv_sec) * 1000000000LL + (now.tv_nsec - start.tv_nsec);
        if (elapsed_ns >= limit_ns)
        {
            *timed_out = 1;
            kill(-child, SIGKILL);
            return waitpid(child, status, 0);
        }
        nanosleep(&tick, NULL);
    }
}

int main(int argc, char *argv[])
{

    int retval = RASH_EXIT_FAILURE;
    char workdir[512], configfile[512];

    if (argc < 2)
    {
        fprintf(stderr, "USAGE: rash <command>\n");
        goto clear_0;
    }

    // set working directory
    strcpy(workdir, "/etc/rash");

    // set config file path
    strcpy(configfile, workdir);
    strcat(configfile, "/rash.toml");

    // parse the config file
    conf rash_config = parse_config(configfile);
    if (!rash_config.parse_success)
    {
        fprintf(stderr, "config failed to load: %s\n", rash_config.parser_feedback);
        goto clear_1;
    }

    // log: open log file securely
    int log_fd = open(rash_config.logfilepath, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (log_fd < 0)
    {
        fprintf(stderr, "coudn't open log file\n");
        fprintf(stderr, "as uid=%d gid=%d\n", getuid(), getgid());
        perror("rash");
        goto clear_1;
    }
    FILE *log = fdopen(log_fd, "ae");
    if (log == NULL)
    {
        fprintf(stderr, "coudn't open log file\n");
        fprintf(stderr, "as uid=%d gid=%d\n", getuid(), getgid());
        perror("rash");
        goto clear_1;
    }

    // security: check if user === user named in config
    if (check_user(rash_config.sysuser) < 0)
    {
        write_log(log, "check user failed");
        goto clear_2;
    }

    // security: check whitelist to see if the command is allowed
    if (check_whitelist(&rash_config, argv[1]))
    {
        fprintf(stderr, "this command is not allowed: %s\n", argv[1]);
        write_log(log, "tried to run an unknown command: %s", argv[1]);
        goto clear_2;
    }

    // clone and run the command
    rash_config.command = argv[1];
    rash_config.command_args = &argv[1];

    if (rash_config.path == NULL && rash_config.command[0] != '/')
    {
        write_log(log, "PATH was NULL, non-absolute path command was rejected -- please check config!");
        fprintf(stderr, "PATH is NULL, and command is not an absolute path\n");
        goto clear_2;
    }

    char *c_stack = malloc(CONTAINER_STACK_SIZE);
    int status;
    if (c_stack == NULL)
        goto clear_all;

    pid_t childpid = clone(rashproc, c_stack + CONTAINER_STACK_SIZE, SIGCHLD, (void *)&rash_config);

    if (childpid == -1)
    {
        write_log(log, "failed to clone a new process");
        perror("rash");
        goto clear_all;
    }

    // also set the group from the parent side, so a kill can't race the child's setpgid
    setpgid(childpid, childpid);

    // handle exit
    int timed_out = 0;
    if (wait_with_timeout(childpid, &status, rash_config.timeout_seconds, &timed_out) == -1)
    {
        write_log(log, "waitpid failed");
        perror("rash");
        fprintf(stderr, "waitpid failed\n");
        goto clear_all;
    }

    // nothing the command started may outlive it: reap stragglers left in its process group
    kill(-childpid, SIGKILL);

    if (WIFEXITED(status))
    {
        retval = WEXITSTATUS(status);
    }
    else if (WIFSIGNALED(status))
    {
        retval = 128 + WTERMSIG(status);
    }
    else
    {
        retval = RASH_EXIT_FAILURE; // catch all: rash couldn't tell what happened
    }

    if (timed_out)
    {
        fprintf(stderr, "rash: command timed out after %lds and was killed\n", rash_config.timeout_seconds);
        write_log(log, "timed out after %lds: %s", rash_config.timeout_seconds, argv[1]);
    }

    write_log(log, "ran %s with exit status %d", argv[1], retval);

clear_all:
    free(c_stack);
clear_2:
    fclose(log);
    close(log_fd);
clear_1:
    free_config(rash_config);
clear_0:
    return retval;
}
