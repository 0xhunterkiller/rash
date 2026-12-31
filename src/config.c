#include "config.h"

#include <stdbool.h>
#include <stdio.h>
#include <tomlc17.h>
#include <string.h>
#include <stdlib.h>

void _rashconf_pop_sysuser(conf *config, toml_result_t result)
{
    toml_datum_t config_sysuser = toml_get(result.toptab, "sysuser");

    if (config_sysuser.type == TOML_STRING)
    {
        config->sysuser = malloc(sizeof(char) * (strlen(config_sysuser.u.s) + 1));
        strcpy(config->sysuser, config_sysuser.u.s);
    }
    else
    {
        config->sysuser = NULL;
    }
}

void _rashconf_pop_whitelist(conf *config, toml_result_t result)
{
    toml_datum_t whitelist = toml_get(result.toptab, "whitelist");

    if (whitelist.type == TOML_ARRAY)
    {
        config->wl = malloc(whitelist.u.arr.size * sizeof(char *));
        
        int wlc = 0;
        for (int i = 0; i < whitelist.u.arr.size; i++)
        {
            toml_datum_t command = whitelist.u.arr.elem[i];
            if (command.type == TOML_STRING)
            {
                config->wl[wlc] = malloc((strlen(command.u.s) + 1) * sizeof(char));
                strcpy(config->wl[wlc], command.u.s);
                wlc+=1;
            }
        }
        config->wl_size = wlc;
    }
    else
    {
        config->wl = NULL;
        config->wl_size = 0;
    }
}

void _rashconf_pop_allowedenv(conf *config, toml_result_t result)
{
    toml_datum_t env_specs = toml_get(result.toptab, "env");

    if (env_specs.type == TOML_ARRAY)
    {

        char **env_names = malloc((env_specs.u.arr.size) * sizeof(char *));
        char **env_values = malloc((env_specs.u.arr.size) * sizeof(char *));

        int ec = 0;

        for (int i = 0; i < env_specs.u.arr.size; i++)
        {
            toml_datum_t envvarname = env_specs.u.arr.elem[i];
            if (envvarname.type == TOML_STRING)
            {
                char *tmp = getenv(envvarname.u.s);
                if (tmp == NULL || strcmp(envvarname.u.s, "PATH") == 0)
                    continue;
                env_names[ec] = malloc((strlen(envvarname.u.s) + 1) * sizeof(char));
                env_values[ec] = malloc((strlen(tmp) + 1) * sizeof(char));
                strcpy(env_names[ec], envvarname.u.s);
                strcpy(env_values[ec], tmp);
                ec += 1;
            }
        }
        config->env_count = ec;
        config->env_names = env_names;
        config->env_values = env_values;
    }
    else
    {
        config->env_count = 0;
        config->env_names = NULL;
        config->env_values = NULL;
    }
}

void _rashconf_pop_path(conf *config, toml_result_t result)
{
    toml_datum_t path_spec = toml_get(result.toptab, "syspath");
    if (path_spec.type == TOML_STRING)
    {
        config->path = malloc(sizeof(char) * (strlen(path_spec.u.s) + 1));
        strcpy(config->path, path_spec.u.s);
    }
    else
    {
        config->path = NULL;
    }
}

void _rashconf_pop_logfilepath(conf *config, toml_result_t result)
{
    toml_datum_t path_spec = toml_get(result.toptab, "logfilepath");
    if (path_spec.type == TOML_STRING)
    {
        config->logfilepath = malloc(sizeof(char) * (strlen(path_spec.u.s) + 1));
        strcpy(config->logfilepath, path_spec.u.s);
    }
    else
    {
        config->logfilepath = NULL;
    }
}

static long _rashconf_limit(toml_datum_t limits, const char *key, long fallback, bool *bad)
{
    toml_datum_t v = toml_get(limits, key);
    if (v.type == TOML_UNKNOWN)
        return fallback;
    if (v.type != TOML_INT64 || v.u.int64 < 0)
    {
        *bad = true;
        return fallback;
    }
    return (long)v.u.int64;
}

// Defaults are on (fail safe): a config without [limits] still gets bounded children.
bool _rashconf_pop_limits(conf *config, toml_result_t result)
{
    config->timeout_seconds = 60;
    config->max_procs = 64;
    config->cpu_seconds = 30;
    config->memory_mb = 1024;
    config->file_size_mb = 100;

    toml_datum_t limits = toml_get(result.toptab, "limits");
    if (limits.type == TOML_UNKNOWN)
        return true;
    if (limits.type != TOML_TABLE)
        return false;

    bool bad = false;
    config->timeout_seconds = _rashconf_limit(limits, "timeout_seconds", config->timeout_seconds, &bad);
    config->max_procs = _rashconf_limit(limits, "max_procs", config->max_procs, &bad);
    config->cpu_seconds = _rashconf_limit(limits, "cpu_seconds", config->cpu_seconds, &bad);
    config->memory_mb = _rashconf_limit(limits, "memory_mb", config->memory_mb, &bad);
    config->file_size_mb = _rashconf_limit(limits, "file_size_mb", config->file_size_mb, &bad);
    return !bad;
}

static bool _rashconf_bool(toml_datum_t table, const char *key, bool fallback, bool *bad)
{
    toml_datum_t v = toml_get(table, key);
    if (v.type == TOML_UNKNOWN)
        return fallback;
    if (v.type != TOML_BOOLEAN)
    {
        *bad = true;
        return fallback;
    }
    return v.u.boolean;
}

// Defaults are on (fail safe): no [sandbox] table means full isolation, no network.
bool _rashconf_pop_sandbox(conf *config, toml_result_t result)
{
    config->sandbox = true;
    config->network = false;
    config->seccomp = true;
    config->workdir = NULL;

    toml_datum_t sb = toml_get(result.toptab, "sandbox");
    if (sb.type == TOML_UNKNOWN)
        return true;
    if (sb.type != TOML_TABLE)
        return false;

    bool bad = false;
    config->sandbox = _rashconf_bool(sb, "enabled", true, &bad);
    config->network = _rashconf_bool(sb, "network", false, &bad);
    config->seccomp = _rashconf_bool(sb, "seccomp", true, &bad);

    toml_datum_t wd = toml_get(sb, "workdir");
    if (wd.type == TOML_STRING)
    {
        if (wd.u.s[0] != '/' || strstr(wd.u.s, "..") != NULL)
            return false;
        config->workdir = strdup(wd.u.s);
    }
    else if (wd.type != TOML_UNKNOWN)
    {
        return false;
    }
    return !bad;
}

conf parse_config(char *configfilepath)
{
    conf rash_config = {0};

    FILE *fp = fopen(configfilepath, "r");
    toml_result_t result = toml_parse_file(fp);
    if (fp != NULL)
        fclose(fp);

    rash_config.parse_success = true;
    strcpy(rash_config.parser_feedback, "");

    if (!result.ok)
    {
        rash_config.parse_success = result.ok;
        strcpy(rash_config.parser_feedback, result.errmsg);
        toml_free(result);
        return rash_config;
    }

    // Get SysUser
    _rashconf_pop_sysuser(&rash_config, result);

    // Get Whitelist
    _rashconf_pop_whitelist(&rash_config, result);

    // Get Allowed Env
    _rashconf_pop_allowedenv(&rash_config, result);

    // Get Path
    _rashconf_pop_path(&rash_config, result);

    // Get LogFilePath
    _rashconf_pop_logfilepath(&rash_config, result);

    // Get Limits
    if (!_rashconf_pop_limits(&rash_config, result))
    {
        rash_config.parse_success = false;
        strcpy(rash_config.parser_feedback, "[limits] must be a table of non-negative integers");
    }

    // Get Sandbox
    if (!_rashconf_pop_sandbox(&rash_config, result))
    {
        rash_config.parse_success = false;
        strcpy(rash_config.parser_feedback, "[sandbox] needs booleans enabled/network/seccomp and an absolute workdir");
    }

    toml_free(result);
    return rash_config;
}

void free_config(conf rash_config)
{
    if (rash_config.sysuser != NULL)
    {
        free(rash_config.sysuser);
    }

    if (rash_config.path != NULL)
    {
        free(rash_config.path);
    }

    if (rash_config.logfilepath != NULL)
    {
        free(rash_config.logfilepath);
    }

    free(rash_config.workdir);


    for (int i = 0; i < rash_config.wl_size; i++)
    {
        free(rash_config.wl[i]);
    }
    free(rash_config.wl);
    
    for (int i = 0; i < rash_config.env_count; i++)
    {
        free(rash_config.env_names[i]);
        free(rash_config.env_values[i]);
    }
    free(rash_config.env_names);
    free(rash_config.env_values);
}