#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/string.h>
#include <linux/types.h>

#include "feature/hide_list.h"
#include "klog.h" // IWYU pragma: keep

/*
 * Extra names are exact matches, not substrings: a user-supplied name must
 * equal the whole module name or symbol token. This keeps "foo" from hiding
 * "foobar" and lets the two fixed prefixes in hide_kallsyms stay untouched.
 */

#define HIDE_LIST_MAX 16

static char hide_modules_buf[512] = "";
module_param_string(hide_modules, hide_modules_buf, sizeof(hide_modules_buf), 0);

static char hide_symbols_buf[512] = "";
module_param_string(hide_symbols, hide_symbols_buf, sizeof(hide_symbols_buf), 0);

static char *hide_modules[HIDE_LIST_MAX];
static int hide_module_count;
static char *hide_symbols[HIDE_LIST_MAX];
static int hide_symbol_count;

static int split_names(char *buf, char **out, int max)
{
    char *p = buf;
    char *token;
    int count = 0;

    while ((token = strsep(&p, ",")) != NULL) {
        size_t len;

        while (*token == ' ' || *token == '\t')
            token++;

        len = strlen(token);
        while (len > 0 && (token[len - 1] == ' ' || token[len - 1] == '\t'))
            len--;
        token[len] = '\0';

        if (!len)
            continue;

        if (count >= max) {
            pr_warn("hide_list: more than %d names, extra entries ignored\n", max);
            break;
        }

        out[count++] = token;
    }

    return count;
}

void __init ksu_hide_list_init(void)
{
    hide_module_count = split_names(hide_modules_buf, hide_modules, HIDE_LIST_MAX);
    hide_symbol_count = split_names(hide_symbols_buf, hide_symbols, HIDE_LIST_MAX);

    if (hide_module_count)
        pr_info("hide_list: %d extra module names\n", hide_module_count);
    if (hide_symbol_count)
        pr_info("hide_list: %d extra symbol names\n", hide_symbol_count);
}

static bool name_matches(const char *name, size_t len, const char *candidate)
{
    size_t candidate_len = strlen(candidate);

    /* Accept "foo.ko" in the parameter even though /proc/modules prints "foo". */
    if (candidate_len > 3 && !strcmp(candidate + candidate_len - 3, ".ko"))
        candidate_len -= 3;

    return candidate_len == len && !memcmp(name, candidate, len);
}

bool ksu_hide_extra_module_name(const char *name, size_t len)
{
    int i;

    if (!name || !len)
        return false;

    for (i = 0; i < hide_module_count; i++) {
        if (name_matches(name, len, hide_modules[i]))
            return true;
    }

    return false;
}

/*
 * kallsyms 里的符号常带编译器后缀：foo.isra.0、foo.constprop.0、foo.cold、
 * foo.llvm.12345。用户填 foo 时这些派生符号同样属于该函数的代码，必须一起隐藏，
 * 否则连同前缀固定规则之外的自定义符号仍会漏出。
 */
static bool symbol_matches(const char *name, size_t len, const char *candidate)
{
    size_t candidate_len = strlen(candidate);

    if (candidate_len == len && !memcmp(name, candidate, len))
        return true;

    return len > candidate_len && !memcmp(name, candidate, candidate_len) &&
           name[candidate_len] == '.';
}

bool ksu_hide_extra_symbol_name(const char *name, size_t len)
{
    int i;

    if (!name || !len)
        return false;

    for (i = 0; i < hide_symbol_count; i++) {
        if (symbol_matches(name, len, hide_symbols[i]))
            return true;
    }

    return false;
}
