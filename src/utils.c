/**
 * src/utils.c — 安全工具函数
 */

#include "fts.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#ifdef __linux__
#include <bsd/stdlib.h>
#endif

/* ──── 安全内存分配 ──── */

void *safe_malloc(size_t size)
{
    void *p = malloc(size);
    if (!p) {
        fprintf(stderr, "FATAL: malloc(%zu) failed\n", size);
        abort();
    }
    return p;
}

void *safe_calloc(size_t nmemb, size_t size)
{
    void *p = calloc(nmemb, size);
    if (!p) {
        fprintf(stderr, "FATAL: calloc(%zu, %zu) failed\n", nmemb, size);
        abort();
    }
    return p;
}

char *safe_strdup(const char *s)
{
    if (!s) return NULL;
    char *d = strdup(s);
    if (!d) {
        fprintf(stderr, "FATAL: strdup failed\n");
        abort();
    }
    return d;
}

/* ──── 安全字符串操作 ──── */

void safe_strncpy(char *dst, const char *src, size_t dst_size)
{
    if (!dst || !src || dst_size == 0) return;
    strncpy(dst, src, dst_size - 1);
    dst[dst_size - 1] = '\0';
}

int safe_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    if (!buf || !fmt || size == 0) return -1;

    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, size, fmt, ap);
    va_end(ap);

    if (n < 0 || (size_t)n >= size) {
        buf[size - 1] = '\0';
    }

    return n;
}

/* ──── 日志 ──── */

void log_message(const char *level, const char *fmt, ...)
{
    if (!level || !fmt) return;

    va_list ap;
    va_start(ap, fmt);

    time_t now = time(NULL);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", localtime(&now));

    fprintf(stderr, "[%s] %-6s - ", ts, level);
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");

    va_end(ap);
}

/* ──── CSPRNG Token ──── */

void generate_crypto_token(unsigned char *buf, size_t len)
{
    arc4random_buf(buf, len);
}

/* ──── Constant-time 比较 ──── */

int constant_time_compare(const unsigned char *a, const unsigned char *b, size_t len)
{
    unsigned char result = 0;
    for (size_t i = 0; i < len; i++)
        result |= a[i] ^ b[i];
    return result == 0 ? 1 : 0;
}

/* ──── 文件名校验 ──── */

int validate_filename(const char *name)
{
    if (!name || *name == '\0') return 0;

    size_t len = strlen(name);
    if (len > 255) return 0;

    for (size_t i = 0; i < len; i++) {
        char c = name[i];
        if (isalnum((unsigned char)c)) continue;
        if (c == '.' || c == '-' || c == '_') continue;
        return 0;
    }
    return 1;
}

/* ──── 路径校验 ──── */

int validate_path(const char *base, const char *relative,
                  char *resolved, size_t resolved_size)
{
    (void)base;
    (void)relative;
    (void)resolved;
    (void)resolved_size;
    return -1; /* 由 file_handler.c 中的 resolve_and_validate_path 实现 */
}

/* ──── 安全的数字解析 ──── */

int safe_parse_long(const char *str, long *out)
{
    if (!str || !out) return 0;

    char *end = NULL;
    errno = 0;
    long val = strtol(str, &end, 10);

    if (errno == ERANGE) return 0;
    if (end == str || *end != '\0') return 0;  /* 非纯数字 */
    if (str == end) return 0;

    *out = val;
    return 1;
}

int safe_parse_size(const char *str, size_t *out)
{
    if (!str || !out) return 0;

    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(str, &end, 10);

    if (errno == ERANGE) return 0;
    if (end == str || *end != '\0') return 0;
    if (val > SIZE_MAX) return 0;

    *out = (size_t)val;
    return 1;
}
