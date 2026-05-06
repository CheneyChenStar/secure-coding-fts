/**
 * src/logger.c — 日志输出（安全版本）
 *
 * 与 utils.c 的 log_message() 配合使用。
 * 本模块提供额外的日志级别控制和文件输出功能。
 */

#include "fts.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>

typedef enum {
    LOG_DEBUG = 0,
    LOG_INFO,
    LOG_WARN,
    LOG_ERROR,
    LOG_SECURITY,
} log_level_t;

static log_level_t g_min_level = LOG_DEBUG;
static FILE       *g_log_file = NULL;

static const char *level_name(log_level_t level)
{
    switch (level) {
    case LOG_DEBUG:    return "DEBUG";
    case LOG_INFO:     return "INFO";
    case LOG_WARN:     return "WARN";
    case LOG_ERROR:    return "ERROR";
    case LOG_SECURITY: return "SECURITY";
    default:           return "UNKNOWN";
    }
}

void logger_set_level(log_level_t level)
{
    g_min_level = level;
}

int logger_init_file(const char *path)
{
    g_log_file = fopen(path, "a");
    return g_log_file ? 0 : -1;
}

void logger_close(void)
{
    if (g_log_file) {
        fclose(g_log_file);
        g_log_file = NULL;
    }
}

void logger_write(log_level_t level, const char *fmt, ...)
{
    if (level < g_min_level) return;
    if (!fmt) return;

    va_list ap;
    va_start(ap, fmt);

    time_t now = time(NULL);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", localtime(&now));

    /* 写入 stderr */
    fprintf(stderr, "[%s] %-8s - ", ts, level_name(level));
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
    vfprintf(stderr, fmt, ap);
#pragma GCC diagnostic pop
    fprintf(stderr, "\n");

    /* 写入日志文件 */
    if (g_log_file) {
        va_end(ap);
        va_start(ap, fmt);
        fprintf(g_log_file, "[%s] %-8s - ", ts, level_name(level));
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
        vfprintf(g_log_file, fmt, ap);
#pragma GCC diagnostic pop
        fprintf(g_log_file, "\n");
        fflush(g_log_file);
    }

    va_end(ap);
}
