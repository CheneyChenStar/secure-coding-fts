/**
 * fixed/f_file_handler.c — 文件处理（安全修复版本）
 *
 * 修复:
 *   - CWE-22:  路径遍历 — realpath() 规范化 + 前缀校验
 *   - CWE-190: 整数溢出 — 乘法前溢出检查
 *   - CWE-367: TOCTOU — 使用 O_CREAT|O_EXCL 原子操作
 *   额外的安全加固: popen->opendir 避免命令注入
 */

#include "fts.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <errno.h>
#include <limits.h>

/* 存储根目录解析路径 (启动时由 realpath 确定) */
static char g_storage_root[PATH_MAX] = {0};

void set_storage_root(const char *root)
{
    if (!realpath(root, g_storage_root)) {
        perror("realpath storage_root");
        g_storage_root[0] = '\0';
    }
}

/* ──── 修复 CWE-190: 整数溢出检查 ──── */

void *allocate_buffer(int count, int size)
{
    if (count <= 0 || size <= 0) {
        fprintf(stderr, "[SECURITY] Invalid buffer params: count=%d, size=%d\n", count, size);
        return NULL;
    }

    /* 溢出检查 */
    if ((size_t)count > SIZE_MAX / (size_t)size) {
        fprintf(stderr, "[SECURITY] Integer overflow prevented: %d * %d\n", count, size);
        return NULL;
    }

    size_t total = (size_t)count * (size_t)size;
    fprintf(stdout, "[ALLOC] Requested %d * %d = %zu bytes\n", count, size, total);
    return malloc(total);
}

/* ──── 修复 CWE-22: 路径遍历 — 路径规范化 ──── */

static int resolve_and_validate_path(const char *username,
                                      const char *filename,
                                      char *resolved, size_t resolved_size)
{
    if (!username || !filename || !resolved || resolved_size == 0) return -1;

    /* 过滤路径遍历元字符 */
    if (strstr(filename, "..") || strchr(filename, '~') ||
        strchr(filename, '\\')) {
        fprintf(stderr, "[SECURITY] Path traversal blocked: %s\n", filename);
        return -1;
    }

    /* 拒绝绝对路径 */
    if (filename[0] == '/') {
        fprintf(stderr, "[SECURITY] Absolute path blocked: %s\n", filename);
        return -1;
    }

    /* 构造完整路径 */
    char full_path[PATH_MAX];
    int n = snprintf(full_path, sizeof(full_path), "%s/%s/%s",
                     g_storage_root, username, filename);
    if (n < 0 || (size_t)n >= sizeof(full_path)) return -1;

    /* realpath() 规范化并解析符号链接 */
    char canon[PATH_MAX];
    if (!realpath(full_path, canon)) {
        /* 文件不存在是预期情况 (PUT 操作) */
        if (errno != ENOENT) {
            fprintf(stderr, "[SECURITY] realpath failed: %s\n", strerror(errno));
        }
        /* 对于不存在的文件，手动检查前缀 */
        char parent[PATH_MAX];
        safe_strncpy(parent, full_path, sizeof(parent));
        char *slash = strrchr(parent, '/');
        if (slash) *slash = '\0';
        if (!realpath(parent, canon)) return -1;
        /* 重建完整规范化路径 */
        snprintf(canon, sizeof(canon), "%s/%s", canon, slash + 1);
    }

    /* 前缀校验: 必须在 storage_root 内 */
    size_t root_len = strlen(g_storage_root);
    if (strncmp(canon, g_storage_root, root_len) != 0) {
        fprintf(stderr, "[SECURITY] Path escape blocked: %s not under %s\n",
                canon, g_storage_root);
        return -1;
    }

    safe_strncpy(resolved, canon, resolved_size);
    return 0;
}

/* ──── 文件操作 ──── */

int file_get(const char *username, const char *filename,
             char *out_data, size_t *out_len)
{
    if (!username || !filename || !out_data || !out_len) return -1;

    char safe_path[PATH_MAX];
    if (resolve_and_validate_path(username, filename, safe_path, sizeof(safe_path)) != 0)
        return -1;

    fprintf(stdout, "[FILE] Reading: %s\n", safe_path);

    FILE *f = fopen(safe_path, "r");
    if (!f) return -1;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (fsize <= 0 || (size_t)fsize > FTS_MAX_FILE_SIZE) {
        fclose(f);
        return -1;
    }

    size_t bytes = fread(out_data, 1, (size_t)fsize, f);
    out_data[bytes] = '\0';
    *out_len = bytes;
    fclose(f);
    return 0;
}

/* ──── 修复 CWE-367: 使用原子文件创建 ──── */

int file_put(const char *username, const char *filename,
             const char *data, int len)
{
    if (!username || !filename || !data || len < 0) return -1;

    char safe_path[PATH_MAX];
    if (resolve_and_validate_path(username, filename, safe_path, sizeof(safe_path)) != 0)
        return -1;

    /* 修复 CWE-367: 使用 O_CREAT | O_EXCL 原子检查并创建 */
    int fd = open(safe_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd == -1) {
        fprintf(stdout, "[FILE] Cannot create file (may already exist): %s\n", safe_path);
        return -1;
    }

    ssize_t written = write(fd, data, (size_t)len);
    close(fd);

    if (written != (ssize_t)len) {
        unlink(safe_path);  /* 清理不完整的文件 */
        return -1;
    }

    return (int)written;
}

int file_list(const char *username, char *out_list, size_t *out_len)
{
    if (!username || !out_list || !out_len) return -1;

    /* 构造目录路径 */
    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/%s", g_storage_root, username);
    if (n < 0 || (size_t)n >= sizeof(dir_path)) return -1;

    /* 修复: 使用 opendir 代替 popen("ls ...") 避免命令注入 */
    DIR *dir = opendir(dir_path);
    if (!dir) {
        snprintf(out_list, 256, "Directory %s not found or empty\n", username);
        *out_len = strlen(out_list);
        return 0;
    }

    size_t total = 0;
    struct dirent *entry;
    struct stat st;

    while ((entry = readdir(dir)) != NULL && total < FTS_MAX_FILE_SIZE - 512) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        char full_path[PATH_MAX];
        snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, entry->d_name);

        if (stat(full_path, &st) == 0) {
            char line[512];
            int line_len = snprintf(line, sizeof(line),
                                    "%s %10ld bytes  %s\n",
                                    S_ISDIR(st.st_mode) ? "[DIR]" : "[FILE]",
                                    (long)st.st_size,
                                    entry->d_name);
            if (line_len > 0 && total + (size_t)line_len < FTS_MAX_FILE_SIZE - 1) {
                memcpy(out_list + total, line, (size_t)line_len);
                total += (size_t)line_len;
            }
        }
    }
    closedir(dir);

    if (total == 0) {
        snprintf(out_list, 256, "(empty)\n");
        total = strlen(out_list);
    }

    out_list[total] = '\0';
    *out_len = total;
    return 0;
}

int file_delete(const char *username, const char *filename)
{
    if (!username || !filename) return -1;

    char safe_path[PATH_MAX];
    if (resolve_and_validate_path(username, filename, safe_path, sizeof(safe_path)) != 0)
        return -1;

    if (unlink(safe_path) != 0) {
        fprintf(stdout, "[FILE] Delete failed: %s (%s)\n", safe_path, strerror(errno));
        return -1;
    }
    return 0;
}

void send_error(const char *msg)
{
    fprintf(stderr, "[ERROR] %s\n", msg ? msg : "unknown error");
}
