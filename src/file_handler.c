/**
 * src/file_handler.c — 文件处理（安全版本）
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

static char g_storage_root[PATH_MAX] = {0};

void set_storage_root(const char *root)
{
    if (!realpath(root, g_storage_root)) {
        perror("realpath storage_root");
        g_storage_root[0] = '\0';
    }
}

void *allocate_buffer(int count, int size)
{
    if (count <= 0 || size <= 0) {
        log_message("SECURITY", "Invalid buffer params: count=%d, size=%d", count, size);
        return NULL;
    }
    if ((size_t)count > SIZE_MAX / (size_t)size) {
        log_message("SECURITY", "Integer overflow prevented: %d * %d", count, size);
        return NULL;
    }
    size_t total = (size_t)count * (size_t)size;
    return malloc(total);
}

/* ──── 路径校验 ──── */

static int resolve_and_validate_path(const char *username,
                                      const char *filename,
                                      char *resolved, size_t resolved_size)
{
    if (!username || !filename || !resolved || resolved_size == 0) return -1;

    if (!validate_filename(filename)) {
        log_message("SECURITY", "Invalid filename: %s", filename);
        return -1;
    }

    if (strstr(filename, "..") || strchr(filename, '~') || strchr(filename, '\\')) {
        log_message("SECURITY", "Path traversal blocked: %s", filename);
        return -1;
    }

    if (filename[0] == '/') {
        log_message("SECURITY", "Absolute path blocked: %s", filename);
        return -1;
    }

    char full_path[PATH_MAX];
    int n = snprintf(full_path, sizeof(full_path), "%s/%s/%s",
                     g_storage_root, username, filename);
    if (n < 0 || (size_t)n >= sizeof(full_path)) return -1;

    char canon[PATH_MAX];
    if (!realpath(full_path, canon)) {
        if (errno != ENOENT) return -1;
        char parent[PATH_MAX];
        safe_strncpy(parent, full_path, sizeof(parent));
        char *slash = strrchr(parent, '/');
        if (!slash) return -1;
        *slash = '\0';
        if (!realpath(parent, canon)) return -1;
        snprintf(canon, sizeof(canon), "%s/%s", canon, slash + 1);
    }

    size_t root_len = strlen(g_storage_root);
    if (strncmp(canon, g_storage_root, root_len) != 0) {
        log_message("SECURITY", "Path escape blocked: %s", canon);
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

    log_message("INFO", "Reading file: %s", safe_path);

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

int file_put(const char *username, const char *filename,
             const char *data, int len)
{
    if (!username || !filename || !data || len < 0) return -1;

    char safe_path[PATH_MAX];
    if (resolve_and_validate_path(username, filename, safe_path, sizeof(safe_path)) != 0)
        return -1;

    /* 原子文件创建 — O_EXCL 防止 TOCTOU */
    int fd = open(safe_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd == -1) {
        log_message("INFO", "File already exists or cannot create: %s", safe_path);
        return -1;
    }

    ssize_t written = write(fd, data, (size_t)len);
    close(fd);

    if (written != (ssize_t)len) {
        unlink(safe_path);
        return -1;
    }

    return (int)written;
}

int file_list(const char *username, char *out_list, size_t *out_len)
{
    if (!username || !out_list || !out_len) return -1;

    char dir_path[PATH_MAX];
    int n = snprintf(dir_path, sizeof(dir_path), "%s/%s", g_storage_root, username);
    if (n < 0 || (size_t)n >= sizeof(dir_path)) return -1;

    DIR *dir = opendir(dir_path);
    if (!dir) {
        snprintf(out_list, 256, "Directory %s not found\n", username);
        *out_len = strlen(out_list);
        return 0;
    }

    size_t total = 0;
    struct dirent *entry;
    struct stat st;

    while ((entry = readdir(dir)) != NULL && total < FTS_MAX_FILE_SIZE - 256) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        char full_path[PATH_MAX];
        snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, entry->d_name);

        if (stat(full_path, &st) == 0) {
            char line[256];
            int line_len = snprintf(line, sizeof(line),
                                    "%-6s %10ld  %s\n",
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
        log_message("WARN", "Delete failed: %s (%s)", safe_path, strerror(errno));
        return -1;
    }
    return 0;
}

void send_error(const char *msg)
{
    log_message("ERROR", "%s", msg ? msg : "unknown error");
}
