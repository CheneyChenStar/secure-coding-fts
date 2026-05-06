/**
 * vulnerable/v_file_handler.c — 文件处理（含漏洞版本）
 *
 * 包含漏洞:
 *   - CWE-22:  路径遍历 (Path Traversal)
 *   - CWE-190: 整数溢出 (Integer Overflow)
 *   - CWE-367: TOCTOU 竞态条件
 */

#include "fts.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <errno.h>
#include <limits.h>

static char g_storage_root[PATH_MAX] = {0};

void set_storage_root(const char *root)
{
    (void)root;
}

/* ──── CWE-190: 整数溢出 ──── */

void *allocate_buffer(int count, int size)
{
    /* VULNERABLE: 整数溢出
     * count=0x40000001, size=4 -> total=0x100000004 -> 截断为 4
     * 分配 4 字节但后续写入超出 4 字节 -> heap overflow
     */
    size_t total = count * size;
    printf("[ALLOC] Requested %d * %d = %zu bytes\n", count, size, total);
    return malloc(total);
}

/* ──── CWE-22: 路径遍历 ──── */

int file_get(const char *username, const char *filename, char *out_data, size_t *out_len)
{
    char path[FTS_MAX_PATH_LEN];

    /* VULNERABLE: 路径遍历 - ../ 可逃逸 */
    snprintf(path, sizeof(path), "./storage/%s/%s", username, filename);
    /* 攻击: username="" filename="../../etc/passwd" */

    printf("[FILE] Reading: %s\n", path);

    FILE *f = fopen(path, "r");
    if (!f) return -1;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (fsize <= 0 || (size_t)fsize > FTS_MAX_FILE_SIZE) {
        fclose(f);
        return -1;
    }

    size_t bytes = fread(out_data, 1, (size_t)fsize, f);
    *out_len = bytes;
    out_data[bytes] = '\0';
    fclose(f);
    return 0;
}

/* ──── CWE-367: TOCTOU ──── */

int file_put_toctou(const char *filename, const char *data, int len)
{
    if (len < 0) return -1;

    /* Time of Check */
    if (access(filename, F_OK) == 0) {
        printf("[FILE] File already exists: %s\n", filename);
        return -1;
    }

    /* Time of Use — 竞态窗口:
     * 攻击者在 access() 和 fopen() 之间创建符号链接
     * 指向 /etc/passwd 等敏感文件
     */
    FILE *f = fopen(filename, "w");
    if (!f) return -1;

    size_t written = fwrite(data, 1, (size_t)len, f);
    fclose(f);
    return (int)written;
}

/* ──── 文件存储 ──── */

int file_put(const char *username, const char *filename, const char *data, int len)
{
    char path[FTS_MAX_PATH_LEN];

    /* 同样存在路径遍历 (CWE-22) */
    snprintf(path, sizeof(path), "./storage/%s/%s", username, filename);

    return file_put_toctou(path, data, len);
}

int file_list(const char *username, char *out_list, size_t *out_len)
{
    char dir_path[FTS_MAX_PATH_LEN];
    /* 同样存在路径遍历 (CWE-22) */
    snprintf(dir_path, sizeof(dir_path), "./storage/%s", username);

    char cmd[FTS_MAX_CMD_LEN];
    snprintf(cmd, sizeof(cmd), "ls -la %s 2>/dev/null", dir_path);

    FILE *fp = popen(cmd, "r");
    if (!fp) return -1;

    size_t total = 0;
    char line[256];
    while (fgets(line, sizeof(line), fp) && total < FTS_MAX_FILE_SIZE - 1) {
        size_t len = strlen(line);
        memcpy(out_list + total, line, len);
        total += len;
    }
    out_list[total] = '\0';
    *out_len = total;
    pclose(fp);
    return 0;
}

int file_delete(const char *username, const char *filename)
{
    char path[FTS_MAX_PATH_LEN];
    /* 同样存在路径遍历 (CWE-22) */
    snprintf(path, sizeof(path), "./storage/%s/%s", username, filename);

    if (unlink(path) != 0) {
        printf("[FILE] Delete failed: %s (%s)\n", path, strerror(errno));
        return -1;
    }
    return 0;
}

void send_error(const char *msg)
{
    printf("[ERROR] %s\n", msg);
}
