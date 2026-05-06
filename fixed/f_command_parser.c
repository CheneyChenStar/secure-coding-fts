/**
 * fixed/f_command_parser.c — 命令解析与路由（安全修复版本）
 *
 * 修复:
 *   - CWE-78: 命令白名单 + execve 替代 system
 *   - CWE-20: 严格输入校验 (sscanf + 边界检查)
 */

#include "fts.h"
#include "protocol.h"
#include "auth.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

/* 外部函数声明 */
extern int file_get(const char *username, const char *filename,
                    char *out_data, size_t *out_len);
extern int file_put(const char *username, const char *filename,
                    const char *data, int len);
extern int file_list(const char *username, char *out_list, size_t *out_len);
extern int file_delete(const char *username, const char *filename);
extern void send_error(const char *msg);

/* ──── 修复 CWE-78: 命令白名单 ──── */

/* 允许的命令白名单 — 不接受任意 shell 命令 */
static const char *ALLOWED_COMMANDS[] = {
    "uptime",
    "df",
    "free",
    NULL
};

static int is_allowed_command(const char *cmd)
{
    if (!cmd) return 0;
    for (const char **p = ALLOWED_COMMANDS; *p; p++) {
        if (strcmp(cmd, *p) == 0) return 1;
    }
    return 0;
}

static void handle_exec_safe(const char *args, int client_fd)
{
    char trimmed[FTS_MAX_CMD_LEN];
    safe_strncpy(trimmed, args, sizeof(trimmed));

    /* 去除末尾空白 */
    size_t len = strlen(trimmed);
    while (len > 0 && (trimmed[len - 1] == ' ' || trimmed[len - 1] == '\t')) {
        trimmed[--len] = '\0';
    }

    /* 白名单校验 */
    if (!is_allowed_command(trimmed)) {
        fprintf(stderr, "[SECURITY] Command rejected: %s\n", trimmed);
        proto_send_response(client_fd, "403", "Command not allowed");
        return;
    }

    fprintf(stdout, "[EXEC] Running allowed command: %s\n", trimmed);

    /* 使用 fork + execvp 代替 system() 避免 shell 注入 */
    pid_t pid = fork();
    if (pid == 0) {
        /* 子进程: 重定向输出到 pipe，然后发送给客户端 */

        /* 安全: execvp 直接执行二进制，不经过 shell */
        execlp(trimmed, trimmed, (char *)NULL);
        _exit(127);
    } else if (pid > 0) {
        int status;
        waitpid(pid, &status, 0);
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
            proto_send_response(client_fd, "200", "Command executed successfully");
        else
            proto_send_response(client_fd, "500", "Command execution failed");
    } else {
        proto_send_response(client_fd, "500", "Fork failed");
    }
}

/* ──── 修复 CWE-20: 严格输入校验 ──── */

static void handle_put_safe(const char *args, client_ctx_t *ctx)
{
    char filename[256] = {0};
    long size = 0;

    /* 严格解析: sscanf 限制宽度, 检查解析项数 */
    if (sscanf(args, "%255s %ld", filename, &size) != 2) {
        proto_send_response(ctx->client_fd, "400", "Usage: PUT <filename> <size>");
        return;
    }

    /* 校验 size */
    if (size <= 0 || (size_t)size > FTS_MAX_FILE_SIZE) {
        proto_send_response(ctx->client_fd, "400", "Invalid file size");
        return;
    }

    /* 校验 filename */
    if (!validate_filename(filename)) {
        proto_send_response(ctx->client_fd, "400", "Invalid filename");
        return;
    }

    fprintf(stdout, "[PUT] File: %s, Size: %ld\n", filename, size);

    /* 安全分配 (带溢出检查) */
    char *buffer = allocate_buffer((int)size, 1);
    if (!buffer) {
        proto_send_response(ctx->client_fd, "500", "Allocation failed");
        return;
    }

    /* 接收文件内容 */
    int n = proto_read_line(ctx->client_fd, buffer, (size_t)size);
    if (n < 0) {
        free(buffer);
        return;
    }

    int written = file_put(ctx->session->user->username, filename, buffer, n);
    free(buffer);

    if (written >= 0)
        proto_send_response(ctx->client_fd, "200", "File stored");
    else
        proto_send_response(ctx->client_fd, "500", "Write error");
}

static void handle_get_safe(const char *args, client_ctx_t *ctx)
{
    if (!args || args[0] == '\0') {
        proto_send_response(ctx->client_fd, "400", "Usage: GET <filename>");
        return;
    }

    char buffer[FTS_MAX_FILE_SIZE + 1];
    size_t out_len = 0;

    int rc = file_get(ctx->session->user->username, args, buffer, &out_len);
    if (rc != 0) {
        proto_send_response(ctx->client_fd, "404", "File not found");
        return;
    }

    buffer[out_len] = '\0';
    proto_send_response(ctx->client_fd, "200", buffer);
}

static void handle_list_safe(client_ctx_t *ctx)
{
    char list_buf[FTS_MAX_FILE_SIZE];
    size_t out_len = 0;

    int rc = file_list(ctx->session->user->username, list_buf, &out_len);
    if (rc != 0) {
        proto_send_response(ctx->client_fd, "500", "List failed");
        return;
    }

    proto_send_response(ctx->client_fd, "200", list_buf);
}

static void handle_delete_safe(const char *args, client_ctx_t *ctx)
{
    if (!args || args[0] == '\0') {
        proto_send_response(ctx->client_fd, "400", "Usage: DELETE <filename>");
        return;
    }

    if (!validate_filename(args)) {
        proto_send_response(ctx->client_fd, "400", "Invalid filename");
        return;
    }

    int rc = file_delete(ctx->session->user->username, args);
    if (rc != 0)
        proto_send_response(ctx->client_fd, "404", "Delete failed");
    else
        proto_send_response(ctx->client_fd, "200", "File deleted");
}

/* ──── 命令路由 ──── */

void dispatch_command(command_type_t cmd, const char *args,
                       client_ctx_t *ctx)
{
    switch (cmd) {
    case CMD_EXEC:
        handle_exec_safe(args, ctx->client_fd);
        break;
    case CMD_PUT:
        handle_put_safe(args, ctx);
        break;
    case CMD_GET:
        handle_get_safe(args, ctx);
        break;
    case CMD_LIST:
        handle_list_safe(ctx);
        break;
    case CMD_DELETE:
        handle_delete_safe(args, ctx);
        break;
    default:
        proto_send_response(ctx->client_fd, "400", "Unknown command");
        break;
    }
}
