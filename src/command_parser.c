/**
 * src/command_parser.c — 命令解析与路由（安全版本）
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

/* ──── 命令白名单 ──── */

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

static void handle_exec(const char *args, int client_fd)
{
    char trimmed[FTS_MAX_CMD_LEN];
    safe_strncpy(trimmed, args, sizeof(trimmed));

    size_t len = strlen(trimmed);
    while (len > 0 && (trimmed[len - 1] == ' ' || trimmed[len - 1] == '\t'))
        trimmed[--len] = '\0';

    if (!is_allowed_command(trimmed)) {
        log_message("SECURITY", "Command rejected: %s", trimmed);
        proto_send_response(client_fd, "403", "Command not allowed");
        return;
    }

    log_message("INFO", "Executing allowed command: %s", trimmed);

    pid_t pid = fork();
    if (pid == 0) {
        execlp(trimmed, trimmed, (char *)NULL);
        _exit(127);
    } else if (pid > 0) {
        int status;
        waitpid(pid, &status, 0);
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
            proto_send_response(client_fd, "200", "OK");
        else
            proto_send_response(client_fd, "500", "Command failed");
    } else {
        proto_send_response(client_fd, "500", "Fork failed");
    }
}

/* ──── 安全参数解析 ──── */

static void handle_put(const char *args, client_ctx_t *ctx)
{
    char filename[256] = {0};
    long size = 0;

    if (sscanf(args, "%255s %ld", filename, &size) != 2) {
        proto_send_response(ctx->client_fd, "400", "Usage: PUT <filename> <size>");
        return;
    }

    if (size <= 0 || (size_t)size > FTS_MAX_FILE_SIZE) {
        proto_send_response(ctx->client_fd, "400", "Invalid file size");
        return;
    }

    if (!validate_filename(filename)) {
        proto_send_response(ctx->client_fd, "400", "Invalid filename");
        return;
    }

    log_message("INFO", "PUT request: %s (%ld bytes)", filename, size);

    char *buffer = allocate_buffer((int)size, 1);
    if (!buffer) {
        proto_send_response(ctx->client_fd, "500", "Allocation failed");
        return;
    }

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

static void handle_get(const char *args, client_ctx_t *ctx)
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

static void handle_list(client_ctx_t *ctx)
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

static void handle_delete(const char *args, client_ctx_t *ctx)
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

void dispatch_command(command_type_t cmd, const char *args, client_ctx_t *ctx)
{
    switch (cmd) {
    case CMD_EXEC:
        handle_exec(args, ctx->client_fd);
        break;
    case CMD_PUT:
        handle_put(args, ctx);
        break;
    case CMD_GET:
        handle_get(args, ctx);
        break;
    case CMD_LIST:
        handle_list(ctx);
        break;
    case CMD_DELETE:
        handle_delete(args, ctx);
        break;
    default:
        proto_send_response(ctx->client_fd, "400", "Unknown command");
        break;
    }
}
