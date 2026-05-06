/**
 * vulnerable/v_command_parser.c — 命令解析与路由（含漏洞版本）
 *
 * 包含漏洞:
 *   - CWE-78:  命令注入 (system() 调用)
 *   - CWE-20:  未校验输入 (atoi 无校验)
 */

#include "fts.h"
#include "protocol.h"
#include "auth.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 外部函数声明 */
extern int file_get(const char *username, const char *filename,
                    char *out_data, size_t *out_len);
extern int file_put(const char *username, const char *filename,
                    const char *data, int len);
extern int file_list(const char *username, char *out_list, size_t *out_len);
extern int file_delete(const char *username, const char *filename);
extern void send_error(const char *msg);

/* ──── CWE-78: 命令注入 ──── */

static void handle_exec_vulnerable(const char *args, int client_fd)
{
    char full_cmd[FTS_MAX_CMD_LEN];

    /* VULNERABLE: 命令注入
     * 攻击载荷: "'; cat /etc/passwd; echo '"
     * shell 解析后执行任意命令
     */
    snprintf(full_cmd, sizeof(full_cmd), "sh -c '%s'", args);
    printf("[EXEC] Running: %s\n", full_cmd);
    system(full_cmd);

    proto_send_response(client_fd, "200", "Command executed");
}

/* ──── CWE-20: 未校验输入 ──── */

static void handle_put_vulnerable(const char *args, client_ctx_t *ctx)
{
    /* VULNERABLE: 无输入校验
     * atoi 对 "abc" 返回 0, 对负数无感知
     * filename 长度、字符集均未校验
     */
    char *space = strchr(args, ' ');
    if (!space) {
        proto_send_response(ctx->client_fd, "400", "Usage: PUT <filename> <size>");
        return;
    }

    char *filename = space + 1;
    int size = atoi(args);  /* CWE-20: 无校验的输入转换 */

    printf("[PUT] File: %s, Size: %d\n", filename, size);

    /* 分配 buffer - 触发整数溢出漏洞 */
    char *buffer = allocate_buffer(size, 1);
    if (!buffer) {
        proto_send_response(ctx->client_fd, "500", "Allocation failed");
        return;
    }

    /* 接收文件内容 (此处简化) */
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

static void handle_get_vulnerable(const char *args, client_ctx_t *ctx)
{
    char buffer[FTS_MAX_FILE_SIZE + 1];
    size_t out_len = 0;

    if (args[0] == '\0') {
        proto_send_response(ctx->client_fd, "400", "Usage: GET <filename>");
        return;
    }

    int rc = file_get(ctx->session->user->username, args, buffer, &out_len);
    if (rc != 0) {
        proto_send_response(ctx->client_fd, "404", "File not found");
        return;
    }

    buffer[out_len] = '\0';
    proto_send_response(ctx->client_fd, "200", buffer);
}

static void handle_list_vulnerable(client_ctx_t *ctx)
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

static void handle_delete_vulnerable(const char *args, client_ctx_t *ctx)
{
    if (args[0] == '\0') {
        proto_send_response(ctx->client_fd, "400", "Usage: DELETE <filename>");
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
        handle_exec_vulnerable(args, ctx->client_fd);
        break;
    case CMD_PUT:
        handle_put_vulnerable(args, ctx);
        break;
    case CMD_GET:
        handle_get_vulnerable(args, ctx);
        break;
    case CMD_LIST:
        handle_list_vulnerable(ctx);
        break;
    case CMD_DELETE:
        handle_delete_vulnerable(args, ctx);
        break;
    default:
        proto_send_response(ctx->client_fd, "400", "Unknown command");
        break;
    }
}
