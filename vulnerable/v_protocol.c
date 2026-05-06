/**
 * vulnerable/v_protocol.c — 协议解析（含漏洞版本）
 *
 * 包含漏洞:
 *   - CWE-120: 缓冲区溢出 (strcpy)
 *   - CWE-134: 格式化字符串 (printf 直接使用用户输入)
 */

#include "fts.h"
#include "protocol.h"
#include "utils.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

/* ──── CWE-120: 缓冲区溢出 ──── */

int proto_read_line(int fd, char *buf, size_t buf_size)
{
    size_t i = 0;
    char c;
    while (i < buf_size) {
        ssize_t n = recv(fd, &c, 1, 0);
        if (n <= 0) return -1;
        if (c == '\n') break;
        if (c == '\r') continue;
        buf[i++] = c;
    }
    buf[i] = '\0';
    return (int)i;
}

void parse_command(const char *input, char *cmd_out, size_t cmd_size)
{
    (void)cmd_size;  /* VULNERABLE: 忽略边界, strcpy 无边界检查 */
    /* VULNERABLE: strcpy 无边界检查, 栈缓冲区溢出 */
    strcpy(cmd_out, input);
}

void log_client_message(const char *client_input)
{
    /* CWE-134: 格式化字符串漏洞 */
    /* 攻击者输入 "%x%x%x%n" -> 栈泄露 -> 任意写入 */
    printf("[LOG] Client says: ");
    printf(client_input);    /* DANGER: 用户输入作为格式字符串 */
    printf("\n");
}

/* ──── 协议解析 ──── */

int proto_parse_command(const char *raw, command_type_t *cmd, char *args, size_t args_size)
{
    char cmd_buf[FTS_MAX_CMD_LEN];
    parse_command(raw, cmd_buf, sizeof(cmd_buf));  /* CWE-120 */

    /* 记录日志 - 含格式字符串漏洞 */
    log_client_message(raw);  /* CWE-134 */

    char *space = strchr(cmd_buf, ' ');
    if (space) {
        *space = '\0';
        safe_strncpy(args, space + 1, args_size);
    } else {
        args[0] = '\0';
    }

    if (strcmp(cmd_buf, "LOGIN") == 0)  *cmd = CMD_LOGIN;
    else if (strcmp(cmd_buf, "LOGOUT") == 0) *cmd = CMD_LOGOUT;
    else if (strcmp(cmd_buf, "PUT") == 0)   *cmd = CMD_PUT;
    else if (strcmp(cmd_buf, "GET") == 0)   *cmd = CMD_GET;
    else if (strcmp(cmd_buf, "LIST") == 0)  *cmd = CMD_LIST;
    else if (strcmp(cmd_buf, "DELETE") == 0) *cmd = CMD_DELETE;
    else if (strcmp(cmd_buf, "EXEC") == 0)  *cmd = CMD_EXEC;
    else if (strcmp(cmd_buf, "QUIT") == 0)  *cmd = CMD_QUIT;
    else *cmd = CMD_UNKNOWN;

    return 0;
}

int proto_send_response(int fd, const char *status, const char *body)
{
    char buf[1024];
    int n = snprintf(buf, sizeof(buf), "%s|%s\n", status, body ? body : "");
    if (n < 0 || (size_t)n >= sizeof(buf)) return -1;
    return (int)send(fd, buf, (size_t)n, 0);
}
