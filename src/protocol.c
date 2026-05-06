/**
 * src/protocol.c — 协议解析（安全版本）
 */

#include "fts.h"
#include "protocol.h"
#include "utils.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

int proto_read_line(int fd, char *buf, size_t buf_size)
{
    if (!buf || buf_size == 0) return -1;

    size_t i = 0;
    char c;
    while (i < buf_size - 1) {
        ssize_t n = recv(fd, &c, 1, 0);
        if (n <= 0) return -1;
        if (c == '\n') break;
        if (c == '\r') continue;
        buf[i++] = c;
    }
    buf[i] = '\0';
    return (int)i;
}

int proto_parse_command(const char *raw, command_type_t *cmd, char *args, size_t args_size)
{
    if (!raw || !cmd || !args || args_size == 0) return -1;

    char cmd_buf[FTS_MAX_CMD_LEN];
    safe_strncpy(cmd_buf, raw, sizeof(cmd_buf));

    log_message("DEBUG", "Received: %s", raw);

    char *space = strchr(cmd_buf, ' ');
    if (space) {
        *space = '\0';
        safe_strncpy(args, space + 1, args_size);
    } else {
        args[0] = '\0';
    }

    if (strcmp(cmd_buf, "LOGIN") == 0)       *cmd = CMD_LOGIN;
    else if (strcmp(cmd_buf, "LOGOUT") == 0) *cmd = CMD_LOGOUT;
    else if (strcmp(cmd_buf, "PUT") == 0)    *cmd = CMD_PUT;
    else if (strcmp(cmd_buf, "GET") == 0)    *cmd = CMD_GET;
    else if (strcmp(cmd_buf, "LIST") == 0)   *cmd = CMD_LIST;
    else if (strcmp(cmd_buf, "DELETE") == 0) *cmd = CMD_DELETE;
    else if (strcmp(cmd_buf, "EXEC") == 0)   *cmd = CMD_EXEC;
    else if (strcmp(cmd_buf, "QUIT") == 0)   *cmd = CMD_QUIT;
    else *cmd = CMD_UNKNOWN;

    return 0;
}

int proto_send_response(int fd, const char *status, const char *body)
{
    if (!status) return -1;

    char buf[1024];
    int n = snprintf(buf, sizeof(buf), "%s|%s\n", status, body ? body : "");
    if (n < 0 || (size_t)n >= sizeof(buf)) return -1;
    return (int)send(fd, buf, (size_t)n, 0);
}
