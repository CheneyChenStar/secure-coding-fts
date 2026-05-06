/**
 * src/server.c — TCP Socket Server (安全版本)
 */

#include "fts.h"
#include "server.h"
#include "protocol.h"
#include "auth.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>

/* 外部函数声明 (在 command_parser.c 中) */
extern void dispatch_command(command_type_t cmd, const char *args,
                              client_ctx_t *ctx);

static void create_storage_dirs(const char *root)
{
    char path[PATH_MAX];

    /* 创建根目录 */
    if (mkdir(root, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "Warning: mkdir %s: %s\n", root, strerror(errno));
    }

    /* 为已知用户创建目录 */
    int user_count;
    user_t *users = auth_list_users(&user_count);
    for (int i = 0; i < user_count; i++) {
        snprintf(path, sizeof(path), "%s/%s", root, users[i].username);
        if (mkdir(path, 0755) != 0 && errno != EEXIST) {
            fprintf(stderr, "Warning: mkdir %s: %s\n", path, strerror(errno));
        }
    }
}

void server_init_storage(const char *root)
{
    create_storage_dirs(root);

    /* 解析并存储规范化的根路径 (用于所有路径校验) */
    char resolved[PATH_MAX];
    if (realpath(root, resolved)) {
        extern void set_storage_root(const char *r);
        set_storage_root(resolved);
    }
}

static int handle_login(const char *args, client_ctx_t *ctx)
{
    char username[FTS_MAX_USERNAME] = {0};
    char password[FTS_MAX_PASSWORD] = {0};

    if (sscanf(args, "%63s %127s", username, password) != 2) {
        proto_send_response(ctx->client_fd, "400", "Usage: LOGIN <username> <password>");
        return -1;
    }

    user_t *u = auth_lookup_user(username);
    if (!u) {
        proto_send_response(ctx->client_fd, "401", "Invalid credentials");
        return -1;
    }

    if (!auth_verify_password(u, password)) {
        proto_send_response(ctx->client_fd, "401", "Invalid credentials");
        return -1;
    }

    session_t *s = auth_create_session(u);
    if (!s) {
        proto_send_response(ctx->client_fd, "500", "Session creation failed");
        return -1;
    }

    ctx->session = s;
    ctx->authenticated = 1;

    char body[256];
    snprintf(body, sizeof(body), "Welcome %s|Token: %s", u->username, s->token);
    proto_send_response(ctx->client_fd, "200", body);
    return 0;
}

static void handle_logout_cmd(client_ctx_t *ctx)
{
    if (ctx->session) {
        auth_destroy_session(ctx->session->token);
        ctx->session = NULL;
    }
    ctx->authenticated = 0;
    proto_send_response(ctx->client_fd, "200", "Logged out");
}

static void handle_client(int client_fd)
{
    client_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.client_fd = client_fd;

    proto_send_response(client_fd, "200", "FTS Server v1.0 — Ready");

    char line_buf[FTS_MAX_CMD_LEN];
    while (1) {
        int n = proto_read_line(client_fd, line_buf, sizeof(line_buf));
        if (n <= 0) break;

        command_type_t cmd;
        char args[FTS_MAX_CMD_LEN];
        if (proto_parse_command(line_buf, &cmd, args, sizeof(args)) != 0) {
            proto_send_response(client_fd, "400", "Parse error");
            continue;
        }

        /* 未认证用户只能执行 LOGIN 或 QUIT */
        if (!ctx.authenticated && cmd != CMD_LOGIN && cmd != CMD_QUIT) {
            proto_send_response(client_fd, "403", "Please login first");
            continue;
        }

        switch (cmd) {
        case CMD_LOGIN:
            handle_login(args, &ctx);
            break;
        case CMD_LOGOUT:
            handle_logout_cmd(&ctx);
            break;
        case CMD_QUIT:
            proto_send_response(client_fd, "200", "Bye");
            goto done;
        default:
            dispatch_command(cmd, args, &ctx);
            break;
        }
    }

done:
    if (ctx.session) {
        auth_destroy_session(ctx.session->token);
    }
    close(client_fd);
}

void server_run(int port, const char *storage_root, volatile sig_atomic_t *running)
{
    (void)storage_root;

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("socket");
        return;
    }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons((uint16_t)port);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(server_fd);
        return;
    }

    if (listen(server_fd, FTS_BACKLOG) < 0) {
        perror("listen");
        close(server_fd);
        return;
    }

    printf("[SERVER] Listening on port %d\n", port);

    while (*running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);

        if (client_fd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            break;
        }

        printf("[SERVER] New connection from %s:%d\n",
               inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));

        /* 简化: 单线程处理 (生产环境会使用 fork/thread pool) */
        pid_t pid = fork();
        if (pid == 0) {
            close(server_fd);
            handle_client(client_fd);
            _exit(0);
        } else if (pid > 0) {
            close(client_fd);
        } else {
            perror("fork");
            close(client_fd);
        }
    }

    close(server_fd);
}
