/**
 * src/main.c — FTS Server 入口
 */

#include "fts.h"
#include "server.h"
#include "auth.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>

static volatile sig_atomic_t g_running = 1;

static void handle_signal(int sig)
{
    (void)sig;
    g_running = 0;
}

static void print_banner(void)
{
    printf("\n");
    printf("  ╔══════════════════════════════════════╗\n");
    printf("  ║   FTS — File Transfer Server        ║\n");
    printf("  ║   Secure Coding Training Platform   ║\n");
    printf("  ╚══════════════════════════════════════╝\n");
    printf("\n");
}

static void print_usage(const char *prog)
{
    printf("Usage: %s [options]\n", prog);
    printf("  -p <port>   Listen port (default: %d)\n", FTS_PORT);
    printf("  -s <dir>    Storage root directory (default: %s)\n", FTS_STORAGE_ROOT);
    printf("  -h          Show this help\n");
}

int main(int argc, char *argv[])
{
    int port = FTS_PORT;
    const char *storage_root = FTS_STORAGE_ROOT;

    /* 解析命令行参数 */
    int opt;
    while ((opt = getopt(argc, argv, "p:s:h")) != -1) {
        switch (opt) {
        case 'p': {
            long p;
            if (!safe_parse_long(optarg, &p) || p < 1 || p > 65535) {
                fprintf(stderr, "Invalid port: %s\n", optarg);
                return 1;
            }
            port = (int)p;
            break;
        }
        case 's':
            storage_root = optarg;
            break;
        case 'h':
            print_usage(argv[0]);
            return 0;
        default:
            print_usage(argv[0]);
            return 1;
        }
    }

    print_banner();

    /* 注册信号处理 */
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    /* 初始化认证系统 */
    if (auth_init(NULL) != 0) {
        fprintf(stderr, "Failed to initialize auth system\n");
        return 1;
    }

    /* 初始化存储目录 */
    server_init_storage(storage_root);

    /* 启动服务器 */
    printf("[MAIN] Starting FTS server on port %d, storage: %s\n", port, storage_root);
    server_run(port, storage_root, &g_running);

    /* 清理 */
    auth_shutdown();
    printf("[MAIN] Server stopped.\n");

    return 0;
}
