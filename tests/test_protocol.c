/**
 * tests/test_protocol.c — 协议解析测试（含攻击 payload）
 */

#include "fts.h"
#include "protocol.h"
#include "utils.h"
#include <stdio.h>
#include <string.h>

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { \
    tests_run++; \
    printf("  TEST %d: %s ... ", tests_run, name); \
} while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); } while(0)

static void test_parse_login(void)
{
    TEST("parse LOGIN command");
    command_type_t cmd;
    char args[FTS_MAX_CMD_LEN];
    if (proto_parse_command("LOGIN alice password", &cmd, args, sizeof(args)) != 0) {
        FAIL("parse failed"); return;
    }
    if (cmd != CMD_LOGIN) { FAIL("wrong command type"); return; }
    if (strcmp(args, "alice password") != 0) { FAIL("wrong args"); return; }
    PASS();
}

static void test_parse_put_get(void)
{
    TEST("parse PUT/GET commands");
    command_type_t cmd;
    char args[FTS_MAX_CMD_LEN];

    proto_parse_command("PUT test.txt 1024", &cmd, args, sizeof(args));
    if (cmd != CMD_PUT) { FAIL("wrong command for PUT"); return; }

    proto_parse_command("GET test.txt", &cmd, args, sizeof(args));
    if (cmd != CMD_GET) { FAIL("wrong command for GET"); return; }
    PASS();
}

static void test_parse_overflow_attack(void)
{
    TEST("buffer overflow attack (long command)");
    command_type_t cmd;
    char args[FTS_MAX_CMD_LEN];
    char long_cmd[1024];
    memset(long_cmd, 'A', sizeof(long_cmd) - 1);
    long_cmd[sizeof(long_cmd) - 1] = '\0';
    memcpy(long_cmd, "GET ", 4);

    /* 不应 crash */
    proto_parse_command(long_cmd, &cmd, args, sizeof(args));
    PASS();
}

static void test_parse_format_string_attack(void)
{
    TEST("format string attack payload");
    command_type_t cmd;
    char args[FTS_MAX_CMD_LEN];

    /* 格式字符串 payload 不应导致 crash */
    proto_parse_command("LOGIN %x%x%x%x%x%x%x%x", &cmd, args, sizeof(args));
    PASS();
}

static void test_parse_null_input(void)
{
    TEST("NULL input handling");
    command_type_t cmd;
    char args[FTS_MAX_CMD_LEN];
    if (proto_parse_command(NULL, &cmd, args, sizeof(args)) == 0) {
        FAIL("NULL input should fail"); return;
    }
    PASS();
}

static void test_parse_exec_injection(void)
{
    TEST("command injection payload in EXEC");
    command_type_t cmd;
    char args[FTS_MAX_CMD_LEN];

    /* shell 注入 payload */
    proto_parse_command("EXEC '; cat /etc/passwd; echo '", &cmd, args, sizeof(args));
    if (cmd != CMD_EXEC) { FAIL("wrong command type"); return; }
    /* 注入 payload 进入 args，调度器应该拒绝 */
    PASS();
}

static void test_parse_path_traversal(void)
{
    TEST("path traversal in GET");
    command_type_t cmd;
    char args[FTS_MAX_CMD_LEN];

    proto_parse_command("GET ../../etc/passwd", &cmd, args, sizeof(args));
    if (cmd != CMD_GET) { FAIL("wrong command type"); return; }
    /* 路径校验应该在 file_handler 层拦截 */
    PASS();
}

int main(void)
{
    printf("╔══════════════════════════════════════╗\n");
    printf("║   FTS Protocol — Attack Tests       ║\n");
    printf("╚══════════════════════════════════════╝\n\n");

    test_parse_login();
    test_parse_put_get();
    test_parse_overflow_attack();
    test_parse_format_string_attack();
    test_parse_null_input();
    test_parse_exec_injection();
    test_parse_path_traversal();

    printf("\n────────────────────────────────────────\n");
    printf("  Results: %d/%d passed\n", tests_passed, tests_run);
    printf("────────────────────────────────────────\n");

    return tests_passed == tests_run ? 0 : 1;
}
