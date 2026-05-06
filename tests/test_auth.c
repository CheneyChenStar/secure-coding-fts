/**
 * tests/test_auth.c — 认证模块单元测试
 *
 * 编译: gcc -std=c99 -Wall -Wextra -I../include test_auth.c ../src/auth.c ../src/utils.c -o test_auth
 */

#include "fts.h"
#include "auth.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { \
    tests_run++; \
    printf("  TEST %d: %s ... ", tests_run, name); \
} while(0)

#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); } while(0)

static void test_init_shutdown(void)
{
    TEST("init / shutdown");
    if (auth_init(NULL) != 0) { FAIL("init failed"); return; }
    user_t *u = auth_lookup_user("admin");
    if (!u) { FAIL("admin not found"); return; }
    if (strcmp(u->username, "admin") != 0) { FAIL("wrong username"); return; }
    auth_shutdown();
    PASS();
}

static void test_lookup_nonexistent(void)
{
    TEST("lookup nonexistent user");
    auth_init(NULL);
    user_t *u = auth_lookup_user("nonexistent");
    if (u != NULL) { FAIL("expected NULL"); auth_shutdown(); return; }
    PASS();
    auth_shutdown();
}

static void test_password_verification(void)
{
    TEST("password verification");
    auth_init(NULL);
    user_t *u = auth_lookup_user("admin");
    if (!u) { FAIL("admin not found"); auth_shutdown(); return; }

    /* 默认密码 "password" */
    if (!auth_verify_password(u, "password")) {
        FAIL("valid password rejected");
        auth_shutdown();
        return;
    }

    if (auth_verify_password(u, "wrongpass")) {
        FAIL("invalid password accepted");
        auth_shutdown();
        return;
    }
    PASS();
    auth_shutdown();
}

static void test_session_create_lookup(void)
{
    TEST("session create/lookup");
    auth_init(NULL);
    user_t *u = auth_lookup_user("admin");
    if (!u) { FAIL("admin not found"); auth_shutdown(); return; }

    session_t *s = auth_create_session(u);
    if (!s) { FAIL("session creation failed"); auth_shutdown(); return; }
    if (strlen(s->token) == 0) { FAIL("empty token"); auth_shutdown(); return; }

    session_t *found = auth_lookup_session(s->token);
    if (!found) { FAIL("session lookup failed"); auth_shutdown(); return; }
    if (found->user != u) { FAIL("wrong user in session"); auth_shutdown(); return; }
    PASS();
    auth_shutdown();
}

static void test_session_destroy(void)
{
    TEST("session destroy");
    auth_init(NULL);
    user_t *u = auth_lookup_user("admin");
    session_t *s = auth_create_session(u);
    char token_copy[FTS_TOKEN_LEN];
    safe_strncpy(token_copy, s->token, sizeof(token_copy));

    auth_destroy_session(token_copy);
    session_t *found = auth_lookup_session(token_copy);
    if (found != NULL) { FAIL("session not destroyed"); auth_shutdown(); return; }
    PASS();
    auth_shutdown();
}

static void test_list_users(void)
{
    TEST("list users");
    auth_init(NULL);
    int count = 0;
    user_t *users = auth_list_users(&count);
    if (count != 2) { FAIL("expected 2 users"); auth_shutdown(); return; }
    if (!users) { FAIL("user list is NULL"); auth_shutdown(); return; }
    PASS();
    auth_shutdown();
}

int main(void)
{
    printf("╔══════════════════════════════════════╗\n");
    printf("║   FTS Auth Module — Unit Tests      ║\n");
    printf("╚══════════════════════════════════════╝\n\n");

    test_init_shutdown();
    test_lookup_nonexistent();
    test_password_verification();
    test_session_create_lookup();
    test_session_destroy();
    test_list_users();

    printf("\n────────────────────────────────────────\n");
    printf("  Results: %d/%d passed\n", tests_passed, tests_run);
    printf("────────────────────────────────────────\n");

    return tests_passed == tests_run ? 0 : 1;
}
