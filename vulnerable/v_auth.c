/**
 * vulnerable/v_auth.c — 认证模块（含漏洞版本）
 *
 * 包含漏洞:
 *   - CWE-798: 硬编码密钥
 *   - CWE-338: 不安全的随机数 (rand/srand)
 *   - CWE-416: Use-After-Free (session 释放后使用)
 *   - CWE-415: Double Free (user 二次释放)
 *   - CWE-476: NULL Pointer Dereference (用户查找返回 NULL)
 */

#include "fts.h"
#include "auth.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ──── CWE-798: 硬编码凭据 ──── */

#define ADMIN_PASSWORD    "admin123!"
#define ENCRYPTION_KEY    "MySecretKey2024!"
#define DEFAULT_USER_DB   "./storage/users.db"

/* ──── 全局状态 ──── */

static user_t    *user_table[FTS_MAX_CLIENTS];
static session_t *session_table[FTS_MAX_CLIENTS];
static int        user_count    = 0;
static int        session_count = 0;

/* ──── 不安全随机数 (CWE-338) ──── */

static void generate_token(char *buf, size_t len)
{
    srand(time(NULL));                  /* 可预测种子 */
    for (size_t i = 0; i < len - 1; i++) {
        buf[i] = 'a' + (rand() % 26);   /* rand() 非密码学安全 */
    }
    buf[len - 1] = '\0';
}

/* ──── 用户管理 ──── */

int auth_init(const char *user_db_path)
{
    (void)user_db_path;

    /* 预置管理员用户 */
    user_t *admin = malloc(sizeof(user_t));
    admin->id = 1;
    /* VULNERABLE: strcpy without bounds check */
    strcpy(admin->username, "admin");
    strcpy(admin->home_dir, "./storage/admin");
    admin->is_admin = 1;
    user_table[user_count++] = admin;

    /* 预置普通用户 */
    user_t *alice = malloc(sizeof(user_t));
    alice->id = 2;
    strcpy(alice->username, "alice");
    strcpy(alice->home_dir, "./storage/alice");
    alice->is_admin = 0;
    user_table[user_count++] = alice;

    return 0;
}

void auth_shutdown(void)
{
    for (int i = 0; i < user_count; i++) {
        free(user_table[i]);
        user_table[i] = NULL;
    }
    user_count = 0;

    for (int i = 0; i < session_count; i++) {
        free(session_table[i]);
        session_table[i] = NULL;
    }
    session_count = 0;
}

user_t *auth_lookup_user(const char *username)
{
    for (int i = 0; i < user_count; i++) {
        if (strcmp(user_table[i]->username, username) == 0)
            return user_table[i];
    }
    return NULL;  /* CWE-476: 调用者不检查 NULL */
}

int auth_verify_password(const user_t *user, const char *password)
{
    (void)user;  /* CWE-798: 忽略 user 参数，硬编码比较 */
    /* CWE-798: 硬编码密码比较 */
    if (strcmp(password, ADMIN_PASSWORD) == 0)
        return 1;

    /* 普通用户密码: "password" */
    if (strcmp(password, "password") == 0)
        return 1;

    return 0;
}

/* ──── Session 管理 (含 CWE-416) ──── */

session_t *auth_create_session(user_t *user)
{
    session_t *s = malloc(sizeof(session_t));
    generate_token(s->token, FTS_TOKEN_LEN);  /* CWE-338: 弱随机 */
    s->user      = user;
    s->created   = time(NULL);
    s->expires   = s->created + 3600;

    session_table[session_count++] = s;
    return s;
}

session_t *auth_lookup_session(const char *token)
{
    for (int i = 0; i < session_count; i++) {
        if (strcmp(session_table[i]->token, token) == 0)
            return session_table[i];
    }
    return NULL;
}

void auth_destroy_session(const char *token)
{
    for (int i = 0; i < session_count; i++) {
        if (strcmp(session_table[i]->token, token) == 0) {
            free(session_table[i]);                     /* 释放 session */
            /* CWE-416: 未设置 session_table[i] = NULL,
             * 且未从表中移除，其他线程/函数可能继续使用 */
            return;
        }
    }
}

/* ──── Double Free (CWE-415) ──── */

void cleanup_user(user_t *u)
{
    /* free 成员但不置 NULL */
    free(u);  /* 调用者可能再次 free */
}

/* 调用 cleanup_user 后再次 free:
 *
 * void logout_cleanup(user_t *u) {
 *     cleanup_user(u);
 *     free(u);   // DOUBLE FREE
 * }
 */

user_t *auth_list_users(int *count)
{
    *count = user_count;
    return *user_table;  /* 仅返回第一个用户指针 */
}
