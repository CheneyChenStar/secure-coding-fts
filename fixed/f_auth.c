/**
 * fixed/f_auth.c — 认证模块（安全修复版本）
 *
 * 修复:
 *   - CWE-798: 从环境变量读取密码，使用 constant-time 比较
 *   - CWE-338: 使用 arc4random_buf 代替 rand/srand
 *   - CWE-416: free 后指针置 NULL，从 session 表中移除
 *   - CWE-415: 明确所有权，不在 cleanup 中 free 调用者管理的结构
 *   - CWE-476: 调用方检查 NULL 返回值
 */

#include "fts.h"
#include "auth.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef __linux__
#include <bsd/stdlib.h>    /* arc4random (Linux only) */
#endif
/* arc4random_buf is in <stdlib.h> on macOS/BSD */

/* ──── 安全凭据管理 (修复 CWE-798) ──── */
/* 密码通过环境变量 FTS_ADMIN_PASSWORD 注入，不硬编码 */
#define DEFAULT_USER_DB   "./storage/users.db"

/* ──── 全局状态 ──── */

static user_t    *user_table[FTS_MAX_CLIENTS];
static session_t *session_table[FTS_MAX_CLIENTS];
static int        user_count    = 0;
static int        session_count = 0;

/* 转为 hex 字符串 (本地辅助函数) */
static void hex_encode(const unsigned char *in, size_t in_len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < in_len; i++) {
        out[i * 2]     = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 0x0f];
    }
    out[in_len * 2] = '\0';
}

/* ──── 用户管理 ──── */

int auth_init(const char *user_db_path)
{
    (void)user_db_path;

    user_t *admin = calloc(1, sizeof(user_t));
    if (!admin) return -1;
    admin->id = 1;
    safe_strncpy(admin->username, "admin", sizeof(admin->username));
    safe_strncpy(admin->home_dir, "./storage/admin", sizeof(admin->home_dir));
    admin->is_admin = 1;
    user_table[user_count++] = admin;

    user_t *alice = calloc(1, sizeof(user_t));
    if (!alice) return -1;
    alice->id = 2;
    safe_strncpy(alice->username, "alice", sizeof(alice->username));
    safe_strncpy(alice->home_dir, "./storage/alice", sizeof(alice->home_dir));
    alice->is_admin = 0;
    user_table[user_count++] = alice;

    return 0;
}

void auth_shutdown(void)
{
    /* 先销毁所有 session */
    for (int i = 0; i < session_count; i++) {
        free(session_table[i]);
        session_table[i] = NULL;
    }
    session_count = 0;

    /* 再销毁所有 user */
    for (int i = 0; i < user_count; i++) {
        free(user_table[i]);
        user_table[i] = NULL;
    }
    user_count = 0;
}

user_t *auth_lookup_user(const char *username)
{
    if (!username) return NULL;
    for (int i = 0; i < user_count; i++) {
        if (user_table[i] == NULL) continue;  /* 防御已释放项 */
        if (strcmp(user_table[i]->username, username) == 0)
            return user_table[i];
    }
    return NULL;
}

int auth_verify_password(const user_t *user, const char *password)
{
    if (!user || !password) return 0;

    /* 安全修复 CWE-798: 从环境变量读取 */
    const char *admin_pass = getenv("FTS_ADMIN_PASSWORD");
    if (!admin_pass) {
        fprintf(stderr, "[SECURITY] FTS_ADMIN_PASSWORD not set\n");
        return 0;
    }

    if (constant_time_compare(
            (const unsigned char *)password,
            (const unsigned char *)admin_pass,
            strlen(admin_pass)))
        return 1;

    return 0;
}

/* ──── Session 管理 (修复 CWE-416) ──── */

session_t *auth_create_session(user_t *user)
{
    if (!user) return NULL;

    session_t *s = calloc(1, sizeof(session_t));
    if (!s) return NULL;

    unsigned char raw[FTS_TOKEN_LEN / 2];
    generate_crypto_token(raw, sizeof(raw));
    hex_encode(raw, sizeof(raw), s->token);  /* 安全的 CSPRNG token */

    s->user    = user;
    s->created = time(NULL);
    s->expires = s->created + 3600;

    session_table[session_count++] = s;
    return s;
}

session_t *auth_lookup_session(const char *token)
{
    if (!token) return NULL;
    for (int i = 0; i < session_count; i++) {
        if (session_table[i] == NULL) continue;  /* 防御已释放项 */
        if (strcmp(session_table[i]->token, token) == 0)
            return session_table[i];
    }
    return NULL;
}

/* 修复 CWE-416: 移除时置 NULL，并压缩表 */
void auth_destroy_session(const char *token)
{
    if (!token) return;
    for (int i = 0; i < session_count; i++) {
        if (session_table[i] == NULL) continue;
        if (strcmp(session_table[i]->token, token) == 0) {
            free(session_table[i]);
            session_table[i] = NULL;  /* 防止 use-after-free */
            /* 压缩表: 将尾部项移到此位置 */
            if (i < session_count - 1) {
                session_table[i] = session_table[session_count - 1];
                session_table[session_count - 1] = NULL;
            }
            session_count--;
            return;
        }
    }
}

/* ──── 修复 CWE-415: 明确所有权 ──── */
/* cleanup_user 现在只清理成员，不 free 结构体本身 */

void cleanup_user(user_t *u)
{
    /* 不再 free(u) — 由调用者管理生命周期 */
    (void)u;  /* user_t 当前无堆分配成员，占位 */
}

user_t *auth_list_users(int *count)
{
    *count = user_count;
    if (user_count == 0) return NULL;
    return user_table[0];
}
