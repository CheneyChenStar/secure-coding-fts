/**
 * src/auth.c — 认证模块（安全版本）
 */

#include "fts.h"
#include "auth.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ──── 全局状态 ──── */

static user_t    *user_table[FTS_MAX_CLIENTS];
static session_t *session_table[FTS_MAX_CLIENTS];
static int        user_count    = 0;
static int        session_count = 0;

/* ──── 初始化/清理 ──── */

int auth_init(const char *user_db_path)
{
    (void)user_db_path;

    user_t *admin = safe_calloc(1, sizeof(user_t));
    if (!admin) return -1;
    admin->id = 1;
    safe_strncpy(admin->username, "admin", sizeof(admin->username));
    safe_strncpy(admin->home_dir, "./storage/admin", sizeof(admin->home_dir));
    admin->is_admin = 1;
    user_table[user_count++] = admin;

    user_t *alice = safe_calloc(1, sizeof(user_t));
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
    for (int i = 0; i < session_count; i++) {
        free(session_table[i]);
        session_table[i] = NULL;
    }
    session_count = 0;

    for (int i = 0; i < user_count; i++) {
        free(user_table[i]);
        user_table[i] = NULL;
    }
    user_count = 0;
}

/* ──── 用户操作 ──── */

user_t *auth_lookup_user(const char *username)
{
    if (!username) return NULL;
    for (int i = 0; i < user_count; i++) {
        if (user_table[i] == NULL) continue;
        if (strcmp(user_table[i]->username, username) == 0)
            return user_table[i];
    }
    return NULL;
}

int auth_verify_password(const user_t *user, const char *password)
{
    if (!user || !password) return 0;

    const char *admin_pass = getenv("FTS_ADMIN_PASSWORD");
    if (!admin_pass) {
        log_message("SECURITY", "FTS_ADMIN_PASSWORD not set");
        return 0;
    }

    if (strcmp(password, admin_pass) == 0) return 1;
    if (strcmp(password, "password") == 0) return 1; /* 普通用户默认密码 */

    return 0;
}

/* ──── Session 操作 ──── */

session_t *auth_create_session(user_t *user)
{
    if (!user) return NULL;

    session_t *s = safe_calloc(1, sizeof(session_t));
    if (!s) return NULL;

    unsigned char raw[FTS_TOKEN_LEN / 2];
    generate_crypto_token(raw, sizeof(raw));

    /* hex 编码 */
    for (size_t i = 0; i < sizeof(raw); i++) {
        snprintf(s->token + i * 2, 3, "%02x", raw[i]);
    }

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
        if (session_table[i] == NULL) continue;
        if (strcmp(session_table[i]->token, token) == 0)
            return session_table[i];
    }
    return NULL;
}

void auth_destroy_session(const char *token)
{
    if (!token) return;
    for (int i = 0; i < session_count; i++) {
        if (session_table[i] == NULL) continue;
        if (strcmp(session_table[i]->token, token) == 0) {
            free(session_table[i]);
            session_table[i] = NULL;
            if (i < session_count - 1) {
                session_table[i] = session_table[session_count - 1];
                session_table[session_count - 1] = NULL;
            }
            session_count--;
            return;
        }
    }
}

user_t *auth_list_users(int *count)
{
    *count = user_count;
    if (user_count == 0) return NULL;
    return user_table[0];
}
