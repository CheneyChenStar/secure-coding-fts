#ifndef AUTH_H
#define AUTH_H

#include "fts.h"

int   auth_init(const char *user_db_path);
void  auth_shutdown(void);

user_t    *auth_lookup_user(const char *username);
int        auth_verify_password(const user_t *user, const char *password);
session_t *auth_create_session(user_t *user);
session_t *auth_lookup_session(const char *token);
void       auth_destroy_session(const char *token);
user_t    *auth_list_users(int *count);

#endif /* AUTH_H */
