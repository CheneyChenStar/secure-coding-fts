#ifndef FTS_H
#define FTS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <limits.h>

#define FTS_PORT            9090
#define FTS_BACKLOG         10
#define FTS_MAX_CLIENTS     32
#define FTS_MAX_CMD_LEN     512
#define FTS_MAX_PATH_LEN    512
#define FTS_MAX_FILE_SIZE   (10 * 1024 * 1024)  /* 10 MB */
#define FTS_TOKEN_LEN       64
#define FTS_STORAGE_ROOT    "./storage"
#define FTS_MAX_USERNAME    64
#define FTS_MAX_PASSWORD    128

typedef enum {
    CMD_UNKNOWN = 0,
    CMD_LOGIN,
    CMD_LOGOUT,
    CMD_PUT,
    CMD_GET,
    CMD_LIST,
    CMD_DELETE,
    CMD_EXEC,
    CMD_QUIT,
} command_type_t;

typedef struct {
    int         id;
    char        username[FTS_MAX_USERNAME];
    char        home_dir[FTS_MAX_PATH_LEN];
    int         is_admin;
} user_t;

typedef struct {
    char        token[FTS_TOKEN_LEN];
    user_t      *user;
    time_t      created;
    time_t      expires;
} session_t;

typedef struct {
    int         client_fd;
    session_t   *session;
    int         authenticated;
} client_ctx_t;

#endif /* FTS_H */
