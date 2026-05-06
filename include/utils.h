#ifndef UTILS_H
#define UTILS_H

#include "fts.h"

void  *safe_malloc(size_t size);
void  *safe_calloc(size_t nmemb, size_t size);
char  *safe_strdup(const char *s);
void   safe_strncpy(char *dst, const char *src, size_t dst_size);
int    safe_snprintf(char *buf, size_t size, const char *fmt, ...)
       __attribute__((format(printf, 3, 4)));
void   log_message(const char *level, const char *fmt, ...)
       __attribute__((format(printf, 2, 3)));
void   generate_crypto_token(unsigned char *buf, size_t len);
int    constant_time_compare(const unsigned char *a, const unsigned char *b, size_t len);
int    validate_filename(const char *name);
int    validate_path(const char *base, const char *relative, char *resolved, size_t resolved_size);
int    safe_parse_long(const char *str, long *out);
int    safe_parse_size(const char *str, size_t *out);

/* file_handler 共享函数 */
void  *allocate_buffer(int count, int size);
void   set_storage_root(const char *root);

#endif /* UTILS_H */
