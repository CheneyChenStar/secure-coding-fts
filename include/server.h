#ifndef SERVER_H
#define SERVER_H

#include <signal.h>

void server_init_storage(const char *root);
void server_run(int port, const char *storage_root, volatile sig_atomic_t *running);

#endif /* SERVER_H */
