#ifndef PROTOCOL_H
#define PROTOCOL_H

#include "fts.h"

int   proto_read_line(int fd, char *buf, size_t buf_size);
int   proto_parse_command(const char *raw, command_type_t *cmd, char *args, size_t args_size);
int   proto_send_response(int fd, const char *status, const char *body);

#endif /* PROTOCOL_H */
