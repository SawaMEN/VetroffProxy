#ifndef FT_NEQO_BRIDGE_H
#define FT_NEQO_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
/* ABI 2: all calls and destruction on one OS thread. No Go pointers retained.
 * Engine is opaque. Negative results are terminal except -2 (buffer too small).
 * Byte buffers are borrowed for a single synchronous call. */
uint32_t ftn_abi(void);
int32_t ftn_init(void);
int32_t ftn_probe_server_identity(const uint8_t *nickname, size_t len);
void *ftn_new(const uint8_t *settings, size_t len);
void ftn_free(void *engine);
int32_t ftn_shutdown(void *engine);
int32_t ftn_input(void *engine, const uint8_t *packet, size_t len);
int32_t ftn_output(void *engine, uint8_t *packet, size_t capacity, uint64_t *wait_ns);
/* RESET (kind 6) carries the peer application code in arg, zero for local errors. */
int32_t ftn_event(void *engine, uint32_t *kind, uint64_t *stream, uint64_t *arg, uint8_t *data, size_t capacity);
int32_t ftn_auth(void *engine);
int32_t ftn_resume(void *engine, const uint8_t *token, size_t len);
int32_t ftn_reverified(void *engine);
int32_t ftn_fetch(void *engine, const uint8_t *request, size_t len, uint64_t *stream);
int32_t ftn_send(void *engine, uint64_t stream, const uint8_t *data, size_t len);
int32_t ftn_fin(void *engine, uint64_t stream);
int32_t ftn_read(void *engine, uint64_t stream, uint8_t *data, size_t capacity, uint32_t *fin);
int32_t ftn_reset(void *engine, uint64_t stream);
/* Server ABI: length-prefixed peer/local UDP pairs, one actor/OS thread.
 * Drain output after every input. Server stream IDs are connection-independent.
 * Event kinds: 1=headers, 2=readable, 3=writable, 4=reset.
 * Headers start with the actual peer. arg = FIN | cipher << 1 | resumed << 17. */
void *ftn_server_new(const uint8_t *settings, size_t len, size_t max_connections);
void ftn_server_free(void *server);
int32_t ftn_server_input(void *server, const uint8_t *remote, size_t remote_len, const uint8_t *packet, size_t len);
int32_t ftn_server_output(void *server, uint8_t *packet, size_t capacity, uint8_t *remote, size_t remote_cap, size_t *remote_len, uint64_t *wait_ns);
int32_t ftn_server_event(void *server, uint32_t *kind, uint64_t *stream, uint64_t *arg, uint8_t *data, size_t capacity);
int32_t ftn_server_identity(void *server, const uint8_t *name, size_t len, uint32_t query);
int32_t ftn_server_count(void *server);
int32_t ftn_server_read(void *server, uint64_t stream, uint8_t *data, size_t capacity, uint32_t *fin);
int32_t ftn_server_headers(void *server, uint64_t stream, const uint8_t *headers, size_t len);
int32_t ftn_server_send(void *server, uint64_t stream, const uint8_t *data, size_t len);
int32_t ftn_server_fin(void *server, uint64_t stream);
int32_t ftn_server_reset(void *server, uint64_t stream);
int32_t ftn_server_shutdown(void *server);
#endif
