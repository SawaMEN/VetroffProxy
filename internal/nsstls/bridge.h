#ifndef FT_NSS_BRIDGE_H
#define FT_NSS_BRIDGE_H
#include <stdint.h>
#include <prio.h>
int ft_init(void);
int ft_reality_available(void);
int ft_reality_quic_available(void);
int ft_reality_quic_scope(uintptr_t);
int ft_reality_enable(PRFileDesc *,uintptr_t,const unsigned char *);
PRFileDesc *ft_new(uintptr_t handle, const char *name, const char *local, const char *remote, const char *protocol, int profile, int *error);
int ft_validate_server_cert(const unsigned char *chain, unsigned int chain_len, const unsigned char *key, unsigned int key_len, int *error);
PRFileDesc *ft_server_new(uintptr_t handle, const char *local, const char *remote, const unsigned char *alpn, unsigned int alpn_len, const unsigned char *chain, unsigned int chain_len, const unsigned char *key, unsigned int key_len, int *error);
void *ft_register_server_identity(const char *spec, const char *pin, const char *nickname, const unsigned char *chain, unsigned int chain_len, const unsigned char *key, unsigned int key_len, int *error);
int ft_probe_server_identity(const char *nickname, int *error);
int ft_close_server_identity(void *identity, int *error);
int ft_server_handshake(PRFileDesc *fd, uint16_t *cipher, int *error);
int ft_handshake(PRFileDesc *fd, const char *protocol, int *error);
int ft_sessions(PRFileDesc *fd, uintptr_t handle, const void *token, unsigned int length);
int ft_resumed(PRFileDesc *fd);
int ft_read(PRFileDesc *fd, void *buffer, int length, int *error);
int ft_write(PRFileDesc *fd, const void *buffer, int length, int *error);
void ft_close(PRFileDesc *fd);
const char *ft_version(void);
#endif
