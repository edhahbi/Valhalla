#ifndef VALHALLA_TLS_SHIM_H
#define VALHALLA_TLS_SHIM_H

#include <stdint.h>

enum {
    VH_TLS_ERROR_NONE = 0,
    VH_TLS_ERROR_INVALID_CONFIG,
    VH_TLS_ERROR_OPENSSL,
    VH_TLS_ERROR_CERTIFICATE_LOAD,
    VH_TLS_ERROR_PRIVATE_KEY_LOAD,
    VH_TLS_ERROR_PRIVATE_KEY_MISMATCH,
    VH_TLS_ERROR_TRUST_STORE,
    VH_TLS_ERROR_SOCKET_ATTACH,
    VH_TLS_ERROR_HOSTNAME_VERIFY,
    VH_TLS_ERROR_CERTIFICATE_VERIFY,
    VH_TLS_ERROR_HANDSHAKE,
    VH_TLS_ERROR_IO,
};

enum {
    VH_TLS_STEP_PROGRESS = 0,
    VH_TLS_STEP_NEED_INPUT,
    VH_TLS_STEP_NEED_OUTPUT,
    VH_TLS_STEP_COMPLETE,
    VH_TLS_STEP_CLOSED,
    VH_TLS_STEP_FAILED,
};

void *vh_tls_server_context_create(const char *certificate_path, const char *private_key_path, int *error);
void vh_tls_server_context_free(void *context);

void *vh_tls_server_session_create(void *context, int *error);
void *vh_tls_client_session_create(intptr_t socket, const char *server_name, const char *trusted_ca_path, int *error);
void vh_tls_server_session_free(void *session);
void vh_tls_client_session_free(void *session);

int vh_tls_session_feed(void *session, const unsigned char *data, int length);
int vh_tls_server_handshake(void *session);
int vh_tls_server_session_read(void *session, unsigned char *buffer, int length, int *step);
int vh_tls_server_session_write(void *session, const unsigned char *buffer, int length, int *step);
int vh_tls_client_session_read(void *session, unsigned char *buffer, int length);
int vh_tls_client_session_write(void *session, const unsigned char *buffer, int length);
int vh_tls_session_pending_ciphertext(void *session);
int vh_tls_session_pending_plaintext(void *session);
int vh_tls_session_drain_ciphertext(void *session, unsigned char *buffer, int length);

#endif
