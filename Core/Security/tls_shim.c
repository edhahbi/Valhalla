#include "tls_shim.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <stdlib.h>

typedef struct {
    SSL *ssl;
    BIO *read_bio;
    BIO *write_bio;
    int handshaked;
} vh_tls_server_session;

typedef struct {
    SSL_CTX *context;
    SSL *ssl;
} vh_tls_client_session;

static int vh_tls_result_step(SSL *ssl, int result) {
    switch (SSL_get_error(ssl, result)) {
    case SSL_ERROR_WANT_READ:
        return VH_TLS_STEP_NEED_INPUT;
    case SSL_ERROR_WANT_WRITE:
        return VH_TLS_STEP_NEED_OUTPUT;
    case SSL_ERROR_ZERO_RETURN:
        return VH_TLS_STEP_CLOSED;
    default:
        return VH_TLS_STEP_FAILED;
    }
}

void *vh_tls_server_context_create(const char *certificate_path, const char *private_key_path, int *error) {
    SSL_CTX *context;

    *error = VH_TLS_ERROR_INVALID_CONFIG;
    if (certificate_path == NULL || private_key_path == NULL ||
        certificate_path[0] == '\0' || private_key_path[0] == '\0') {
        return NULL;
    }

    context = SSL_CTX_new(TLS_server_method());
    if (context == NULL) {
        *error = VH_TLS_ERROR_OPENSSL;
        return NULL;
    }
    if (SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION) != 1) {
        *error = VH_TLS_ERROR_OPENSSL;
        SSL_CTX_free(context);
        return NULL;
    }
    if (SSL_CTX_use_certificate_chain_file(context, certificate_path) != 1) {
        *error = VH_TLS_ERROR_CERTIFICATE_LOAD;
        SSL_CTX_free(context);
        return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(context, private_key_path, SSL_FILETYPE_PEM) != 1) {
        *error = VH_TLS_ERROR_PRIVATE_KEY_LOAD;
        SSL_CTX_free(context);
        return NULL;
    }
    if (SSL_CTX_check_private_key(context) != 1) {
        *error = VH_TLS_ERROR_PRIVATE_KEY_MISMATCH;
        SSL_CTX_free(context);
        return NULL;
    }

    *error = VH_TLS_ERROR_NONE;
    return context;
}

void vh_tls_server_context_free(void *opaque_context) {
    if (opaque_context != NULL) {
        SSL_CTX_free((SSL_CTX *)opaque_context);
    }
}

void *vh_tls_server_session_create(void *opaque_context, int *error) {
    vh_tls_server_session *session;

    *error = VH_TLS_ERROR_OPENSSL;
    if (opaque_context == NULL) {
        *error = VH_TLS_ERROR_INVALID_CONFIG;
        return NULL;
    }
    session = (vh_tls_server_session *)calloc(1, sizeof(*session));
    if (session == NULL) {
        return NULL;
    }
    session->ssl = SSL_new((SSL_CTX *)opaque_context);
    if (session->ssl == NULL) {
        free(session);
        return NULL;
    }
    session->read_bio = BIO_new(BIO_s_mem());
    session->write_bio = BIO_new(BIO_s_mem());
    if (session->read_bio == NULL || session->write_bio == NULL) {
        BIO_free(session->read_bio);
        BIO_free(session->write_bio);
        SSL_free(session->ssl);
        free(session);
        return NULL;
    }
    SSL_set_bio(session->ssl, session->read_bio, session->write_bio);
    SSL_set_accept_state(session->ssl);
    *error = VH_TLS_ERROR_NONE;
    return session;
}

void *vh_tls_client_session_create(intptr_t socket, const char *server_name, const char *trusted_ca_path, int *error) {
    vh_tls_client_session *session;
    X509_VERIFY_PARAM *verify_parameters;
    unsigned char ip_address[sizeof(struct in6_addr)];
    int is_ip_address;

    *error = VH_TLS_ERROR_INVALID_CONFIG;
    if (server_name == NULL || server_name[0] == '\0') {
        return NULL;
    }

    session = (vh_tls_client_session *)calloc(1, sizeof(*session));
    if (session == NULL) {
        *error = VH_TLS_ERROR_OPENSSL;
        return NULL;
    }
    session->context = SSL_CTX_new(TLS_client_method());
    if (session->context == NULL) {
        *error = VH_TLS_ERROR_OPENSSL;
        goto fail;
    }
    if (SSL_CTX_set_min_proto_version(session->context, TLS1_2_VERSION) != 1) {
        *error = VH_TLS_ERROR_OPENSSL;
        goto fail;
    }
    if (trusted_ca_path != NULL && trusted_ca_path[0] != '\0') {
        if (SSL_CTX_load_verify_locations(session->context, trusted_ca_path, NULL) != 1) {
            *error = VH_TLS_ERROR_TRUST_STORE;
            goto fail;
        }
    } else if (SSL_CTX_set_default_verify_paths(session->context) != 1) {
        *error = VH_TLS_ERROR_TRUST_STORE;
        goto fail;
    }
    SSL_CTX_set_verify(session->context, SSL_VERIFY_PEER, NULL);

    session->ssl = SSL_new(session->context);
    if (session->ssl == NULL) {
        *error = VH_TLS_ERROR_OPENSSL;
        goto fail;
    }
    if (SSL_set_fd(session->ssl, (int)socket) != 1) {
        *error = VH_TLS_ERROR_SOCKET_ATTACH;
        goto fail;
    }

    verify_parameters = SSL_get0_param(session->ssl);
    is_ip_address = inet_pton(AF_INET, server_name, ip_address) == 1 ||
        inet_pton(AF_INET6, server_name, ip_address) == 1;
    if (is_ip_address) {
        if (X509_VERIFY_PARAM_set1_ip_asc(verify_parameters, server_name) != 1) {
            *error = VH_TLS_ERROR_HOSTNAME_VERIFY;
            goto fail;
        }
    } else {
        if (X509_VERIFY_PARAM_set1_host(verify_parameters, server_name, 0) != 1 ||
            SSL_set_tlsext_host_name(session->ssl, server_name) != 1) {
            *error = VH_TLS_ERROR_HOSTNAME_VERIFY;
            goto fail;
        }
    }

    if (SSL_connect(session->ssl) != 1) {
        *error = SSL_get_verify_result(session->ssl) == X509_V_OK
            ? VH_TLS_ERROR_HANDSHAKE
            : VH_TLS_ERROR_CERTIFICATE_VERIFY;
        goto fail;
    }
    if (SSL_get_verify_result(session->ssl) != X509_V_OK) {
        *error = VH_TLS_ERROR_CERTIFICATE_VERIFY;
        goto fail;
    }
    *error = VH_TLS_ERROR_NONE;
    return session;

fail:
    if (session->ssl != NULL) {
        SSL_free(session->ssl);
    }
    if (session->context != NULL) {
        SSL_CTX_free(session->context);
    }
    free(session);
    return NULL;
}

void vh_tls_server_session_free(void *opaque_session) {
    vh_tls_server_session *server_session = (vh_tls_server_session *)opaque_session;
    if (server_session == NULL) {
        return;
    }
    SSL_shutdown(server_session->ssl);
    SSL_free(server_session->ssl);
    free(server_session);
}

void vh_tls_client_session_free(void *opaque_session) {
    vh_tls_client_session *client_session = (vh_tls_client_session *)opaque_session;
    if (client_session == NULL) {
        return;
    }
    SSL_shutdown(client_session->ssl);
    SSL_free(client_session->ssl);
    if (client_session->context != NULL) {
        SSL_CTX_free(client_session->context);
    }
    free(client_session);
}

int vh_tls_session_feed(void *opaque_session, const unsigned char *data, int length) {
    vh_tls_server_session *session = (vh_tls_server_session *)opaque_session;
    return session != NULL && length > 0 && BIO_write(session->read_bio, data, length) == length;
}

int vh_tls_server_handshake(void *opaque_session) {
    vh_tls_server_session *session = (vh_tls_server_session *)opaque_session;
    int result;
    if (session == NULL) {
        return VH_TLS_STEP_FAILED;
    }
    if (session->handshaked) {
        return VH_TLS_STEP_COMPLETE;
    }
    result = SSL_do_handshake(session->ssl);
    if (result == 1) {
        session->handshaked = 1;
        return VH_TLS_STEP_COMPLETE;
    }
    return vh_tls_result_step(session->ssl, result);
}

int vh_tls_server_session_read(void *opaque_session, unsigned char *buffer, int length, int *step) {
    vh_tls_server_session *server_session = (vh_tls_server_session *)opaque_session;
    int result;

    if (opaque_session == NULL || buffer == NULL || length <= 0) {
        *step = VH_TLS_STEP_FAILED;
        return 0;
    }
    if (server_session->handshaked == 0) {
        *step = VH_TLS_STEP_FAILED;
        return 0;
    }
    result = SSL_read(server_session->ssl, buffer, length);
    if (result > 0) {
        *step = VH_TLS_STEP_PROGRESS;
        return result;
    }
    *step = vh_tls_result_step(server_session->ssl, result);
    return 0;
}

int vh_tls_server_session_write(void *opaque_session, const unsigned char *buffer, int length, int *step) {
    vh_tls_server_session *session = (vh_tls_server_session *)opaque_session;
    int result;
    if (session == NULL || buffer == NULL || length <= 0 || !session->handshaked) {
        *step = VH_TLS_STEP_FAILED;
        return 0;
    }
    result = SSL_write(session->ssl, buffer, length);
    if (result > 0) {
        *step = VH_TLS_STEP_PROGRESS;
        return result;
    }
    *step = vh_tls_result_step(session->ssl, result);
    return 0;
}

int vh_tls_client_session_read(void *opaque_session, unsigned char *buffer, int length) {
    vh_tls_client_session *session = (vh_tls_client_session *)opaque_session;
    if (session == NULL || buffer == NULL || length <= 0) {
        return 0;
    }
    return SSL_read(session->ssl, buffer, length);
}

int vh_tls_client_session_write(void *opaque_session, const unsigned char *buffer, int length) {
    vh_tls_client_session *session = (vh_tls_client_session *)opaque_session;
    if (session == NULL || buffer == NULL || length <= 0) {
        return 0;
    }
    return SSL_write(session->ssl, buffer, length);
}

int vh_tls_session_pending_ciphertext(void *opaque_session) {
    vh_tls_server_session *session = (vh_tls_server_session *)opaque_session;
    return session == NULL ? 0 : (int)BIO_ctrl_pending(session->write_bio);
}

int vh_tls_session_pending_plaintext(void *opaque_session) {
    vh_tls_server_session *session = (vh_tls_server_session *)opaque_session;
    return session == NULL || !session->handshaked ? 0 : SSL_pending(session->ssl);
}

int vh_tls_session_drain_ciphertext(void *opaque_session, unsigned char *buffer, int length) {
    vh_tls_server_session *session = (vh_tls_server_session *)opaque_session;
    int result;
    if (session == NULL || buffer == NULL || length <= 0) {
        return 0;
    }
    result = BIO_read(session->write_bio, buffer, length);
    return result < 0 ? 0 : result;
}
