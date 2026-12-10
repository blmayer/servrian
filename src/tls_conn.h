#ifndef TLS_CONN_H
#define TLS_CONN_H

#include "tls/tls.h"

/* Per-process connection state (child handles one client after fork). */
extern int g_is_tls;
extern struct tlsSession g_tls;
extern char *g_cert_dir;

/* Load DIR/<domain>/{fullchain,privkey}.pem for every domain. 0 if any. */
int load_certs(const char *dir);

/* Optional TLS upgrade after accept. Returns 0 ok, -1 fatal error.
 * is_tls is set if a TLS handshake completed.
 */
int try_tls_handshake(int conn);

/* I/O that is plain or TLS depending on g_is_tls */
int conn_read(int conn, void *buf, int max_len);
int conn_write(int conn, const void *buf, int len);
int conn_printf(int conn, const char *fmt, ...);

#endif
