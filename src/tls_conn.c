#include "tls_conn.h"
#include "defs.h"
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int g_is_tls = 0;
struct tlsSession g_tls;
char *g_cert_path = NULL;
char *g_key_path = NULL;

/* Leftover plaintext from the last TLS application record */
static unsigned char tls_rbuf[16384];
static int tls_rpos;
static int tls_rlen;

static void tls_rbuf_reset(void)
{
	tls_rpos = 0;
	tls_rlen = 0;
}

/*
 * Peek the first TLS record (or return 0 if plain HTTP).
 * TLS record type 22 = handshake.
 */
int try_tls_handshake(int conn)
{
	unsigned char rec_hdr[5];
	int n;

	g_is_tls = 0;
	tls_rbuf_reset();
	memset(&g_tls, 0, sizeof(g_tls));

	n = (int)recv(conn, rec_hdr, 5, MSG_PEEK);
	if (n < 5)
		return 0; /* short read — let HTTP path handle */

	/* Not a TLS handshake record → plain HTTP */
	if (rec_hdr[0] != 0x16)
		return 0;

	if (!g_cert_path || !g_key_path) {
		puts("TLS ClientHello seen but CERT/KEY not configured "
		     "(set CERT and KEY env, or -c/-k)");
		return -1;
	}

	/* Read full first record into a buffer for do_tls_handshake */
	int rec_len = (rec_hdr[3] << 8) | rec_hdr[4];
	if (rec_len < 4 || rec_len > 16384)
		return -1;

	unsigned char *msg = malloc(5 + rec_len);
	if (!msg)
		return -1;

	if (read(conn, msg, 5) != 5) {
		free(msg);
		return -1;
	}
	int got = 0;
	while (got < rec_len) {
		int r = (int)read(conn, msg + 5 + got, rec_len - got);
		if (r <= 0) {
			free(msg);
			return -1;
		}
		got += r;
	}

	puts("TLS ClientHello detected, starting handshake...");
	int tls = do_tls_handshake(conn, msg, &g_tls);
	free(msg);

	if (tls != 1) {
		puts("TLS negotiation failed or not a ClientHello");
		return -1;
	}

	if (load_certificate(g_cert_path, &g_tls) < 0 ||
	    load_private_key(g_key_path, &g_tls) < 0) {
		puts("Failed to load TLS cert/key");
		return -1;
	}

	if (do_server_handshake(conn, &g_tls) < 0) {
		puts("TLS handshake failed");
		return -1;
	}

	g_is_tls = 1;
	tls_rbuf_reset();
	puts("TLS handshake complete");
	return 0;
}

int conn_read(int conn, void *buf, int max_len)
{
	if (max_len <= 0)
		return 0;

	if (!g_is_tls) {
		int r = (int)read(conn, buf, max_len);
		return r;
	}

	/* Fill buffer from a new TLS record if empty */
	if (tls_rpos >= tls_rlen) {
		int n = tls_read(conn, &g_tls, tls_rbuf, (int)sizeof(tls_rbuf));
		if (n <= 0)
			return n;
		tls_rlen = n;
		tls_rpos = 0;
	}

	{
		int avail = tls_rlen - tls_rpos;
		int take = avail < max_len ? avail : max_len;
		memcpy(buf, tls_rbuf + tls_rpos, take);
		tls_rpos += take;
		return take;
	}
}

int conn_write(int conn, const void *buf, int len)
{
	if (len <= 0)
		return 0;
	if (g_is_tls)
		return tls_write(conn, &g_tls, (const unsigned char *)buf, len);

	{
		const char *p = buf;
		int left = len;
		while (left > 0) {
			int w = (int)write(conn, p, left);
			if (w < 0) {
				if (errno == EINTR)
					continue;
				return -1;
			}
			if (w == 0)
				return -1;
			p += w;
			left -= w;
		}
	}
	return len;
}

int conn_printf(int conn, const char *fmt, ...)
{
	char buf[MAX_HEADER_SIZE + 512];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n < 0)
		return -1;
	if (n >= (int)sizeof(buf))
		n = (int)sizeof(buf) - 1;
	return conn_write(conn, buf, n);
}
