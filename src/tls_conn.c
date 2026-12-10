#include "tls_conn.h"
#include "defs.h"
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

int g_is_tls = 0;
struct tlsSession g_tls;
char *g_cert_dir = NULL;

/*
 * Certificates, one per domain, laid out like the sites: DIR/<domain>/
 * holds fullchain.pem and privkey.pem (the certbot "live" layout). They
 * are all loaded at startup; each handshake points the session at the
 * one named by the client's SNI. A renewed certificate needs a restart.
 */
struct site_cert {
	char name[256];
	struct tls_cert cert;
};

static struct site_cert *certs;
static int ncerts;

int load_certs(const char *dir)
{
	struct dirent *e;
	DIR *d = opendir(dir);

	if (!d) {
		perror(dir);
		return -1;
	}
	while ((e = readdir(d))) {
		char sub[PATH_MAX], cp[PATH_MAX], kp[PATH_MAX];
		struct site_cert *c;
		struct stat st;

		if (e->d_name[0] == '.' ||
		    strlen(e->d_name) >= sizeof(certs->name))
			continue;
		snprintf(sub, sizeof(sub), "%s/%s", dir, e->d_name);
		if (stat(sub, &st) < 0 || !S_ISDIR(st.st_mode))
			continue;
		if (snprintf(cp, sizeof(cp), "%s/fullchain.pem", sub) >=
			    (int)sizeof(cp) ||
		    snprintf(kp, sizeof(kp), "%s/privkey.pem", sub) >=
			    (int)sizeof(kp))
			continue;
		c = realloc(certs, (ncerts + 1) * sizeof(*certs));
		if (!c)
			break;
		certs = c;
		c = &certs[ncerts];
		memset(c, 0, sizeof(*c));
		if (load_certificate(cp, &c->cert) < 0 ||
		    load_private_key(kp, &c->cert) < 0) {
			printf("certs: skipped %s\n", e->d_name);
			continue;
		}
		strcpy(c->name, e->d_name);
		ncerts++;
		printf("certs: %s\n", c->name);
	}
	closedir(d);
	return ncerts ? 0 : -1;
}

/* Point s at the certificate named by its SNI. -1 if there is none. */
static int use_cert(struct tlsSession *s, const struct site_cert *list, int n)
{
	for (int i = 0; i < n; i++) {
		if (!strcmp(list[i].name, s->sni)) {
			s->cert = &list[i].cert;
			return 0;
		}
	}
	return -1;
}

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

	if (!ncerts) {
		puts("TLS ClientHello seen but no certificates (-c DIR)");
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

	/* No certificate for that name (or no SNI): close, like a site
	 * with no directory. ServerHello is already out, so no plain
	 * alert can follow it. */
	if (use_cert(&g_tls, certs, ncerts) < 0) {
		printf("No certificate for \"%s\"\n", g_tls.sni);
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
