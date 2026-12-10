#include "defs.h"
#include "response.h"
#include "tls_conn.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

int server;
char root[MAX_PATH_SIZE];
char debug = 0;
uid_t hostuid;
gid_t hostgid;

volatile sig_atomic_t active_conns = 0;

void sig_handler() {
        puts("closing server");
        close(server);
        exit(1);
}

void sigchld_handler(int sig) {
        int saved_errno = errno;
        while (waitpid(-1, NULL, WNOHANG) > 0) {
                if (active_conns > 0)
                        active_conns--;
        }
        errno = saved_errno;
}

int main(int argc, char *argv[]) {
	if (getenv("DEBUG")) {
                debug = 1;
        }

        int portnum = 8080;

        char *port = getenv("PORT");
        if (port != NULL) {
                char *endptr = NULL;
                long p = strtol(port, &endptr, 10);
                if (*endptr == '\0' && p > 0 && p <= 65535) {
                        portnum = (int)p;
                } else {
                        fprintf(stderr, "Invalid PORT value '%s', falling back to 8080\n", port);
                }
        }

        /* Optional TLS cert/key from environment */
        g_cert_path = getenv("CERT");
        g_key_path = getenv("KEY");

        for (int i = 1; i < argc; i++) {
                if (argv[i][0] != '-')
                        continue;
                if (argv[i][1] == 'r' && argv[i + 1]) {
                        strcpy(root, argv[i + 1]);
                        printf("set root dir to %s\n", root);
                        i++;
                } else if ((strcmp(argv[i], "-c") == 0 ||
                            strcmp(argv[i], "--cert") == 0) &&
                           argv[i + 1]) {
                        g_cert_path = argv[++i];
                        printf("TLS cert: %s\n", g_cert_path);
                } else if ((strcmp(argv[i], "-k") == 0 ||
                            strcmp(argv[i], "--key") == 0) &&
                           argv[i + 1]) {
                        g_key_path = argv[++i];
                        printf("TLS key: %s\n", g_key_path);
                }
        }

        if ((g_cert_path && !g_key_path) || (!g_cert_path && g_key_path)) {
                fprintf(stderr, "Both cert and key required for TLS "
                                "(-c/-k or CERT/KEY env)\n");
                return 1;
        }
        if (g_cert_path && g_key_path) {
                printf("TLS enabled (CERT=%s KEY=%s)\n", g_cert_path,
                       g_key_path);
        }

        signal(SIGINT, sig_handler);
        signal(SIGKILL, sig_handler);
        signal(SIGSTOP, sig_handler);
        signal(SIGCHLD, sigchld_handler);

	hostuid = getuid();
	hostgid = getgid();

        /* One IPv6 socket with V6ONLY off also accepts IPv4. */
        server = socket(AF_INET6, SOCK_STREAM, 0);
        if (server < 0) {
                perror("socket creation failed");
                return 0;
        }

        setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &(int){1}, sizeof(int));
        int v6only = 0;
        if (setsockopt(server, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                       sizeof(v6only)) < 0) {
                perror("IPV6_V6ONLY");
                close(server);
                return 0;
        }

        struct sockaddr_in6 serv;
        memset(&serv, 0, sizeof(serv));
        serv.sin6_family = AF_INET6;
        serv.sin6_port = htons(portnum);
        serv.sin6_addr = in6addr_any;

        if (bind(server, (struct sockaddr *)&serv, sizeof(serv)) < 0) {
                perror("bind failed");
                close(server);
                return 0;
        }

	DEBUGF("running in debug mode\n");
        printf("server is listening on port %d (ipv6 and ipv4)\n", portnum);

        /* Now we listen */
        listen(server, 10);
        socklen_t cli_len;
        int conn;

        while (1) {
                struct sockaddr_storage client;
                char peer[INET6_ADDRSTRLEN];

                /* Get the new connection */
                cli_len = sizeof(client);
                conn = accept(server, (struct sockaddr *)&client, &cli_len);
                peer[0] = 0;
                if (client.ss_family == AF_INET)
                        inet_ntop(AF_INET,
                                  &((struct sockaddr_in *)&client)->sin_addr,
                                  peer, sizeof(peer));
                else if (client.ss_family == AF_INET6)
                        inet_ntop(AF_INET6,
                                  &((struct sockaddr_in6 *)&client)->sin6_addr,
                                  peer, sizeof(peer));
		DEBUGF("got a connection from %s\n", peer);

                /*  We got a connection! Check if it is OK */
                if (conn < 0) {
                        perror("couldn't connect");
                        continue;
                }

                /* Global concurrent connection limit */
                if (active_conns >= MAX_CONCURRENT_CONNECTIONS) {
                        close(conn);
                        continue;
                }
                active_conns++;

                /* Fork the connection */
                pid_t conn_pid = fork();

                /* Manipulate those processes */
                if (conn_pid < 0) {
                        perror("couldn't fork");
                        active_conns--;   /* fork failed, roll back counter */
                        close(conn);
                        continue;
                }

                if (conn_pid == 0) {
                        /* This is the child process */
                        /* Close the parent connection */
                        close(server);

                        /* Process the response */
                        handle_request(conn);

                        /* Close the client socket, not needed anymore */
                        close(conn);
                        exit(0);
                } else {
                        /* This is the master process */
                        /* Close the connection */
                        close(conn);
                }
        }

        return 0;
}
