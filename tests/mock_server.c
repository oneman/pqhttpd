/*
 * mock_server - test helper for pqget.  A CNSA 2.0 TLS 1.3 server (same
 * policy as pqhttpd) that answers each request with canned bytes, so the
 * client can be fed malformed, truncated or unusual responses.
 *
 *   mock_server -c CERT -k KEY -p PORT -r FILE [-r FILE...] [options]
 *     -r FILE  response for request 1, 2, ... (the last one repeats)
 *     -n N     accept N connections, then exit (default 1)
 *     -K       keep each connection open and answer every request on it
 *     -a       close the TCP connection without a TLS close_notify
 *     -S       silent: read the request, never answer (for timeouts)
 *     -l FILE  append "conn N" and each request head to FILE
 *
 * Exits 0 after serving N connections; never runs longer than 120 s.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define MAX_RESP 16

static char *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    size_t cap = 0, n = 0;

    if (f == NULL) {
        perror(path);
        exit(2);
    }
    for (;;) {
        size_t k;
        if (n == cap) {
            cap = cap ? cap * 2 : 65536;
            buf = realloc(buf, cap);
            if (buf == NULL)
                exit(2);
        }
        k = fread(buf + n, 1, cap - n, f);
        n += k;
        if (k == 0)
            break;
    }
    fclose(f);
    *len = n;
    return buf;
}

static bool write_all(SSL *ssl, const char *p, size_t n)
{
    while (n > 0) {
        int k = SSL_write(ssl, p, n > 65536 ? 65536 : (int)n);
        if (k <= 0)
            return false;
        p += k;
        n -= (size_t)k;
    }
    return true;
}

/* Read one request head; false on EOF/error. */
static bool read_request(SSL *ssl, char *buf, size_t cap, size_t *len, FILE *log)
{
    *len = 0;
    for (;;) {
        char *end;
        int k;

        if (*len > 0 && (end = memmem(buf, *len, "\r\n\r\n", 4)) != NULL) {
            if (log != NULL) {
                fwrite(buf, 1, (size_t)(end - buf) + 4, log);
                fflush(log);
            }
            return true;
        }
        if (*len == cap)
            return false;
        k = SSL_read(ssl, buf + *len, (int)(cap - *len));
        if (k <= 0)
            return false;
        *len += (size_t)k;
    }
}

int main(int argc, char **argv)
{
    const char *cert = NULL, *key = NULL, *logpath = NULL;
    const char *rfiles[MAX_RESP];
    char *resp[MAX_RESP];
    size_t rlen[MAX_RESP];
    int nresp = 0, nconn = 1, port = 0, opt, lfd, one = 1, i, served = 0;
    bool keep = false, abrupt = false, silent = false;
    struct sockaddr_in sa;
    SSL_CTX *ctx;
    FILE *log = NULL;
    static char req[65536];

    while ((opt = getopt(argc, argv, "c:k:p:r:n:KaSl:")) != -1) {
        switch (opt) {
        case 'c': cert = optarg; break;
        case 'k': key = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 'r': if (nresp < MAX_RESP) rfiles[nresp++] = optarg; break;
        case 'n': nconn = atoi(optarg); break;
        case 'K': keep = true; break;
        case 'a': abrupt = true; break;
        case 'S': silent = true; break;
        case 'l': logpath = optarg; break;
        default: return 2;
        }
    }
    if (cert == NULL || key == NULL || port <= 0 || (nresp == 0 && !silent))
        return 2;
    for (i = 0; i < nresp; i++)
        resp[i] = slurp(rfiles[i], &rlen[i]);
    if (logpath != NULL && (log = fopen(logpath, "a")) == NULL) {
        perror(logpath);
        return 2;
    }
    alarm(120);

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL ||
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384") != 1 ||
        SSL_CTX_set1_groups_list(ctx, "MLKEM1024") != 1 ||
        SSL_CTX_set1_sigalgs_list(ctx, "mldsa87") != 1 ||
        SSL_CTX_set_num_tickets(ctx, 0) != 1 ||
        SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr);
        return 2;
    }

    lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(lfd, 16) != 0) {
        perror("bind/listen");
        return 2;
    }
    printf("READY\n");
    fflush(stdout);

    for (served = 0; served < nconn; served++) {
        int fd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        SSL *ssl;
        size_t len;
        int r = 0;

        if (fd < 0)
            continue;
        if (log != NULL) {
            fprintf(log, "conn %d\n", served + 1);
            fflush(log);
        }
        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        if (SSL_accept(ssl) == 1) {
            while (read_request(ssl, req, sizeof req, &len, log)) {
                int idx = r < nresp ? r : nresp - 1;
                r++;
                if (silent) {
                    sleep(30);
                    break;
                }
                if (!write_all(ssl, resp[idx], rlen[idx]))
                    break;
                if (!keep)
                    break;
            }
            if (!abrupt)
                SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        close(fd);
    }
    if (log != NULL)
        fclose(log);
    for (i = 0; i < nresp; i++)
        free(resp[i]);
    close(lfd);
    SSL_CTX_free(ctx);
    return 0;
}
