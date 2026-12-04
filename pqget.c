/*
 * pqget - HTTP/1.1 client for Linux over TLS 1.3 restricted to the NSA
 *         CNSA 2.0 suite; the counterpart of pqhttpd.
 *
 *   protocol          TLS 1.3 only
 *   cipher suite      TLS_AES_256_GCM_SHA384 only
 *   key establishment ML-KEM-1024 only (no hybrids)
 *   authentication    ML-DSA-87 only, and every certificate in the verified
 *                     chain must carry an ML-DSA-87 key and signature
 *   also              no session resumption, no 0-RTT, certificate and
 *                     host name / IP address always verified (no override)
 *
 * Policy source: draft-becker-cnsa2-tls-profile (NSA) and the NSA CNSA 2.0
 * FAQ.  A server that does not meet it is refused before any HTTP data is
 * sent.
 *
 * Responses are parsed strictly (RFC 9112): Content-Length, chunked and
 * close-delimited bodies; a close-delimited body is only accepted when the
 * server ends it with a TLS close_notify, so truncation is always detected.
 *
 * Requires: Linux, OpenSSL >= 3.5.
 */
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/opensslv.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or newer is required (ML-KEM-1024 and ML-DSA-87 in TLS 1.3)"
#endif

/* ------------------------------------------------------------------------ */
/* Policy and limits                                                         */
/* ------------------------------------------------------------------------ */

#define CLIENT_NAME         "pqget/1.0"

#define CNSA_CIPHERSUITE    "TLS_AES_256_GCM_SHA384"
#define CNSA_GROUP          "MLKEM1024"
#define CNSA_SIGALG         "mldsa87"
#define CNSA_KEYTYPE        "ML-DSA-87"

#define HEAD_MAX            65536   /* response status line + header section */
#define MAX_FIELDS          256
#define LINE_MAX_CHUNK      8192    /* chunk-size line / trailer line          */
#define TRAILER_MAX         65536
#define MAX_REDIRECTS       10
#define MAX_INTERIM         10      /* 1xx responses before the final one      */
#define MAX_EXTRA_HEADERS   32
#define EXTRA_HEADER_MAX    1024
#define URL_MAX             16384
#define DEFAULT_TIMEOUT     30

enum { EX_OK = 0, EX_LOCAL = 1, EX_CONN = 2, EX_PROTO = 3, EX_HTTP = 4 };
#define STALE               100     /* internal: reused connection died */

/* ------------------------------------------------------------------------ */
/* Options and state                                                         */
/* ------------------------------------------------------------------------ */

static struct {
    const char *cafile;
    const char *capath;
    const char *outfile;
    const char *extra[MAX_EXTRA_HEADERS];
    int nextra;
    int timeout;
    bool head;
    bool include;
    bool follow;
    bool fail;
    bool verbose;
    bool fips;
} g_opt = { NULL, NULL, NULL, { NULL }, 0, DEFAULT_TIMEOUT,
            false, false, false, false, false, false };

static char g_err[1024];

struct url {
    char host[256];             /* lower-case name or IP literal (no [])  */
    char port[6];
    char authority[300];        /* Host header value                      */
    bool ip_literal;
    char path[URL_MAX];         /* origin-form, percent-encoded           */
};

struct resp {
    int status;
    int minor;
    int nfields;
    bool cl_seen;               /* any Content-Length field               */
    bool cl_have;               /* a valid value has been recorded        */
    bool cl_bad;                /* invalid or conflicting values          */
    unsigned long long cl;
    bool has_te;
    bool te_bad;
    int te_count;
    bool te_last_chunked;
    bool conn_close;
    bool conn_keep_alive;
    int location_count;
    const char *location;       /* points into the head buffer            */
    size_t location_len;
};

enum body { B_NONE, B_LENGTH, B_CHUNKED, B_CLOSE };

struct conn {
    int (*rawread)(struct conn *, char *, size_t);
    SSL *ssl;
    int fd;
    const char *mem;            /* in-memory source (tests / fuzzing)     */
    size_t memlen, mempos;
    char host[256];
    char port[6];
    bool reusable;
    bool dead;                  /* fatal TLS error: no close_notify       */
    int eof;                    /* 0 no, 1 close_notify, 2 without it     */
    unsigned long long rx;      /* application bytes received             */
    size_t pos, len;
    char buf[HEAD_MAX + 16384];
};

struct sink {
    int fd;
    bool discard;
    unsigned long long n;
};

static struct conn *g_conn;
static char g_head[HEAD_MAX];
static size_t g_headlen;

static char g_tmpname[PATH_MAX + 16];
static volatile sig_atomic_t g_tmpactive;

/* ------------------------------------------------------------------------ */
/* Messages                                                                  */
/* ------------------------------------------------------------------------ */

static void seterr(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void seterr(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(g_err, sizeof g_err, fmt, ap);
    va_end(ap);
}

static const char *ssl_errstr(void)
{
    static char buf[256];
    unsigned long e = ERR_peek_last_error();

    if (e == 0)
        snprintf(buf, sizeof buf, "connection closed by peer");
    else
        ERR_error_string_n(e, buf, sizeof buf);
    ERR_clear_error();
    return buf;
}

/* Print to stderr with everything but printable ASCII escaped. */
static void vprint(const char *prefix, const char *s, size_t n)
{
    static const char hex[] = "0123456789abcdef";
    char line[1200];
    size_t o = 0, i;

    if (!g_opt.verbose)
        return;
    for (i = 0; i < n && o + 5 < sizeof line; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x20 && c < 0x7f && c != '\\') {
            line[o++] = (char)c;
        } else {
            line[o++] = '\\';
            line[o++] = 'x';
            line[o++] = hex[c >> 4];
            line[o++] = hex[c & 15];
        }
    }
    line[o] = '\0';
    fprintf(stderr, "%s%s%s\n", prefix, line, i < n ? "..." : "");
}

static void vlog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void vlog(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    int n;

    if (!g_opt.verbose)
        return;
    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    vprint("* ", buf, (size_t)n < sizeof buf ? (size_t)n : sizeof buf - 1);
}

/* Print each line of a header block (request or response) on stderr. */
static void vprint_block(const char *prefix, const char *s, size_t n)
{
    size_t i = 0;

    while (g_opt.verbose && i < n) {
        const char *e = memchr(s + i, '\n', n - i);
        size_t l = e ? (size_t)(e - (s + i)) : n - i;
        size_t ll = (l > 0 && s[i + l - 1] == '\r') ? l - 1 : l;

        if (ll > 0)
            vprint(prefix, s + i, ll);
        i += l + 1;
    }
}

/* ------------------------------------------------------------------------ */
/* ASCII helpers (locale independent)                                        */
/* ------------------------------------------------------------------------ */

static bool is_digit(unsigned char c) { return c >= '0' && c <= '9'; }

static bool is_alpha(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static bool is_alnum(unsigned char c) { return is_digit(c) || is_alpha(c); }

static bool is_tchar(unsigned char c)
{
    return is_alnum(c) || (c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

static unsigned char to_lower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static bool ieq(const char *a, size_t alen, const char *b)
{
    size_t i;

    if (strlen(b) != alen)
        return false;
    for (i = 0; i < alen; i++)
        if (to_lower((unsigned char)a[i]) != to_lower((unsigned char)b[i]))
            return false;
    return true;
}

static int hexval(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static bool is_ows(char c) { return c == ' ' || c == '\t'; }

/* ------------------------------------------------------------------------ */
/* URLs                                                                      */
/* ------------------------------------------------------------------------ */

/* Copy path [? query] into out, dropping any fragment and percent-encoding
 * bytes that may not appear raw in a request-target. */
static int encode_path(const char *p, size_t n, char *out, size_t outsz)
{
    static const char hex[] = "0123456789ABCDEF";
    const char *hash = memchr(p, '#', n);
    size_t o = 0, i;

    if (hash != NULL)
        n = (size_t)(hash - p);
    if (n == 0 || p[0] != '/')
        out[o++] = '/';
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)p[i];

        if (o + 4 > outsz) {
            seterr("URL path too long");
            return -1;
        }
        if (c <= 0x20 || c >= 0x7f) {
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    return 0;
}

static void remove_dot_segments(char *s);

static int parse_url(const char *s, struct url *u)
{
    size_t n = strlen(s), a, e, i, hl, pl = 0;
    const char *h, *pp = NULL;
    bool ipv6 = false;

    memset(u, 0, sizeof *u);
    if (n >= URL_MAX) {
        seterr("URL too long");
        return -1;
    }
    if (n >= 8 && ieq(s, 8, "https://")) {
        a = 8;
    } else if (n >= 7 && ieq(s, 7, "http://")) {
        seterr("refusing plaintext http:// URL; only https:// is supported");
        return -1;
    } else {
        seterr("unsupported URL (expected https://host[:port]/path)");
        return -1;
    }
    e = a;
    while (e < n && s[e] != '/' && s[e] != '?' && s[e] != '#')
        e++;
    if (memchr(s + a, '@', e - a) != NULL) {
        seterr("user names or passwords in URLs are not supported");
        return -1;
    }

    if (e > a && s[a] == '[') {
        const char *rb = memchr(s + a, ']', e - a);
        struct in6_addr x;

        if (rb == NULL) {
            seterr("unterminated IPv6 address in URL");
            return -1;
        }
        h = s + a + 1;
        hl = (size_t)(rb - h);
        if (rb + 1 < s + e) {
            if (rb[1] != ':') {
                seterr("malformed authority in URL");
                return -1;
            }
            pp = rb + 2;
            pl = (size_t)(s + e - pp);
        }
        if (hl == 0 || hl >= 46) {
            seterr("invalid IPv6 address in URL");
            return -1;
        }
        memcpy(u->host, h, hl);
        u->host[hl] = '\0';
        if (inet_pton(AF_INET6, u->host, &x) != 1) {
            seterr("invalid IPv6 address in URL");
            return -1;
        }
        u->ip_literal = true;
        ipv6 = true;
    } else {
        const char *colon = memchr(s + a, ':', e - a);
        struct in_addr y;

        h = s + a;
        hl = colon ? (size_t)(colon - h) : e - a;
        if (colon != NULL) {
            pp = colon + 1;
            pl = (size_t)(s + e - pp);
        }
        if (hl == 0 || hl > 253) {
            seterr("missing or invalid host name in URL");
            return -1;
        }
        for (i = 0; i < hl; i++) {
            unsigned char c = (unsigned char)h[i];
            if (!is_alnum(c) && c != '-' && c != '.' && c != '_') {
                seterr("invalid character in host name (give internationalised names in punycode)");
                return -1;
            }
            u->host[i] = (char)to_lower(c);
        }
        u->host[hl] = '\0';
        if (inet_pton(AF_INET, u->host, &y) == 1)
            u->ip_literal = true;
    }

    if (pp != NULL && pl > 0) {
        long v = 0;

        if (pl > 5) {
            seterr("invalid port in URL");
            return -1;
        }
        for (i = 0; i < pl; i++) {
            if (!is_digit((unsigned char)pp[i])) {
                seterr("invalid port in URL");
                return -1;
            }
            v = v * 10 + (pp[i] - '0');
        }
        if (v < 1 || v > 65535) {
            seterr("invalid port in URL");
            return -1;
        }
        snprintf(u->port, sizeof u->port, "%ld", v);
    } else {
        snprintf(u->port, sizeof u->port, "443");
    }

    snprintf(u->authority, sizeof u->authority, "%s%s%s%s%s",
             ipv6 ? "[" : "", u->host, ipv6 ? "]" : "",
             strcmp(u->port, "443") != 0 ? ":" : "",
             strcmp(u->port, "443") != 0 ? u->port : "");

    /* path-abempty [ "?" query ]: drop the fragment and remove dot segments
     * (RFC 3986 sections 5.2.2 and 6.2.2.3), keep the query as it is. */
    {
        static char tmp[URL_MAX + 2];
        const char *rest = s + e, *hash, *q;
        size_t rl = n - e, plen, o = 0;

        hash = memchr(rest, '#', rl);
        if (hash != NULL)
            rl = (size_t)(hash - rest);
        q = memchr(rest, '?', rl);
        plen = q != NULL ? (size_t)(q - rest) : rl;
        if (plen == 0 || rest[0] != '/')
            tmp[o++] = '/';
        memcpy(tmp + o, rest, plen);
        tmp[o + plen] = '\0';
        remove_dot_segments(tmp);
        o = strlen(tmp);
        if (q != NULL) {
            memcpy(tmp + o, q, rl - plen);
            o += rl - plen;
        }
        return encode_path(tmp, o, u->path, sizeof u->path);
    }
}

static void pop_segment(char *out, size_t *o)
{
    while (*o > 0 && out[*o - 1] != '/')
        (*o)--;
    if (*o > 0)
        (*o)--;
}

/* RFC 3986 section 5.2.4, in place; s must be shorter than URL_MAX. */
static void remove_dot_segments(char *s)
{
    static char out[URL_MAX];
    size_t i = 0, o = 0, n = strlen(s);

    while (i < n) {
        const char *in = s + i;
        size_t r = n - i;

        if (r >= 3 && memcmp(in, "../", 3) == 0) {
            i += 3;
        } else if (r >= 2 && memcmp(in, "./", 2) == 0) {
            i += 2;
        } else if (r >= 3 && memcmp(in, "/./", 3) == 0) {
            i += 2;
        } else if (r == 2 && memcmp(in, "/.", 2) == 0) {
            s[i + 1] = '/';
            i += 1;
        } else if (r >= 4 && memcmp(in, "/../", 4) == 0) {
            i += 3;
            pop_segment(out, &o);
        } else if (r == 3 && memcmp(in, "/..", 3) == 0) {
            s[i + 2] = '/';
            i += 2;
            pop_segment(out, &o);
        } else if ((r == 1 && in[0] == '.') || (r == 2 && memcmp(in, "..", 2) == 0)) {
            i = n;
        } else {
            if (s[i] == '/')
                out[o++] = s[i++];
            while (i < n && s[i] != '/')
                out[o++] = s[i++];
        }
    }
    if (o == 0)
        out[o++] = '/';
    out[o] = '\0';
    memcpy(s, out, o + 1);
}

/* Resolve a Location value against base (RFC 3986 section 5.2). */
static int resolve_location(const struct url *base, const char *loc, size_t ll, struct url *out)
{
    static char ref[URL_MAX], merged[URL_MAX + 8], tmp[URL_MAX + 8];
    const char *q, *bq;
    size_t i, rpl, bpl;
    int n;

    if (ll == 0 || ll >= URL_MAX - 8) {
        seterr("invalid Location in redirect");
        return -1;
    }
    memcpy(ref, loc, ll);
    ref[ll] = '\0';
    if (strchr(ref, '#') != NULL)
        *strchr(ref, '#') = '\0';

    if (is_alpha((unsigned char)ref[0])) {
        for (i = 1; is_alnum((unsigned char)ref[i]) || ref[i] == '+' || ref[i] == '-' ||
                    ref[i] == '.'; i++)
            ;
        if (ref[i] == ':') {
            if (ieq(ref, i, "https"))
                return parse_url(ref, out);
            seterr("refusing redirect to a non-https URL");
            return -1;
        }
    }
    if (ref[0] == '/' && ref[1] == '/') {
        n = snprintf(tmp, sizeof tmp, "https:%s", ref);
        if (n < 0 || (size_t)n >= sizeof tmp) {
            seterr("Location too long");
            return -1;
        }
        return parse_url(tmp, out);
    }

    memcpy(out->host, base->host, sizeof out->host);
    memcpy(out->port, base->port, sizeof out->port);
    memcpy(out->authority, base->authority, sizeof out->authority);
    out->ip_literal = base->ip_literal;

    q = strchr(ref, '?');
    rpl = q ? (size_t)(q - ref) : strlen(ref);
    bq = strchr(base->path, '?');
    bpl = bq ? (size_t)(bq - base->path) : strlen(base->path);

    if (rpl == 0) {
        memcpy(merged, base->path, bpl);
        merged[bpl] = '\0';
        if (q == NULL && bq != NULL)
            q = bq;                         /* keep the base query */
    } else if (ref[0] == '/') {
        memcpy(merged, ref, rpl);
        merged[rpl] = '\0';
    } else {
        size_t dir = bpl;

        while (dir > 0 && base->path[dir - 1] != '/')
            dir--;
        if (dir + rpl >= URL_MAX) {
            seterr("Location too long");
            return -1;
        }
        memcpy(merged, base->path, dir);
        memcpy(merged + dir, ref, rpl);
        merged[dir + rpl] = '\0';
    }
    remove_dot_segments(merged);
    n = snprintf(tmp, sizeof tmp, "%s%s", merged, q ? q : "");
    if (n < 0 || (size_t)n >= sizeof tmp) {
        seterr("Location too long");
        return -1;
    }
    return encode_path(tmp, (size_t)n, out->path, sizeof out->path);
}

/* ------------------------------------------------------------------------ */
/* Response head parsing (RFC 9112).  Pure functions.                        */
/* ------------------------------------------------------------------------ */

static size_t find_head_end(const char *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        size_t j;

        if (b[i] != '\n')
            continue;
        j = i + 1;
        if (j < n && b[j] == '\r')
            j++;
        if (j < n && b[j] == '\n')
            return j + 1;
    }
    return 0;
}


/* Content-Length = 1*DIGIT, possibly repeated as an identical list. */
static void parse_cl_list(const char *v, size_t n, struct resp *r)
{
    size_t i = 0;

    r->cl_seen = true;
    for (;;) {
        unsigned long long x = 0;
        size_t s, e, k;
        bool ok = true;

        while (i < n && is_ows(v[i]))
            i++;
        s = i;
        while (i < n && v[i] != ',')
            i++;
        e = i;
        while (e > s && is_ows(v[e - 1]))
            e--;
        if (e == s || e - s > 18)
            ok = false;
        for (k = s; ok && k < e; k++) {
            if (!is_digit((unsigned char)v[k]))
                ok = false;
            else
                x = x * 10 + (unsigned long long)(v[k] - '0');
        }
        if (!ok || (r->cl_have && x != r->cl)) {
            r->cl_bad = true;
        } else {
            r->cl = x;
            r->cl_have = true;
        }
        if (i >= n)
            break;
        i++;                                /* skip ',' */
    }
}

/* Transfer-Encoding = #transfer-coding; only a lone "chunked" is usable. */
static void parse_te_list(const char *v, size_t n, struct resp *r)
{
    size_t i = 0;

    r->has_te = true;
    while (i < n) {
        size_t s, e, k;

        while (i < n && (is_ows(v[i]) || v[i] == ','))
            i++;
        if (i >= n)
            break;
        s = i;
        while (i < n && v[i] != ',' && v[i] != ';' && !is_ows(v[i]))
            i++;
        e = i;
        for (k = s; k < e; k++)
            if (!is_tchar((unsigned char)v[k]))
                r->te_bad = true;
        r->te_count++;
        r->te_last_chunked = ieq(v + s, e - s, "chunked");
        while (i < n && v[i] != ',')        /* skip parameters */
            i++;
    }
}

static void parse_connection(const char *v, size_t n, struct resp *r)
{
    size_t i = 0;

    while (i < n) {
        size_t s, e;

        while (i < n && (is_ows(v[i]) || v[i] == ','))
            i++;
        s = i;
        while (i < n && v[i] != ',')
            i++;
        e = i;
        while (e > s && is_ows(v[e - 1]))
            e--;
        if (ieq(v + s, e - s, "close"))
            r->conn_close = true;
        else if (ieq(v + s, e - s, "keep-alive"))
            r->conn_keep_alive = true;
    }
}

/* Parse a complete response head h[0..n).  0 = ok, -1 = error (g_err). */
static int parse_response_head(const char *h, size_t n, struct resp *r)
{
    const char *eol;
    size_t llen, pos, i;
    bool ended = false, last_framing = false;

    memset(r, 0, sizeof *r);
    for (i = 0; i < n; i++) {
        if (h[i] == '\0') {
            seterr("NUL byte in response header");
            return -1;
        }
        if (h[i] == '\r' && (i + 1 >= n || h[i + 1] != '\n')) {
            seterr("bare CR in response header");
            return -1;
        }
    }

    /* status-line = HTTP-version SP 3DIGIT SP [ reason-phrase ] */
    eol = memchr(h, '\n', n);
    if (eol == NULL) {
        seterr("malformed status line");
        return -1;
    }
    llen = (size_t)(eol - h);
    pos = llen + 1;
    if (llen > 0 && h[llen - 1] == '\r')
        llen--;
    if (llen < 12 || memcmp(h, "HTTP/", 5) != 0 || !is_digit((unsigned char)h[5]) ||
        h[6] != '.' || !is_digit((unsigned char)h[7]) || h[8] != ' ' ||
        !is_digit((unsigned char)h[9]) || !is_digit((unsigned char)h[10]) ||
        !is_digit((unsigned char)h[11]) || (llen > 12 && h[12] != ' ')) {
        seterr("malformed status line");
        return -1;
    }
    if (h[5] != '1') {
        seterr("unsupported protocol version HTTP/%c.%c", h[5], h[7]);
        return -1;
    }
    r->minor = h[7] - '0';
    if (r->minor > 1)
        r->minor = 1;
    r->status = (h[9] - '0') * 100 + (h[10] - '0') * 10 + (h[11] - '0');
    if (r->status < 100 || r->status > 599) {
        seterr("invalid status code %d", r->status);
        return -1;
    }
    for (i = 13; i < llen; i++) {
        unsigned char c = (unsigned char)h[i];
        if ((c < 0x20 && c != '\t') || c == 0x7f) {
            seterr("control character in reason phrase");
            return -1;
        }
    }

    while (pos < n) {
        const char *l = h + pos, *e, *colon, *v;
        size_t ll, nlen, vlen;

        e = memchr(l, '\n', n - pos);
        if (e == NULL) {
            seterr("malformed response header section");
            return -1;
        }
        ll = (size_t)(e - l);
        pos += ll + 1;
        if (ll > 0 && l[ll - 1] == '\r')
            ll--;
        if (ll == 0) {
            ended = true;
            break;
        }
        for (i = 0; i < ll; i++) {
            unsigned char c = (unsigned char)l[i];
            if ((c < 0x20 && c != '\t') || c == 0x7f) {
                seterr("control character in response header");
                return -1;
            }
        }
        if (l[0] == ' ' || l[0] == '\t') {
            /* obs-fold: harmless continuation of an ordinary field, but
             * never allowed for fields that decide message framing. */
            if (r->nfields == 0 || last_framing) {
                seterr("folded (obs-fold) %s in response",
                       r->nfields ? "framing header field" : "line before any field");
                return -1;
            }
            continue;
        }
        if (++r->nfields > MAX_FIELDS) {
            seterr("more than %d response header fields", MAX_FIELDS);
            return -1;
        }
        colon = memchr(l, ':', ll);
        if (colon == NULL || colon == l) {
            seterr("malformed response header field");
            return -1;
        }
        nlen = (size_t)(colon - l);
        for (i = 0; i < nlen; i++) {
            if (!is_tchar((unsigned char)l[i])) {
                seterr("invalid response header field name");
                return -1;
            }
        }
        v = colon + 1;
        vlen = ll - nlen - 1;
        while (vlen > 0 && is_ows(v[0])) {
            v++;
            vlen--;
        }
        while (vlen > 0 && is_ows(v[vlen - 1]))
            vlen--;

        last_framing = true;
        if (ieq(l, nlen, "content-length")) {
            parse_cl_list(v, vlen, r);
        } else if (ieq(l, nlen, "transfer-encoding")) {
            parse_te_list(v, vlen, r);
        } else if (ieq(l, nlen, "connection")) {
            parse_connection(v, vlen, r);
        } else if (ieq(l, nlen, "location")) {
            if (r->location_count++ == 0) {
                r->location = v;
                r->location_len = vlen;
            }
        } else {
            last_framing = false;
        }
    }
    if (!ended || pos != n) {
        seterr("malformed response header section");
        return -1;
    }
    return 0;
}

/* RFC 9112 section 6.3, strictly. */
static int body_mode(const struct resp *r, bool head_req, enum body *m)
{
    if (head_req || r->status < 200 || r->status == 204 || r->status == 304) {
        *m = B_NONE;
        return 0;
    }
    if (r->has_te) {
        if (r->minor == 0) {
            seterr("Transfer-Encoding in an HTTP/1.0 response");
            return -1;
        }
        if (r->cl_seen) {
            seterr("response has both Transfer-Encoding and Content-Length "
                   "(possible response smuggling)");
            return -1;
        }
        if (r->te_bad || r->te_count != 1 || !r->te_last_chunked) {
            seterr("unsupported Transfer-Encoding (only \"chunked\" is accepted)");
            return -1;
        }
        *m = B_CHUNKED;
        return 0;
    }
    if (r->cl_bad) {
        seterr("invalid or conflicting Content-Length");
        return -1;
    }
    *m = r->cl_have ? B_LENGTH : B_CLOSE;
    return 0;
}

static bool keep_alive(const struct resp *r)
{
    if (r->conn_close)
        return false;
    return r->minor >= 1 || r->conn_keep_alive;
}

static bool is_redirect(int status)
{
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

/* ------------------------------------------------------------------------ */
/* Buffered input                                                            */
/* ------------------------------------------------------------------------ */

/* >0 bytes; 0 EOF with close_notify; -1 EOF without it; -2 error (g_err). */
static int ssl_rawread(struct conn *c, char *b, size_t n)
{
    int k = SSL_read(c->ssl, b, n > INT_MAX ? INT_MAX : (int)n);
    int err;
    unsigned long e;

    if (k > 0)
        return k;
    err = SSL_get_error(c->ssl, k);
    if (err == SSL_ERROR_ZERO_RETURN)
        return 0;
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        ERR_clear_error();
        seterr("timed out waiting for the server");
        return -2;
    }
    c->dead = true;
    e = ERR_peek_last_error();
    if ((err == SSL_ERROR_SSL && ERR_GET_LIB(e) == ERR_LIB_SSL &&
         ERR_GET_REASON(e) == SSL_R_UNEXPECTED_EOF_WHILE_READING) ||
        (err == SSL_ERROR_SYSCALL && e == 0 && errno == 0)) {
        ERR_clear_error();
        return -1;
    }
    if (err == SSL_ERROR_SYSCALL && e == 0)
        seterr("connection error: %s", strerror(errno));
    else
        seterr("TLS error: %s", ssl_errstr());
    return -2;
}

#ifdef PQGET_NO_MAIN
/* In-memory source: the whole buffer, then a clean close_notify EOF. */
static int mem_rawread(struct conn *c, char *b, size_t n)
{
    size_t k = c->memlen - c->mempos;

    if (k == 0)
        return 0;
    if (k > n)
        k = n;
    if (k > 4096)
        k = 4096;
    memcpy(b, c->mem + c->mempos, k);
    c->mempos += k;
    return (int)k;
}
#endif

/* 1 = more data buffered, 0 = EOF (c->eof set), -1 = error (g_err). */
static int rd_fill(struct conn *c)
{
    int n;

    if (c->eof)
        return 0;
    if (c->pos == c->len) {
        c->pos = c->len = 0;
    } else if (c->pos > 0) {
        memmove(c->buf, c->buf + c->pos, c->len - c->pos);
        c->len -= c->pos;
        c->pos = 0;
    }
    if (c->len == sizeof c->buf) {
        seterr("internal error: input buffer full");
        return -1;
    }
    n = c->rawread(c, c->buf + c->len, sizeof c->buf - c->len);
    if (n > 0) {
        c->len += (size_t)n;
        c->rx += (unsigned long long)n;
        return 1;
    }
    if (n == 0) {
        c->eof = 1;
        return 0;
    }
    if (n == -1) {
        c->eof = 2;
        return 0;
    }
    return -1;
}

static int need_data(struct conn *c, const char *where)
{
    while (c->pos == c->len) {
        int r = rd_fill(c);
        if (r < 0)
            return EX_CONN;
        if (r == 0) {
            seterr("connection closed %s (response truncated)", where);
            return EX_PROTO;
        }
    }
    return 0;
}

static int sink_write(struct sink *s, const char *p, size_t n)
{
    s->n += n;
    if (s->discard)
        return 0;
    while (n > 0) {
        ssize_t k = write(s->fd, p, n);
        if (k < 0) {
            if (errno == EINTR)
                continue;
            seterr("cannot write output: %s", strerror(errno));
            return -1;
        }
        p += k;
        n -= (size_t)k;
    }
    return 0;
}

static int read_exact(struct conn *c, unsigned long long rem, struct sink *s, const char *where)
{
    while (rem > 0) {
        size_t avail, k;
        int rc = need_data(c, where);

        if (rc != 0)
            return rc;
        avail = c->len - c->pos;
        k = (unsigned long long)avail < rem ? avail : (size_t)rem;
        if (sink_write(s, c->buf + c->pos, k) < 0)
            return EX_LOCAL;
        c->pos += k;
        rem -= k;
    }
    return 0;
}

/* One line (LF or CRLF terminated) of at most max bytes, without the EOL. */
static int read_line(struct conn *c, char *out, size_t max, size_t *outlen, const char *what)
{
    for (;;) {
        size_t avail = c->len - c->pos, l, full, i;
        const char *start = c->buf + c->pos;
        const char *nl = memchr(start, '\n', avail);
        int fr;

        if (nl != NULL) {
            l = (size_t)(nl - start);
            full = l + 1;
            if (l > 0 && start[l - 1] == '\r')
                l--;
            if (l > max) {
                seterr("%s line too long", what);
                return EX_PROTO;
            }
            for (i = 0; i < l; i++) {
                if (start[i] == '\0' || start[i] == '\r') {
                    seterr("invalid byte in %s line", what);
                    return EX_PROTO;
                }
            }
            memcpy(out, start, l);
            out[l] = '\0';
            *outlen = l;
            c->pos += full;
            return 0;
        }
        if (avail > max + 1) {
            seterr("%s line too long", what);
            return EX_PROTO;
        }
        fr = rd_fill(c);
        if (fr < 0)
            return EX_CONN;
        if (fr == 0) {
            seterr("connection closed inside %s (response truncated)", what);
            return EX_PROTO;
        }
    }
}

static int parse_chunk_size(const char *l, size_t n, unsigned long long *sz)
{
    unsigned long long v = 0;
    size_t i = 0;

    while (i < n && hexval((unsigned char)l[i]) >= 0) {
        if (v > (ULLONG_MAX >> 4))
            return -1;
        v = v * 16 + (unsigned long long)hexval((unsigned char)l[i]);
        i++;
    }
    if (i == 0)
        return -1;
    while (i < n && is_ows(l[i]))
        i++;
    if (i < n && l[i] != ';')
        return -1;
    for (; i < n; i++) {
        unsigned char ch = (unsigned char)l[i];
        if ((ch < 0x20 && ch != '\t') || ch == 0x7f)
            return -1;
    }
    *sz = v;
    return 0;
}

static int read_chunked(struct conn *c, struct sink *s)
{
    static char line[LINE_MAX_CHUNK + 1];
    size_t l, total = 0;
    int rc;

    for (;;) {
        unsigned long long sz;

        rc = read_line(c, line, LINE_MAX_CHUNK, &l, "chunk-size");
        if (rc != 0)
            return rc;
        if (parse_chunk_size(line, l, &sz) < 0) {
            seterr("invalid chunk-size line in chunked response");
            return EX_PROTO;
        }
        if (sz == 0)
            break;
        rc = read_exact(c, sz, s, "inside a chunk");
        if (rc != 0)
            return rc;
        rc = need_data(c, "after chunk data");
        if (rc != 0)
            return rc;
        if (c->buf[c->pos] == '\r') {
            c->pos++;
            rc = need_data(c, "after chunk data");
            if (rc != 0)
                return rc;
        }
        if (c->buf[c->pos] != '\n') {
            seterr("missing CRLF after chunk data");
            return EX_PROTO;
        }
        c->pos++;
    }
    /* trailer section: validated and discarded */
    for (;;) {
        const char *colon;
        size_t i;

        rc = read_line(c, line, LINE_MAX_CHUNK, &l, "trailer");
        if (rc != 0)
            return rc;
        if (l == 0)
            return 0;
        total += l;
        colon = memchr(line, ':', l);
        if (total > TRAILER_MAX || colon == NULL || colon == line) {
            seterr("malformed trailer section");
            return EX_PROTO;
        }
        for (i = 0; i < l; i++) {
            unsigned char ch = (unsigned char)line[i];
            if ((ch < 0x20 && ch != '\t') || ch == 0x7f ||
                (line + i < colon && !is_tchar(ch))) {
                seterr("malformed trailer field");
                return EX_PROTO;
            }
        }
    }
}

static int read_to_close(struct conn *c, struct sink *s)
{
    for (;;) {
        int r;

        if (c->pos < c->len) {
            if (sink_write(s, c->buf + c->pos, c->len - c->pos) < 0)
                return EX_LOCAL;
            c->pos = c->len;
        }
        r = rd_fill(c);
        if (r < 0)
            return EX_CONN;
        if (r == 0) {
            if (c->eof == 1)
                return 0;
            seterr("connection closed without TLS close_notify; response may be truncated");
            return EX_PROTO;
        }
    }
}

/* Read one response head into g_head.  STALE if nothing at all arrived
 * since rx_start (the connection died before answering). */
static int read_head(struct conn *c, unsigned long long rx_start)
{
    for (;;) {
        size_t avail = c->len - c->pos;
        size_t end = find_head_end(c->buf + c->pos, avail);
        int r;

        if (end > 0) {
            if (end > sizeof g_head) {
                seterr("response header section exceeds %d bytes", HEAD_MAX);
                return EX_PROTO;
            }
            memcpy(g_head, c->buf + c->pos, end);
            g_headlen = end;
            c->pos += end;
            return 0;
        }
        if (avail >= HEAD_MAX) {
            seterr("response header section exceeds %d bytes", HEAD_MAX);
            return EX_PROTO;
        }
        r = rd_fill(c);
        if (r <= 0) {
            if (c->rx == rx_start && avail == 0)
                return STALE;
            if (r < 0)
                return EX_CONN;
            seterr("connection closed inside the response header (response truncated)");
            return EX_PROTO;
        }
    }
}

/* Read the body that belongs to r.  0 or an exit code. */
static int read_body(struct conn *c, const struct resp *r, bool head_req, struct sink *s)
{
    enum body m;
    int rc = 0;

    if (body_mode(r, head_req, &m) < 0)
        return EX_PROTO;
    switch (m) {
    case B_NONE:
        break;
    case B_LENGTH:
        rc = read_exact(c, r->cl, s, "before the end of the body");
        break;
    case B_CHUNKED:
        rc = read_chunked(c, s);
        break;
    case B_CLOSE:
        rc = read_to_close(c, s);
        break;
    }
    c->reusable = rc == 0 && m != B_CLOSE && keep_alive(r) && c->pos == c->len &&
                  c->eof == 0 && !c->dead;
    return rc;
}

/* ------------------------------------------------------------------------ */
/* TLS                                                                       */
/* ------------------------------------------------------------------------ */

static SSL_CTX *make_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());

    if (ctx == NULL) {
        seterr("SSL_CTX_new failed: %s", ssl_errstr());
        return NULL;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_ciphersuites(ctx, CNSA_CIPHERSUITE) != 1 ||
        SSL_CTX_set1_groups_list(ctx, CNSA_GROUP) != 1 ||
        SSL_CTX_set1_sigalgs_list(ctx, CNSA_SIGALG) != 1) {
        seterr("cannot configure the CNSA 2.0 TLS policy: %s", ssl_errstr());
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(ctx), X509_V_FLAG_X509_STRICT);
    /* note: SSL_CTX_set_alpn_protos returns 0 on success */
    if (SSL_CTX_set_alpn_protos(ctx, (const unsigned char *)"\x08http/1.1", 9) != 0) {
        seterr("cannot set ALPN");
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (g_opt.cafile != NULL || g_opt.capath != NULL) {
        if (SSL_CTX_load_verify_locations(ctx, g_opt.cafile, g_opt.capath) != 1) {
            seterr("cannot load trust anchors from %s: %s",
                   g_opt.cafile ? g_opt.cafile : g_opt.capath, ssl_errstr());
            SSL_CTX_free(ctx);
            return NULL;
        }
    } else if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
        seterr("cannot load the system trust store: %s", ssl_errstr());
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static bool cert_is_cnsa(X509 *x, int depth)
{
    EVP_PKEY *pk = X509_get0_pubkey(x);
    int sig = X509_get_signature_nid(x);

    if (pk == NULL || !EVP_PKEY_is_a(pk, CNSA_KEYTYPE)) {
        seterr("certificate at depth %d has a %s key; CNSA 2.0 requires ML-DSA-87",
               depth, pk ? EVP_PKEY_get0_type_name(pk) : "unreadable");
        return false;
    }
    if (sig != NID_ML_DSA_87) {
        seterr("certificate at depth %d is signed with %s; CNSA 2.0 requires ML-DSA-87",
               depth, sig != NID_undef ? OBJ_nid2sn(sig) : "an unknown algorithm");
        return false;
    }
    return true;
}

/* Everything that was negotiated must be CNSA 2.0; checked before any
 * application data is sent. */
static bool check_session(SSL *ssl)
{
    const SSL_CIPHER *ci = SSL_get_current_cipher(ssl);
    const char *grp = SSL_get0_group_name(ssl);
    const unsigned char *alpn = NULL;
    unsigned int alpnlen = 0;
    STACK_OF(X509) *chain;
    int nid = NID_undef, i;

    if (SSL_get_verify_result(ssl) != X509_V_OK || SSL_get0_peer_certificate(ssl) == NULL) {
        seterr("server certificate was not verified");
        return false;
    }
    if (SSL_version(ssl) != TLS1_3_VERSION) {
        seterr("server negotiated %s, not TLS 1.3", SSL_get_version(ssl));
        return false;
    }
    if (ci == NULL || strcmp(SSL_CIPHER_get_name(ci), CNSA_CIPHERSUITE) != 0) {
        seterr("server negotiated cipher %s", ci ? SSL_CIPHER_get_name(ci) : "none");
        return false;
    }
    if (grp == NULL || strcmp(grp, CNSA_GROUP) != 0) {
        seterr("server negotiated key exchange %s", grp ? grp : "none");
        return false;
    }
    if (SSL_get_peer_signature_type_nid(ssl, &nid) != 1 || nid != NID_ML_DSA_87) {
        seterr("server signed the handshake with %s",
               nid != NID_undef ? OBJ_nid2sn(nid) : "an unknown algorithm");
        return false;
    }
    if (SSL_session_reused(ssl)) {
        seterr("unexpected session resumption");
        return false;
    }
    SSL_get0_alpn_selected(ssl, &alpn, &alpnlen);
    if (alpnlen != 0 && (alpnlen != 8 || memcmp(alpn, "http/1.1", 8) != 0)) {
        seterr("server selected an ALPN protocol other than http/1.1");
        return false;
    }
    chain = SSL_get0_verified_chain(ssl);
    if (chain == NULL || sk_X509_num(chain) < 1) {
        seterr("no verified certificate chain");
        return false;
    }
    for (i = 0; i < sk_X509_num(chain); i++)
        if (!cert_is_cnsa(sk_X509_value(chain, i), i))
            return false;
    return true;
}

static int tcp_connect(const struct url *u, char *peer, size_t peersz)
{
    struct addrinfo hints, *res = NULL, *ai;
    struct timeval tv;
    int fd = -1, rc, last = 0, one = 1, fl;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV | (u->ip_literal ? AI_NUMERICHOST : AI_ADDRCONFIG);
    rc = getaddrinfo(u->host, u->port, &hints, &res);
    if (rc != 0) {
        seterr("cannot resolve %s: %s", u->host, gai_strerror(rc));
        return -1;
    }
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        struct pollfd p;
        int soerr = 0, pr;
        socklen_t sl = sizeof soerr;

        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK,
                    ai->ai_protocol);
        if (fd < 0) {
            last = errno;
            continue;
        }
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) != 0) {
            if (errno != EINPROGRESS) {
                last = errno;
                close(fd);
                fd = -1;
                continue;
            }
            p.fd = fd;
            p.events = POLLOUT;
            p.revents = 0;
            do
                pr = poll(&p, 1, g_opt.timeout * 1000);
            while (pr < 0 && errno == EINTR);
            if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr != 0) {
                last = pr == 0 ? ETIMEDOUT : (pr < 0 ? errno : soerr);
                close(fd);
                fd = -1;
                continue;
            }
        }
        if (getnameinfo(ai->ai_addr, ai->ai_addrlen, peer, (socklen_t)peersz, NULL, 0,
                        NI_NUMERICHOST) != 0)
            snprintf(peer, peersz, "?");
        break;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        seterr("cannot connect to %s port %s: %s", u->host, u->port,
               strerror(last ? last : ECONNREFUSED));
        return -1;
    }
    fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) < 0) {
        seterr("fcntl: %s", strerror(errno));
        close(fd);
        return -1;
    }
    tv.tv_sec = g_opt.timeout;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    return fd;
}

static void close_conn(struct conn *c)
{
    if (c == NULL)
        return;
    if (c->ssl != NULL) {
        if (!c->dead)
            (void)SSL_shutdown(c->ssl);     /* send close_notify */
        SSL_free(c->ssl);
    }
    if (c->fd >= 0)
        close(c->fd);
    ERR_clear_error();
    free(c);
}

static struct conn *open_conn(SSL_CTX *ctx, const struct url *u)
{
    char peer[INET6_ADDRSTRLEN + 1], subj[256], iss[256];
    X509_VERIFY_PARAM *vp;
    struct conn *c;
    int fd;

    fd = tcp_connect(u, peer, sizeof peer);
    if (fd < 0)
        return NULL;
    vlog("connected to %s (%s) port %s", u->host, peer, u->port);
    c = calloc(1, sizeof *c);
    if (c == NULL) {
        close(fd);
        seterr("out of memory");
        return NULL;
    }
    c->fd = fd;
    c->rawread = ssl_rawread;
    memcpy(c->host, u->host, sizeof c->host);
    memcpy(c->port, u->port, sizeof c->port);

    c->ssl = SSL_new(ctx);
    if (c->ssl == NULL || SSL_set_fd(c->ssl, fd) != 1) {
        seterr("SSL_new failed: %s", ssl_errstr());
        c->dead = true;
        close_conn(c);
        return NULL;
    }
    vp = SSL_get0_param(c->ssl);
    X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    /* SNI only for DNS names (RFC 6066); c->host is a writable copy because
     * the OpenSSL macro drops const. */
    if ((!u->ip_literal && SSL_set_tlsext_host_name(c->ssl, c->host) != 1) ||
        (u->ip_literal ? X509_VERIFY_PARAM_set1_ip_asc(vp, u->host) != 1
                       : X509_VERIFY_PARAM_set1_host(vp, u->host, 0) != 1)) {
        seterr("cannot set the expected server identity: %s", ssl_errstr());
        c->dead = true;
        close_conn(c);
        return NULL;
    }
    if (SSL_connect(c->ssl) != 1) {
        long vr = SSL_get_verify_result(c->ssl);

        if (vr != X509_V_OK)
            seterr("certificate verification failed for %s: %s", u->host,
                   X509_verify_cert_error_string(vr));
        else
            seterr("TLS handshake with %s failed: %s", u->host, ssl_errstr());
        ERR_clear_error();
        c->dead = true;
        close_conn(c);
        return NULL;
    }
    if (!check_session(c->ssl)) {
        char why[sizeof g_err];

        memcpy(why, g_err, sizeof why);
        seterr("refusing %s: %s", u->host, why);
        c->dead = true;                     /* send nothing, not even close_notify */
        close_conn(c);
        return NULL;
    }
    X509_NAME_oneline(X509_get_subject_name(SSL_get0_peer_certificate(c->ssl)), subj, sizeof subj);
    X509_NAME_oneline(X509_get_issuer_name(SSL_get0_peer_certificate(c->ssl)), iss, sizeof iss);
    vlog("TLSv1.3 %s %s %s, ALPN http/1.1", CNSA_CIPHERSUITE, CNSA_GROUP, CNSA_KEYTYPE);
    vlog("server certificate: %s, issuer %s", subj, iss);
    vlog("verified chain of %d certificate(s), all ML-DSA-87; name %s matches",
         sk_X509_num(SSL_get0_verified_chain(c->ssl)), u->host);
    return c;
}

/* ------------------------------------------------------------------------ */
/* HTTP exchange                                                             */
/* ------------------------------------------------------------------------ */

static int send_request(struct conn *c, const struct url *u)
{
    static char req[URL_MAX + 1024 + MAX_EXTRA_HEADERS * (EXTRA_HEADER_MAX + 2)];
    size_t n = 0, off = 0;
    int i, k;

    k = snprintf(req, sizeof req,
                 "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: " CLIENT_NAME "\r\nAccept: */*\r\n",
                 g_opt.head ? "HEAD" : "GET", u->path, u->authority);
    if (k < 0 || (size_t)k >= sizeof req) {
        seterr("request too long");
        return EX_LOCAL;
    }
    n = (size_t)k;
    for (i = 0; i < g_opt.nextra; i++) {
        k = snprintf(req + n, sizeof req - n, "%s\r\n", g_opt.extra[i]);
        if (k < 0 || (size_t)k >= sizeof req - n) {
            seterr("request too long");
            return EX_LOCAL;
        }
        n += (size_t)k;
    }
    if (n + 2 >= sizeof req) {
        seterr("request too long");
        return EX_LOCAL;
    }
    req[n++] = '\r';
    req[n++] = '\n';
    vprint_block("> ", req, n);

    while (off < n) {
        int w = SSL_write(c->ssl, req + off, (int)(n - off));
        if (w <= 0) {
            seterr("cannot send the request: %s", ssl_errstr());
            c->dead = true;
            return EX_CONN;
        }
        off += (size_t)w;
    }
    return 0;
}

/* Send the request and read the final (non-1xx) response head. */
static int exchange(SSL_CTX *ctx, const struct url *u, struct resp *r)
{
    int attempt;

    for (attempt = 0; attempt < 2; attempt++) {
        bool reused = g_conn != NULL && g_conn->reusable &&
                      strcmp(g_conn->host, u->host) == 0 && strcmp(g_conn->port, u->port) == 0;
        unsigned long long rx0;
        struct conn *c;
        int rc, interim;

        if (reused) {
            vlog("reusing the connection to %s port %s", u->host, u->port);
        } else {
            close_conn(g_conn);
            g_conn = open_conn(ctx, u);
            if (g_conn == NULL)
                return EX_CONN;
        }
        c = g_conn;
        c->reusable = false;
        rx0 = c->rx;
        rc = send_request(c, u);
        if (rc == EX_CONN && reused)
            goto retry;
        if (rc != 0)
            return rc;

        for (interim = 0;; interim++) {
            rc = read_head(c, rx0);
            if (rc == STALE) {
                if (reused)
                    goto retry;
                if (c->eof != 0) {
                    seterr("server closed the connection without responding");
                    return EX_PROTO;
                }
                return EX_CONN;
            }
            if (rc != 0)
                return rc;
            if (parse_response_head(g_head, g_headlen, r) < 0)
                return EX_PROTO;
            vprint_block("< ", g_head, g_headlen);
            if (r->status >= 200)
                return 0;
            if (r->status == 101) {
                seterr("unexpected 101 Switching Protocols");
                return EX_PROTO;
            }
            if (interim >= MAX_INTERIM) {
                seterr("too many 1xx interim responses");
                return EX_PROTO;
            }
        }
retry:
        vlog("reused connection was closed by the server; reconnecting");
        c->dead = true;
        close_conn(c);
        g_conn = NULL;
    }
    seterr("connection to %s failed", u->host);
    return EX_CONN;
}

static int do_url(SSL_CTX *ctx, const char *s, struct sink *out)
{
    static struct url cur, nxt;
    struct sink discard = { -1, true, 0 };
    struct resp r;
    int redirects = 0, rc;

    if (parse_url(s, &cur) < 0)
        return EX_LOCAL;
    for (;;) {
        rc = exchange(ctx, &cur, &r);
        if (rc != 0)
            return rc;
        if (g_opt.follow && is_redirect(r.status) && r.location_count > 0) {
            if (r.location_count > 1) {
                seterr("redirect with more than one Location field");
                return EX_PROTO;
            }
            if (redirects++ >= MAX_REDIRECTS) {
                seterr("more than %d redirects", MAX_REDIRECTS);
                return EX_PROTO;
            }
            if (resolve_location(&cur, r.location, r.location_len, &nxt) < 0)
                return EX_PROTO;
            rc = read_body(g_conn, &r, g_opt.head, &discard);
            if (rc != 0)
                return rc;
            vlog("following %d redirect to https://%s%s", r.status, nxt.authority, nxt.path);
            memcpy(&cur, &nxt, sizeof cur);
            continue;
        }
        if (g_opt.fail && r.status >= 400) {
            g_conn->reusable = false;
            seterr("server returned HTTP %d for https://%s%s", r.status, cur.authority, cur.path);
            return EX_HTTP;
        }
        if ((g_opt.include || g_opt.head) && sink_write(out, g_head, g_headlen) < 0)
            return EX_LOCAL;
        return read_body(g_conn, &r, g_opt.head, out);
    }
}

/* ------------------------------------------------------------------------ */
/* Output file (written to a temporary file, renamed on success)             */
/* ------------------------------------------------------------------------ */

static void on_fatal_signal(int sig)
{
    if (g_tmpactive)
        unlink(g_tmpname);
    signal(sig, SIG_DFL);
    raise(sig);
}

static int open_output(struct sink *out)
{
    struct sigaction sa;
    mode_t um;
    int n;

    out->discard = false;
    out->n = 0;
    if (g_opt.outfile == NULL || strcmp(g_opt.outfile, "-") == 0) {
        out->fd = STDOUT_FILENO;
        return 0;
    }
    n = snprintf(g_tmpname, sizeof g_tmpname, "%s.XXXXXX", g_opt.outfile);
    if (n < 0 || (size_t)n >= sizeof g_tmpname) {
        seterr("output file name too long");
        return -1;
    }
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_fatal_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    out->fd = mkostemp(g_tmpname, O_CLOEXEC);
    if (out->fd < 0) {
        seterr("cannot create %s: %s", g_tmpname, strerror(errno));
        return -1;
    }
    g_tmpactive = 1;
    um = umask(0);
    umask(um);
    (void)fchmod(out->fd, 0666 & ~um);
    return 0;
}

static int close_output(struct sink *out, bool commit)
{
    int rc = 0;

    if (out->fd == STDOUT_FILENO || out->fd < 0)
        return 0;
    if (commit && fsync(out->fd) != 0) {
        seterr("cannot write %s: %s", g_opt.outfile, strerror(errno));
        commit = false;
        rc = -1;
    }
    if (close(out->fd) != 0 && commit) {
        seterr("cannot write %s: %s", g_opt.outfile, strerror(errno));
        commit = false;
        rc = -1;
    }
    out->fd = -1;
    if (commit && rename(g_tmpname, g_opt.outfile) != 0) {
        seterr("cannot rename %s to %s: %s", g_tmpname, g_opt.outfile, strerror(errno));
        rc = -1;
        commit = false;
    }
    if (!commit)
        unlink(g_tmpname);
    g_tmpactive = 0;
    return rc;
}

/* ------------------------------------------------------------------------ */
/* Startup                                                                   */
/* ------------------------------------------------------------------------ */

static bool valid_extra_header(const char *h)
{
    static const char *const reserved[] = { "host", "content-length", "transfer-encoding",
                                            "connection", "te", "upgrade", "keep-alive",
                                            "trailer", "expect" };
    const char *colon = strchr(h, ':');
    size_t nlen, i;

    if (colon == NULL || colon == h || strlen(h) > EXTRA_HEADER_MAX)
        return false;
    nlen = (size_t)(colon - h);
    for (i = 0; i < nlen; i++)
        if (!is_tchar((unsigned char)h[i]))
            return false;
    for (i = 0; i < sizeof reserved / sizeof reserved[0]; i++)
        if (ieq(h, nlen, reserved[i]))
            return false;
    for (i = nlen + 1; h[i] != '\0'; i++) {
        unsigned char c = (unsigned char)h[i];
        if ((c < 0x20 && c != '\t') || c == 0x7f)
            return false;
    }
    return true;
}

static void usage(void)
{
    fprintf(stderr,
        "usage: pqget [options] URL...\n"
        "Fetches https:// URLs over HTTP/1.1 on TLS 1.3 restricted to the CNSA 2.0\n"
        "suite (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384) and writes the\n"
        "response bodies to standard output.\n\n"
        "  -C FILE   trust anchors (PEM); default: the system trust store\n"
        "  -P DIR    trust anchor directory (OpenSSL hashed format)\n"
        "  -o FILE   write to FILE instead of stdout (via a temporary file that is\n"
        "            renamed only when every transfer succeeded)\n"
        "  -I        send HEAD and print the response header\n"
        "  -i        include the response header in the output\n"
        "  -L        follow redirects (https only, at most %d)\n"
        "  -f        fail on HTTP status >= 400: no output, exit status 4\n"
        "  -H 'Name: value'  add a request header field (repeatable, max %d)\n"
        "  -m SECS   connect / read / write inactivity timeout (default %d)\n"
        "  -F        require the OpenSSL FIPS provider for all cryptography\n"
        "  -v        verbose: connection, TLS and header details on stderr\n"
        "  -h        this help\n\n"
        "exit status: 0 success, 1 usage or local error, 2 connection, TLS or\n"
        "certificate failure (including a server that is not CNSA 2.0),\n"
        "3 malformed or truncated HTTP response, 4 HTTP error with -f\n",
        MAX_REDIRECTS, MAX_EXTRA_HEADERS, DEFAULT_TIMEOUT);
}

static int enable_fips(void)
{
    if (!OSSL_PROVIDER_available(NULL, "fips") && OSSL_PROVIDER_load(NULL, "fips") == NULL) {
        seterr("cannot load the OpenSSL FIPS provider (is fipsmodule.cnf included from "
               "OPENSSL_CONF?)");
        return -1;
    }
    if (!OSSL_PROVIDER_available(NULL, "base") && OSSL_PROVIDER_load(NULL, "base") == NULL) {
        seterr("cannot load the OpenSSL base provider");
        return -1;
    }
    if (EVP_default_properties_enable_fips(NULL, 1) != 1) {
        seterr("cannot enable FIPS-only algorithm fetching");
        return -1;
    }
    return 0;
}

#ifndef PQGET_NO_MAIN
int main(int argc, char **argv)
{
    struct sink out = { -1, false, 0 };
    SSL_CTX *ctx;
    int opt, i, rc = EX_OK;

    while ((opt = getopt(argc, argv, "C:P:o:IiLfH:m:Fvh")) != -1) {
        switch (opt) {
        case 'C': g_opt.cafile = optarg; break;
        case 'P': g_opt.capath = optarg; break;
        case 'o': g_opt.outfile = optarg; break;
        case 'I': g_opt.head = true; break;
        case 'i': g_opt.include = true; break;
        case 'L': g_opt.follow = true; break;
        case 'f': g_opt.fail = true; break;
        case 'F': g_opt.fips = true; break;
        case 'v': g_opt.verbose = true; break;
        case 'H':
            if (g_opt.nextra == MAX_EXTRA_HEADERS) {
                fprintf(stderr, "pqget: at most %d -H options\n", MAX_EXTRA_HEADERS);
                return EX_LOCAL;
            }
            if (!valid_extra_header(optarg)) {
                fprintf(stderr, "pqget: invalid or reserved header field: -H '%s'\n", optarg);
                return EX_LOCAL;
            }
            g_opt.extra[g_opt.nextra++] = optarg;
            break;
        case 'm': {
            char *end;
            long v;

            errno = 0;
            v = strtol(optarg, &end, 10);
            if (errno != 0 || *end != '\0' || v < 1 || v > 3600) {
                fprintf(stderr, "pqget: -m must be between 1 and 3600 seconds\n");
                return EX_LOCAL;
            }
            g_opt.timeout = (int)v;
            break;
        }
        case 'h': usage(); return EX_OK;
        default: usage(); return EX_LOCAL;
        }
    }
    if (optind >= argc) {
        usage();
        return EX_LOCAL;
    }
    signal(SIGPIPE, SIG_IGN);

    if (OPENSSL_init_ssl(OPENSSL_INIT_LOAD_CONFIG, NULL) != 1) {
        fprintf(stderr, "pqget: OpenSSL initialisation failed\n");
        return EX_LOCAL;
    }
    if (OpenSSL_version_num() < 0x30500000L) {
        fprintf(stderr, "pqget: runtime OpenSSL is %s; 3.5 or newer is required\n",
                OpenSSL_version(OPENSSL_VERSION));
        return EX_LOCAL;
    }
    if (g_opt.fips && enable_fips() < 0) {
        fprintf(stderr, "pqget: %s\n", g_err);
        return EX_LOCAL;
    }
    ctx = make_ctx();
    if (ctx == NULL) {
        fprintf(stderr, "pqget: %s\n", g_err);
        return EX_LOCAL;
    }
    if (open_output(&out) < 0) {
        fprintf(stderr, "pqget: %s\n", g_err);
        SSL_CTX_free(ctx);
        return EX_LOCAL;
    }

    for (i = optind; i < argc && rc == EX_OK; i++)
        rc = do_url(ctx, argv[i], &out);

    close_conn(g_conn);
    g_conn = NULL;
    if (close_output(&out, rc == EX_OK) < 0 && rc == EX_OK)
        rc = EX_LOCAL;
    if (rc != EX_OK)
        fprintf(stderr, "pqget: %s\n", g_err);
    SSL_CTX_free(ctx);
    return rc;
}
#endif /* PQGET_NO_MAIN */
