/*
 * libFuzzer harness for pqget: the response reader (status line, header
 * section, 1xx handling, Content-Length / chunked / close-delimited bodies,
 * trailers), URL parsing and redirect resolution.
 *
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -DPQGET_NO_MAIN \
 *         -I$OPENSSL/include tests/fuzz_client.c -L$OPENSSL/lib -lssl -lcrypto
 *
 * Invariants checked besides memory safety:
 *   - the body handed to the output never exceeds the bytes received;
 *   - a request target built from any URL or Location starts with '/',
 *     contains only visible ASCII and no '#', and never contains a "." or
 *     ".." path segment.
 */
#include <stddef.h>
#include "../pqget.c"

static void check_target(const struct url *u)
{
    const char *p = u->path;
    size_t n = strlen(p), i, s;
    const char *q = strchr(p, '?');
    size_t pathlen = q ? (size_t)(q - p) : n;

    if (n == 0 || p[0] != '/' || n >= sizeof u->path)
        __builtin_trap();
    for (i = 0; i < n; i++)
        if ((unsigned char)p[i] <= 0x20 || (unsigned char)p[i] >= 0x7f || p[i] == '#')
            __builtin_trap();
    if (u->host[0] == '\0' || u->port[0] == '\0' || u->authority[0] == '\0')
        __builtin_trap();
    for (s = 1, i = 1; i <= pathlen; i++) {
        if (i == pathlen || p[i] == '/') {
            size_t len = i - s;
            if ((len == 1 && p[s] == '.') || (len == 2 && p[s] == '.' && p[s + 1] == '.'))
                __builtin_trap();
            s = i + 1;
        }
    }
}

static struct conn g_mc;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct url base, out;
    static char str[URL_MAX + 1];
    struct sink sk = { -1, true, 0 };
    struct resp r;
    unsigned char mode;
    int rc, interim;

    if (size < 1)
        return 0;
    mode = data[0];
    data++;
    size--;

    switch (mode % 3) {
    case 0:                                 /* a whole response from the server */
        memset(&g_mc, 0, offsetof(struct conn, buf));
        g_mc.rawread = mem_rawread;
        g_mc.fd = -1;
        g_mc.mem = (const char *)data;
        g_mc.memlen = size;
        for (interim = 0; interim <= MAX_INTERIM; interim++) {
            rc = read_head(&g_mc, 0);
            if (rc != 0 || parse_response_head(g_head, g_headlen, &r) < 0)
                return 0;
            if (r.status >= 200)
                break;
        }
        if (r.status < 200)
            return 0;
        (void)read_body(&g_mc, &r, (mode & 0x80) != 0, &sk);
        if (sk.n > size || g_mc.pos > g_mc.len || g_mc.len > sizeof g_mc.buf)
            __builtin_trap();
        if (r.location_count > 0 && parse_url("https://example.com:8443/a/b/c?d=e", &base) == 0 &&
            resolve_location(&base, r.location, r.location_len, &out) == 0)
            check_target(&out);
        break;
    case 1:                                 /* a URL from the command line */
        if (size > URL_MAX)
            return 0;
        memcpy(str, data, size);
        str[size] = '\0';
        if (strlen(str) == size && parse_url(str, &out) == 0)
            check_target(&out);
        break;
    case 2:                                 /* a Location value */
        if (size == 0 || size > URL_MAX)
            return 0;
        if (parse_url("https://h/x/y/z?q", &base) != 0)
            __builtin_trap();
        if (resolve_location(&base, (const char *)data, size, &out) == 0)
            check_target(&out);
        break;
    }
    return 0;
}
