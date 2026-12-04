/*
 * libFuzzer harness for pqhttpd's request parser and path normaliser.
 *
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -DPQHTTPD_NO_MAIN \
 *         -I$OPENSSL/include tests/fuzz_parser.c -L$OPENSSL/lib -lssl -lcrypto
 *
 * Besides memory safety it asserts the path invariants the filesystem layer
 * relies on: the relative path never starts with '/', never contains an
 * empty, "." or ".." segment, never contains NUL, and hides dotfiles.
 */
#include "../pqhttpd.c"

/* mime_type() must return a constant, header-safe "type/subtype" string. */
static void check_mime(const char *rel)
{
    const char *m = mime_type(rel), *p;

    if (m == NULL || strchr(m, '/') == NULL)
        __builtin_trap();
    for (p = m; *p != '\0'; p++)
        if ((unsigned char)*p < 0x20 || (unsigned char)*p >= 0x7f)
            __builtin_trap();
}

static void check_rel(const struct target *tg, bool allow_dot)
{
    const char *r = tg->rel;
    size_t n = strlen(r), i, s;

    if (n == 0 || n >= sizeof tg->rel)
        __builtin_trap();
    if (strcmp(r, ".") == 0)
        return;
    if (r[0] == '/' || r[n - 1] == '/')
        __builtin_trap();
    for (s = 0, i = 0; i <= n; i++) {
        if (i == n || r[i] == '/') {
            size_t len = i - s;
            if (len == 0)
                __builtin_trap();
            if (len == 1 && r[s] == '.')
                __builtin_trap();
            if (len == 2 && r[s] == '.' && r[s + 1] == '.')
                __builtin_trap();
            if (!allow_dot && r[s] == '.')
                __builtin_trap();
            s = i + 1;
        } else if ((unsigned char)r[i] < 0x20 || r[i] == 0x7f) {
            __builtin_trap();
        }
    }
    check_mime(r);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct target tg;
    struct request rq;
    const char *d = (const char *)data;
    size_t end;
    time_t t;

    if (size > HEAD_MAX)
        return 0;

    end = find_head_end(d, size);
    if (end > size)
        __builtin_trap();
    if (end > 0 && parse_request(d, end, &rq) == 0) {
        if (rq.target == NULL || rq.target < d || rq.target + rq.target_len > d + end)
            __builtin_trap();
        if (rq.minor != 0 && rq.minor != 1)
            __builtin_trap();
        if (resolve_target(rq.target, rq.target_len, false, &tg) == 0 && !tg.asterisk)
            check_rel(&tg, false);
        if (resolve_target(rq.target, rq.target_len, true, &tg) == 0 && !tg.asterisk)
            check_rel(&tg, true);
    }
    if (size > 0 && size <= TARGET_MAX) {
        if (resolve_target(d, size, false, &tg) == 0 && !tg.asterisk)
            check_rel(&tg, false);
        if (resolve_target(d, size, true, &tg) == 0 && !tg.asterisk)
            check_rel(&tg, true);
    }
    (void)parse_http_date(d, size, &t);
    return 0;
}
