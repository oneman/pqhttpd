# pqhttpd - requires OpenSSL >= 3.5 and Linux >= 5.6.
#
#   make                                # use the system OpenSSL via pkg-config
#   make OPENSSL=/opt/openssl-3.5       # use an OpenSSL installed under a prefix
#   make asan                           # ASan + UBSan debug build (pqhttpd-asan)

CC      ?= cc
OPENSSL ?=

ifeq ($(OPENSSL),)
  SSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
  SSL_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)
else
  SSL_LIBDIR := $(firstword $(wildcard $(OPENSSL)/lib64/libssl.so) $(wildcard $(OPENSSL)/lib/libssl.so))
  SSL_LIBDIR := $(if $(SSL_LIBDIR),$(dir $(SSL_LIBDIR)),$(OPENSSL)/lib)
  SSL_CFLAGS := -I$(OPENSSL)/include
  SSL_LIBS   := -L$(SSL_LIBDIR) -Wl,-rpath,$(SSL_LIBDIR) -lssl -lcrypto
endif

WARN    := -std=c11 -Wall -Wextra -Wformat=2 -Wformat-truncation=2 -Wshadow \
           -Wpointer-arith -Wcast-qual -Wvla -Wstrict-prototypes \
           -Wmissing-prototypes -Wimplicit-fallthrough -Wconversion \
           -Wno-sign-conversion
HARDEN  := -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
           -fstack-clash-protection -fcf-protection -fPIE
LDHARD  := -pie -Wl,-z,relro,-z,now,-z,noexecstack

CFLAGS  ?= -O2 -g
ALL_CFLAGS  = $(WARN) $(HARDEN) $(SSL_CFLAGS) $(CFLAGS)
ALL_LDFLAGS = $(LDHARD) $(LDFLAGS)

pqhttpd: pqhttpd.c
	$(CC) $(ALL_CFLAGS) -o $@ $< $(ALL_LDFLAGS) $(SSL_LIBS)

asan: pqhttpd-asan
pqhttpd-asan: pqhttpd.c
	$(CC) $(WARN) $(SSL_CFLAGS) -O1 -g -fno-omit-frame-pointer \
	    -fsanitize=address,undefined -fno-sanitize-recover=all \
	    -o $@ $< $(SSL_LIBS)

# End-to-end tests (needs python3 and an OpenSSL >= 3.5 command-line tool).
OPENSSL_BIN ?= $(if $(OPENSSL),$(OPENSSL)/bin/openssl,openssl)
TEST_ENV    := $(if $(OPENSSL),LD_LIBRARY_PATH=$(SSL_LIBDIR),)
test: pqhttpd
	$(TEST_ENV) python3 tests/run_tests.py --server ./pqhttpd --openssl $(OPENSSL_BIN)
test-asan: pqhttpd-asan
	$(TEST_ENV) ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
	    python3 tests/run_tests.py --server ./pqhttpd-asan --openssl $(OPENSSL_BIN) --quick

# libFuzzer harness for the parser (needs clang with compiler-rt).
fuzz: fuzz_parser
fuzz_parser: tests/fuzz_parser.c pqhttpd.c
	clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
	    -DPQHTTPD_NO_MAIN $(SSL_CFLAGS) -o $@ tests/fuzz_parser.c $(SSL_LIBS)

clean:
	rm -f pqhttpd pqhttpd-asan fuzz_parser

.PHONY: asan test test-asan fuzz clean
