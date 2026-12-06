CC ?= aarch64-linux-android21-clang
CFLAGS ?= -O2 -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=2

all: xenoid-hide

xenoid-hide: xenoid_hide.c xenoid_policy.c xenoid_policy.h
	$(CC) $(CFLAGS) -o $@ xenoid_hide.c xenoid_policy.c

clean:
	rm -f xenoid-hide
