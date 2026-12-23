# Builds the portable modules for the host (needs libcjson-dev).
SRC := ../../main
CFLAGS ?= -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all
MODS := sn_frames sn_detect sn_devices sn_alertq sn_mcp

sn_host: sn_host.c $(MODS:%=$(SRC)/%.c) $(MODS:%=$(SRC)/%.h)
	$(CC) $(CFLAGS) -I$(SRC) $(shell pkg-config --cflags libcjson) -o $@ $(filter %.c,$^) $(shell pkg-config --libs libcjson)

clean:
	rm -f sn_host

.PHONY: clean
