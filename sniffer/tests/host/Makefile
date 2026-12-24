# Builds the serial protocol for the host.
SRC := ../../main
CFLAGS ?= -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all

link_host: link_host.c $(SRC)/link.c $(SRC)/link.h
	$(CC) $(CFLAGS) -I$(SRC) -o $@ $(filter %.c,$^)
