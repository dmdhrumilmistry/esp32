# Builds the portable modules for the host.
SRC := ../../main
CFLAGS ?= -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all

gk_host: gk_host.c $(SRC)/gk_press.c $(SRC)/gk_text.c $(SRC)/gk_press.h $(SRC)/gk_text.h
	$(CC) $(CFLAGS) -I$(SRC) -o $@ $(filter %.c,$^)
