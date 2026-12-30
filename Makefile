CC ?= gcc
CFLAGS = -O2 -std=c17 -Wall -Wextra -Werror -ffp-contract=off

all: bench_vault

bench_vault: src/vault_seal_tu.c src/bench_vault.c
	$(CC) $(CFLAGS) -c src/vault_seal_tu.c -o tu.o
	$(CC) $(CFLAGS) src/bench_vault.c tu.o -lm -o bench_vault

test: bench_vault
	python3 verify_vault_z3.py
	./bench_vault

clean:
	rm -f tu.o bench_vault
