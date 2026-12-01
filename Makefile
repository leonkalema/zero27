CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Wshadow -Wconversion
SRC = src/z27_crypto.c src/zero27.c
TEST = tests/test_zero27.c

.PHONY: test test-sanitize clean

test: build/test_zero27
	./build/test_zero27

test-sanitize: build/test_zero27_san
	./build/test_zero27_san

build/test_zero27: $(SRC) $(TEST) src/z27_crypto.h src/zero27.h
	mkdir -p build
	$(CC) $(CFLAGS) -Isrc $(SRC) $(TEST) -o $@

build/test_zero27_san: $(SRC) $(TEST) src/z27_crypto.h src/zero27.h
	mkdir -p build
	$(CC) $(CFLAGS) -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Isrc $(SRC) $(TEST) -o $@

clean:
	rm -rf build
