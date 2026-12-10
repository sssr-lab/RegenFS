"""The C project of the W4 build tasks: sources and Makefile, written by benchmark/w4/generate.py."""

MAIN = """#include <stdio.h>
int calculate(int x);
const char *message(void);
int main(void) { printf("%s:%d\\n", message(), calculate(5)); return 0; }
"""
CALCULATE = "int calculate(int x) { return x * 2; }\n"
MESSAGE = 'const char *message(void) { return "v1"; }\n'
MAKEFILE = """.PHONY: all check
all: build/demo
build:
	mkdir -p build
build/%.o: /app/%.c | build
	gcc -O2 -g -c $< -o $@
build/demo: build/main.o build/calculate.o build/message.o
	gcc build/main.o build/calculate.o build/message.o -o build/demo
check: all
	./build/demo
	@python3 -c 'import pathlib,json,hashlib; print("BUILD_STATE="+json.dumps({p.name: {"mtime_ns": p.stat().st_mtime_ns, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in map(pathlib.Path, ["build/main.o", "build/calculate.o", "build/message.o", "build/demo"])}))'
"""
