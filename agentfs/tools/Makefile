CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2
PREFIX ?= /usr/local/bin

TARGETS = agentfs-checkpoint agentfs-restore agentfs-policy

all: $(TARGETS)

agentfs-checkpoint: agentfs-checkpoint.c
	$(CC) $(CFLAGS) -o $@ $<

agentfs-restore: agentfs-restore.c
	$(CC) $(CFLAGS) -o $@ $<

agentfs-policy: agentfs-policy.c
	$(CC) $(CFLAGS) -o $@ $<

install: $(TARGETS)
	install -m 755 $(TARGETS) $(PREFIX)/

clean:
	rm -f $(TARGETS)

.PHONY: all install clean
