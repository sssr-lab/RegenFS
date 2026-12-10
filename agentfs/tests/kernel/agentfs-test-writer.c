// SPDX-License-Identifier: GPL-2.0
/* Native fixture identity is registered by the privileged test controller. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

int main(int argc, char **argv)
{
	int fd;
	if ((argc == 4 || argc == 5) && !strcmp(argv[1], "publish")) {
		/* A compiler's output, as clang writes it: create a unique
		 * temporary file, write it and rename it to the output in the
		 * same process, while it is still open. "hold" (file open) and
		 * "hold-closed" wait for a line on stdin before the rename;
		 * "exchange" swaps the two names instead; "reuse" overwrites an
		 * existing temporary file in place instead of creating it;
		 * "linger" closes the file and waits 20 ms before the rename, so
		 * that a checkpoint can land in between. */
		const char *mode = argc == 5 ? argv[4] : "";
		char line[8];

		fd = !strcmp(mode, "reuse") ? open(argv[2], O_WRONLY) :
			open(argv[2], O_WRONLY | O_CREAT | O_EXCL, 0644);
		if (fd < 0)
			return perror("publish open"), 1;
		if (write(fd, "published\n", 10) != 10)
			return perror("publish write"), 1;
		if ((!strcmp(mode, "hold-closed") || !strcmp(mode, "linger")) &&
		    close(fd))
			return perror("publish close"), 1;
		if (!strcmp(mode, "linger"))
			usleep(20000);
		if (!strncmp(mode, "hold", 4)) {
			if (puts("ready") == EOF || fflush(stdout) ||
			    !fgets(line, sizeof(line), stdin))
				return 1;
		} else if (*mode && strcmp(mode, "exchange") &&
			   strcmp(mode, "reuse") && strcmp(mode, "linger")) {
			return 2;
		}
		if (!strcmp(mode, "exchange") ?
		    renameat2(AT_FDCWD, argv[2], AT_FDCWD, argv[3], RENAME_EXCHANGE) :
		    rename(argv[2], argv[3]))
			return perror("publish rename"), 1;
		if (!strcmp(mode, "hold-closed") || !strcmp(mode, "linger"))
			return 0;
		return close(fd) ? (perror("publish close"), 1) : 0;
	}
	if (argc == 4 && !strcmp(argv[1], "rename"))
		return rename(argv[2], argv[3]) ? (perror("rename"), 1) : 0;
	if (argc == 4 && !strcmp(argv[1], "link"))
		return link(argv[2], argv[3]) ? (perror("link"), 1) : 0;
	if (argc == 4 && !strcmp(argv[1], "many")) {
		unsigned long count = strtoul(argv[3], NULL, 10);
		char path[PATH_MAX];
		for (unsigned long i = 0; i < count; ++i) {
			if (snprintf(path, sizeof(path), "%s/item-%lu", argv[2], i) >= (int)sizeof(path))
				return 2;
			fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
			if (fd < 0 || write(fd, "x", 1) != 1 || close(fd)) {
				perror("many");
				return 1;
			}
		}
		return 0;
	}
	if (argc != 3)
		return 2;
	if (!strcmp(argv[1], "tmpfile")) {
		fd = open(argv[2], O_WRONLY | O_TMPFILE, 0600);
		if (fd < 0)
			return perror("tmpfile"), 1;
		return close(fd) ? (perror("tmpfile close"), 1) : 0;
	}
	if (!strcmp(argv[1], "mkdir"))
		return mkdir(argv[2], 0700) ? (perror("mkdir"), 1) : 0;
	if (!strcmp(argv[1], "unlink"))
		return unlink(argv[2]) ? (perror("unlink"), 1) : 0;
	if (!strcmp(argv[1], "rmdir"))
		return rmdir(argv[2]) ? (perror("rmdir"), 1) : 0;
	if (!strcmp(argv[1], "truncate"))
		return truncate(argv[2], 0) ? (perror("truncate"), 1) : 0;
	if (!strcmp(argv[1], "partial")) {
		fd = open(argv[2], O_WRONLY);
		if (fd < 0)
			return perror("partial open"), 1;
		if (pwrite(fd, "X", 1, 0) != 1) {
			perror("partial write");
			close(fd);
			return 1;
		}
		return close(fd) ? (perror("partial close"), 1) : 0;
	}
	fd = open(argv[2], O_WRONLY | O_CREAT | O_APPEND, 0600);
	if (fd < 0) {
		perror("open");
		return 1;
	}
	if (write(fd, "producer\n", 9) != 9) {
		perror("write");
		close(fd);
		return 1;
	}
	if (close(fd)) {
		perror("close");
		return 1;
	}
	return !strcmp(argv[1], "fail-write") ? 1 : 0;
}
