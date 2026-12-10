/*
 * W4m path microbenchmark engine (plan section 3, W4m; benchmark/w4/README.md).
 *
 * One source, built twice in the task image. The standalone /opt/w4/w4m-io writes
 * as a foreign executable: RegenFS keeps what it writes on the persistent path
 * (data/). Built with -DW4M_MAKE_PLUGIN it is the GNU make loadable object
 * /opt/w4/w4m.so that w4m.mk loads: its writes come from make, a registered writer,
 * and RegenFS admits build/, which make creates whole in the first call, as one
 * subtree route (the sidecar path). Both builds run the same operations on the same
 * arguments; lib/w4m.py holds the step table and every count and size.
 *
 * Each operation prints one JSON line (schema w4m-io-v1). Times are CLOCK_MONOTONIC
 * nanoseconds around the system calls alone: names and contents are prepared first.
 * Contents are pseudo-random bytes seeded by (directory, set, pass, file, block), so
 * no write repeats bytes another one wrote. No mmap and no asynchronous I/O: RegenFS
 * cannot attribute either to its writer.
 *
 *   selftest
 *   setup     DIR SETS GROUPS              mkdir DIR, then DIR/<name>/<set>/fNN for each
 *                                          name:count:bytes of GROUPS and each set of SETS
 *   dpmd      DIR BS BYTES FILES SIZE PASS data path on DIR/dp.bin (BYTES in blocks of BS),
 *                                          then metadata: FILES files of SIZE in DIR/md; what an
 *                                          earlier failure left there goes first (residue), and
 *                                          both are removed again whatever happens
 *   overwrite DIR COUNT SIZE PASS          open(O_TRUNC), one write, close of each DIR/fNN
 *   rename    DIR COUNT SIZE PASS          DIR/.tNN created and written, renamed onto DIR/fNN
 *   unlink    DIR COUNT PASS               unlink each DIR/fNN
 *   update    DIR COUNT BYTES FILE PASS    open(O_RDWR) without O_TRUNC, a pwrite of BYTES at offset 0, close of
 *                                          each DIR/fNN; afterwards (untimed) each must still hold FILE bytes
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef W4M_MAKE_PLUGIN
#define ENGINE "make"
#else
#define ENGINE "io"
#endif

enum { SET_SETUP = 1, SET_SEQUENTIAL, SET_RANDOM, SET_WRITE_ORDER, SET_READ_ORDER, SET_METADATA, SET_OVERWRITE, SET_RENAME, SET_UPDATE };
#define MAX_ARGS 8
#define WARM_BLOCK (1L << 20)

static long errors;
static char first_error[512];

static void failed(const char *what, const char *path)
{
	if (!errors++)
		snprintf(first_error, sizeof(first_error), "%s %s: %s", what, path, strerror(errno));
}

static long long now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static uint64_t mix(uint64_t x)
{
	x += 0x9e3779b97f4a7c15ULL;
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
	return x ^ (x >> 31);
}

static uint64_t seed(const char *dir, int set, long pass, long file, long block)
{
	uint64_t hash = 1469598103934665603ULL;

	for (; *dir; dir++)
		hash = (hash ^ (unsigned char)*dir) * 1099511628211ULL;
	return mix(mix(mix(mix(hash ^ (uint64_t)set) ^ (uint64_t)pass) ^ (uint64_t)file) ^ (uint64_t)block);
}

static void fill(unsigned char *buffer, size_t length, uint64_t state)
{
	size_t i;

	for (i = 0; i + 8 <= length; i += 8) {
		uint64_t value = mix(state++);
		memcpy(buffer + i, &value, 8);
	}
	if (i < length) {
		uint64_t value = mix(state);
		memcpy(buffer + i, &value, length - i);
	}
}

static void permute(size_t *order, size_t count, uint64_t state)
{
	size_t i;

	for (i = 0; i < count; i++)
		order[i] = i;
	for (i = count; i > 1; i--) {
		size_t j, kept;

		state = mix(state);
		j = state % i;
		kept = order[i - 1];
		order[i - 1] = order[j];
		order[j] = kept;
	}
}

static void *allocate(size_t bytes)
{
	void *memory = malloc(bytes ? bytes : 1);

	if (!memory) {
		fputs("w4m: out of memory\n", stderr);
		exit(3);
	}
	return memory;
}

/* The whole buffer: at OFFSET with pwrite, or at the file position when OFFSET < 0. */
static int put(int fd, const unsigned char *buffer, size_t length, off_t offset)
{
	while (length) {
		ssize_t done = offset < 0 ? write(fd, buffer, length) : pwrite(fd, buffer, length, offset);

		if (done <= 0)
			return -1;
		buffer += done;
		length -= done;
		if (offset >= 0)
			offset += done;
	}
	return 0;
}

static int get(int fd, unsigned char *buffer, size_t length, off_t offset)
{
	while (length) {
		ssize_t done = pread(fd, buffer, length, offset);

		if (done <= 0)
			return -1;
		buffer += done;
		length -= done;
		offset += done;
	}
	return 0;
}

static int digits(long count)
{
	int width = 1;

	for (count = count > 1 ? count - 1 : 1; count >= 10; count /= 10)
		width++;
	return width < 2 ? 2 : width;
}

/* DIR/<prefix>NN for 0 <= NN < COUNT, zero-padded to the digits of COUNT - 1 (at least two). */
static char **names(const char *dir, const char *prefix, long count)
{
	char **result = allocate(sizeof(char *) * (size_t)count);
	long i;

	for (i = 0; i < count; i++)
		if (asprintf(&result[i], "%s/%s%0*ld", dir, prefix, digits(count), i) < 0) {
			fputs("w4m: out of memory\n", stderr);
			exit(3);
		}
	return result;
}

static void release(char **list, long count)
{
	long i;

	for (i = 0; i < count; i++)
		free(list[i]);
	free(list);
}

/* ---- output -------------------------------------------------------------- */

static void text(const char *value)
{
	putchar('"');
	for (; *value; value++) {
		if (*value == '"' || *value == '\\')
			putchar('\\');
		if ((unsigned char)*value >= 0x20)
			putchar(*value);
	}
	putchar('"');
}

static void head(const char *op, const char *dir, long pass)
{
	printf("{\"schema\":\"w4m-io-v1\",\"engine\":\"%s\",\"op\":", ENGINE);
	text(op);
	printf(",\"dir\":");
	text(dir);
	printf(",\"pass\":%ld", pass);
}

static void list(const char *name, const long long *values, long count, int comma)
{
	long i;

	printf("%s\"%s\":[", comma ? "," : "", name);
	for (i = 0; i < count; i++)
		printf(i ? ",%lld" : "%lld", values[i]);
	putchar(']');
}

static int tail(void)
{
	printf(",\"errors\":%ld", errors);
	if (errors) {
		printf(",\"error\":");
		text(first_error);
	}
	puts("}");
	fflush(stdout);
	return errors ? 1 : 0;
}

/* ---- operations ---------------------------------------------------------- */

/* PATH created with FLAGS, written whole, closed: 0, or -1 with errno of the first failure. */
static int store(const char *path, int flags, const unsigned char *content, size_t size)
{
	int fd = open(path, flags, 0644), kept;

	if (fd < 0)
		return -1;
	if (put(fd, content, size, -1)) {
		kept = errno;
		close(fd);
		errno = kept;
		return -1;
	}
	return close(fd);
}

/* Remove PATH, a file, or a directory with the files in it; a missing one is fine. The objects removed, or -1. */
static long clear(const char *path, int directory)
{
	long removed = 0;
	DIR *stream;
	struct dirent *entry;

	if (!directory)
		return unlink(path) ? (errno == ENOENT ? 0 : -1) : 1;
	stream = opendir(path);
	if (!stream)
		return errno == ENOENT ? 0 : -1;
	while ((entry = readdir(stream)))
		if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
			if (unlinkat(dirfd(stream), entry->d_name, 0)) {
				closedir(stream);
				return -1;
			}
			removed++;
		}
	closedir(stream);
	return rmdir(path) ? -1 : removed + 1;
}

static int make_directory(const char *path)
{
	if (mkdir(path, 0755)) {
		failed("mkdir", path);
		return -1;
	}
	return 0;
}

static int setup(const char *dir, const char *sets, const char *groups)
{
	char *group_list = strdup(groups), *group_state, *group;
	long files = 0, total = 0;

	if (make_directory(dir))
		goto out;
	for (group = strtok_r(group_list, ",", &group_state); group; group = strtok_r(NULL, ",", &group_state)) {
		char name[64], *set_list = strdup(sets), *set_state, *set, *base;
		long count, bytes;
		unsigned char *content;

		if (sscanf(group, "%63[^:]:%ld:%ld", name, &count, &bytes) != 3 || count <= 0 || bytes <= 0) {
			errno = EINVAL;
			failed("group", group);
			free(set_list);
			break;
		}
		if (asprintf(&base, "%s/%s", dir, name) < 0 || make_directory(base)) {
			free(set_list);
			break;
		}
		content = allocate((size_t)bytes);
		for (set = strtok_r(set_list, ",", &set_state); set && !errors; set = strtok_r(NULL, ",", &set_state)) {
			char *sub, **paths;
			long i;

			if (asprintf(&sub, "%s/%s", base, set) < 0 || make_directory(sub))
				break;
			paths = names(sub, "f", count);
			for (i = 0; i < count; i++) {
				fill(content, (size_t)bytes, seed(sub, SET_SETUP, 0, i, 0));
				if (store(paths[i], O_CREAT | O_EXCL | O_WRONLY, content, (size_t)bytes)) {
					failed("write", paths[i]);
					break;
				}
				files++;
				total += bytes;
			}
			release(paths, count);
			free(sub);
		}
		free(content);
		free(base);
		free(set_list);
		if (errors)
			break;
	}
out:
	free(group_list);
	head("setup", dir, 0);
	printf(",\"n\":%ld,\"bytes\":%ld", files, total);
	return tail();
}

struct phase {
	const char *name;
	long long ns;
	long bytes;
};

static int dpmd(const char *dir, long block, long bytes, long files, long size, long pass)
{
	int valid = block > 0 && bytes > 0 && bytes % block == 0 && files > 0 && size > 0;
	long blocks = valid ? bytes / block : 0, residue = 0, i, gone;
	char *path, *metadata, **paths;
	unsigned char *sequential, *scattered, *buffer, *content = NULL;
	size_t *order = allocate(sizeof(size_t) * (size_t)blocks);
	struct phase phases[6] = {{.name = "seq_write"}, {.name = "fsync"}, {.name = "sync"}, {.name = "rand_write"},
				  {.name = "seq_read"}, {.name = "rand_read"}};
	long long *create = allocate(sizeof(long long) * (size_t)(valid ? files : 0));
	long long *stats = allocate(sizeof(long long) * (size_t)(valid ? files : 0));
	long long *removed = allocate(sizeof(long long) * (size_t)(valid ? files : 0));
	long long started;
	struct stat status;
	int fd = -1, k;

	if (asprintf(&path, "%s/dp.bin", dir) < 0 || asprintf(&metadata, "%s/md", dir) < 0)
		exit(3);
	/* The data path: one new file, written in order, fsynced, the system synced, written in a seeded order, read warm. */
	sequential = allocate((size_t)(valid ? bytes : 0));
	scattered = allocate((size_t)(valid ? bytes : 0));
	buffer = allocate(block > WARM_BLOCK ? (size_t)block : WARM_BLOCK);
	content = allocate((size_t)(valid ? files : 0) * (size_t)(valid ? size : 0));
	for (i = 0; i < blocks; i++) {
		fill(sequential + i * block, (size_t)block, seed(dir, SET_SEQUENTIAL, pass, 0, i));
		fill(scattered + i * block, (size_t)block, seed(dir, SET_RANDOM, pass, 0, i));
	}
	paths = names(metadata, "m", valid ? files : 0);
	for (i = 0; i < (valid ? files : 0); i++)
		fill(content + i * size, (size_t)size, seed(metadata, SET_METADATA, pass, i, 0));
	if (!valid) {
		errno = EINVAL;
		failed("dpmd", dir);
		goto done;
	}
	/* What an earlier failure left behind would make every later call on this path fail: remove it untimed. */
	for (k = 0; k < 2; k++) {
		gone = clear(k ? metadata : path, k);
		if (gone < 0) {
			failed("clear", k ? metadata : path);
			goto done;
		}
		residue += gone;
	}
	fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0644);
	if (fd < 0) {
		failed("open", path);
		goto done;
	}
	permute(order, (size_t)blocks, seed(dir, SET_WRITE_ORDER, pass, 0, 0));
	started = now();
	for (i = 0; i < blocks; i++)
		if (put(fd, sequential + i * block, (size_t)block, (off_t)i * block)) {
			failed("pwrite", path);
			goto done;
		}
	phases[0].ns = now() - started;
	started = now();
	if (fsync(fd))
		failed("fsync", path);
	phases[1].ns = now() - started;
	/* A FUSE file system that does not implement fsync (BranchFS) answers ENOSYS, which the kernel reports
	 * as success: sync(2) reaches every method's backing store (as W4b2 times it). */
	started = now();
	sync();
	phases[2].ns = now() - started;
	started = now();
	for (i = 0; i < blocks; i++)
		if (put(fd, scattered + order[i] * block, (size_t)block, (off_t)order[i] * block)) {
			failed("pwrite", path);
			goto done;
		}
	phases[3].ns = now() - started;
	for (i = 0; i < bytes; i += WARM_BLOCK)
		if (get(fd, buffer, (size_t)(bytes - i < WARM_BLOCK ? bytes - i : WARM_BLOCK), i)) {
			failed("pread", path);
			goto done;
		}
	permute(order, (size_t)blocks, seed(dir, SET_READ_ORDER, pass, 0, 0));
	started = now();
	for (i = 0; i < blocks; i++)
		if (get(fd, buffer, (size_t)block, (off_t)i * block)) {
			failed("pread", path);
			goto done;
		}
	phases[4].ns = now() - started;
	started = now();
	for (i = 0; i < blocks; i++)
		if (get(fd, buffer, (size_t)block, (off_t)order[i] * block)) {
			failed("pread", path);
			goto done;
		}
	phases[5].ns = now() - started;
	k = close(fd);
	fd = -1;
	if (k)
		failed("close", path);
	if (unlink(path))
		failed("unlink", path);
	phases[0].bytes = phases[3].bytes = phases[4].bytes = phases[5].bytes = bytes;
	/* Metadata: FILES new files created one by one (one write each), then each stat, then each unlink. */
	if (errors || make_directory(metadata))
		goto done;
	for (i = 0; i < files; i++) {
		started = now();
		if (store(paths[i], O_CREAT | O_EXCL | O_WRONLY, content + i * size, (size_t)size)) {
			failed("create", paths[i]);
			goto done;
		}
		create[i] = now() - started;
	}
	for (i = 0; i < files; i++) {
		started = now();
		if (stat(paths[i], &status)) {
			failed("stat", paths[i]);
			goto done;
		}
		stats[i] = now() - started;
	}
	for (i = 0; i < files; i++) {
		started = now();
		if (unlink(paths[i])) {
			failed("unlink", paths[i]);
			goto done;
		}
		removed[i] = now() - started;
	}
	if (rmdir(metadata))
		failed("rmdir", metadata);
done:
	/* Whatever happened, neither the file nor the metadata directory stays for the next call on this path. */
	if (fd >= 0)
		close(fd);
	if (valid && (clear(path, 0) < 0 || clear(metadata, 1) < 0))
		failed("clean up", dir);
	release(paths, valid ? files : 0);
	head("dpmd", dir, pass);
	printf(",\"bytes\":%ld,\"bs\":%ld,\"n\":%ld,\"size\":%ld,\"residue\":%ld,\"phases\":{", bytes, block, files, size, residue);
	for (k = 0; k < 6; k++) {
		printf("%s\"%s\":{\"ns\":%lld", k ? "," : "", phases[k].name, phases[k].ns);
		if (phases[k].bytes)
			printf(",\"bytes\":%ld", phases[k].bytes);
		putchar('}');
	}
	printf("},\"samples_ns\":{");
	list("create", create, errors ? 0 : files, 0);
	list("stat", stats, errors ? 0 : files, 1);
	list("unlink", removed, errors ? 0 : files, 1);
	putchar('}');
	free(sequential);
	free(scattered);
	free(buffer);
	free(content);
	free(order);
	free(create);
	free(stats);
	free(removed);
	free(path);
	free(metadata);
	return tail();
}

/* overwrite, rename and unlink: one sample for each file of DIR, in name order. */
static int history(const char *op, const char *dir, long count, long size, long pass)
{
	char **paths = names(dir, "f", count), **temporary = names(dir, ".t", count);
	long long *whole = allocate(sizeof(long long) * (size_t)count), *renamed = allocate(sizeof(long long) * (size_t)count);
	int overwrite = !strcmp(op, "overwrite"), rename_onto = !strcmp(op, "rename");
	unsigned char *content = allocate((size_t)count * (size_t)(size > 0 ? size : 0));
	long long started, middle;
	long i, done = 0;

	for (i = 0; i < count && (overwrite || rename_onto); i++)
		fill(content + i * size, (size_t)size, seed(dir, overwrite ? SET_OVERWRITE : SET_RENAME, pass, i, 0));
	/* A temporary name an earlier failed rename left would refuse this one: remove it untimed. */
	for (i = 0; i < count && rename_onto; i++)
		if (clear(temporary[i], 0) < 0)
			failed("clear", temporary[i]);
	for (i = 0; i < count && !errors; i++) {
		started = now();
		if (overwrite) {
			if (store(paths[i], O_WRONLY | O_TRUNC, content + i * size, (size_t)size)) {
				failed("overwrite", paths[i]);
				break;
			}
		} else if (rename_onto) {
			if (store(temporary[i], O_CREAT | O_EXCL | O_WRONLY, content + i * size, (size_t)size)) {
				failed("create", temporary[i]);
				break;
			}
			middle = now();
			if (rename(temporary[i], paths[i])) {
				failed("rename", paths[i]);
				clear(temporary[i], 0);
				break;
			}
			renamed[i] = now() - middle;
		} else if (unlink(paths[i])) {
			failed("unlink", paths[i]);
			break;
		}
		whole[i] = now() - started;
		done++;
	}
	head(op, dir, pass);
	printf(",\"n\":%ld,\"size\":%ld,\"samples_ns\":{", count, size);
	if (overwrite) {
		list("overwrite", whole, done, 0);
	} else if (rename_onto) {
		list("rename_over", whole, done, 0);
		list("rename", renamed, done, 1);
	} else {
		list("unlink", whole, done, 0);
	}
	putchar('}');
	release(paths, count);
	release(temporary, count);
	free(whole);
	free(renamed);
	free(content);
	return tail();
}

/* update: one sample for each file of DIR, in name order, timed as overwrite (open, the write, close); the file
 * keeps its other bytes. Afterwards each file must still hold FILE bytes: the update truncated or extended none. */
static int update(const char *dir, long count, long bytes, long file, long pass)
{
	char **paths = names(dir, "f", count);
	long long *whole = allocate(sizeof(long long) * (size_t)count);
	unsigned char *content = allocate((size_t)count * (size_t)bytes);
	long long started;
	long i, done = 0;
	struct stat status;
	int fd;

	for (i = 0; i < count; i++)
		fill(content + i * bytes, (size_t)bytes, seed(dir, SET_UPDATE, pass, i, 0));
	for (i = 0; i < count && !errors; i++) {
		started = now();
		fd = open(paths[i], O_RDWR);
		if (fd < 0) {
			failed("open", paths[i]);
			break;
		}
		if (put(fd, content + i * bytes, (size_t)bytes, 0)) {
			failed("pwrite", paths[i]);
			close(fd);
			break;
		}
		if (close(fd)) {
			failed("close", paths[i]);
			break;
		}
		whole[i] = now() - started;
		done++;
	}
	for (i = 0; i < done && !errors; i++) {
		if (stat(paths[i], &status)) {
			failed("stat", paths[i]);
		} else if (status.st_size != file) {
			errno = EIO;
			failed("size after update", paths[i]);
		}
	}
	head("update", dir, pass);
	printf(",\"n\":%ld,\"size\":%ld,\"file\":%ld,\"samples_ns\":{", count, bytes, file);
	list("update", whole, errors ? 0 : done, 0);
	putchar('}');
	release(paths, count);
	free(whole);
	free(content);
	return tail();
}

static int run(int argc, char **argv)
{
	long values[MAX_ARGS] = {0};
	int i;

	errors = 0;
	first_error[0] = 0;
	for (i = 2; i < argc && i < MAX_ARGS; i++)
		values[i] = strtol(argv[i], NULL, 10);
	if (argc == 1 && !strcmp(argv[0], "selftest")) {
		puts("{\"ok\":true}");
		fflush(stdout);
		return 0;
	}
	if (argc == 4 && !strcmp(argv[0], "setup"))
		return setup(argv[1], argv[2], argv[3]);
	if (argc == 7 && !strcmp(argv[0], "dpmd"))
		return dpmd(argv[1], values[2], values[3], values[4], values[5], values[6]);
	if (argc == 5 && (!strcmp(argv[0], "overwrite") || !strcmp(argv[0], "rename")) && values[2] > 0 && values[3] > 0)
		return history(argv[0], argv[1], values[2], values[3], values[4]);
	if (argc == 4 && !strcmp(argv[0], "unlink") && values[2] > 0)
		return history(argv[0], argv[1], values[2], 0, values[3]);
	if (argc == 6 && !strcmp(argv[0], "update") && values[2] > 0 && values[3] > 0 && values[4] >= values[3])
		return update(argv[1], values[2], values[3], values[4], values[5]);
	fprintf(stderr, "w4m: usage: selftest | setup DIR SETS GROUPS | dpmd DIR BS BYTES FILES SIZE PASS | "
		"overwrite|rename DIR COUNT SIZE PASS | unlink DIR COUNT PASS | update DIR COUNT BYTES FILE PASS\n");
	return 2;
}

#ifdef W4M_MAKE_PLUGIN
/* GNU make's loadable object API (gnumake.h), declared here so the build needs no make headers. */
typedef struct {
	const char *filenm;
	unsigned long lineno;
} gmk_floc;
void gmk_add_function(const char *name, char *(*function)(const char *, unsigned int, char **),
		      unsigned int min_args, unsigned int max_args, unsigned int flags);
void gmk_eval(const char *buffer, const gmk_floc *floc);

int plugin_is_GPL_compatible;

/* $(w4m OP ARGS...): one operation; a failed one stops make with an error. */
static char *w4m_function(const char *name, unsigned int argc, char **argv)
{
	char *copy = strdup(argv[0]), *state, *words[MAX_ARGS + 1];
	int count = 0;

	(void)name;
	(void)argc;
	for (words[count] = strtok_r(copy, " \t", &state); words[count] && count < MAX_ARGS;
	     words[++count] = strtok_r(NULL, " \t", &state))
		;
	if (run(count, words))
		gmk_eval("$(error w4m: the operation failed)", NULL);
	free(copy);
	return NULL;
}

int w4m_gmk_setup(const gmk_floc *floc)
{
	(void)floc;
	gmk_add_function("w4m", w4m_function, 1, 1, 0);
	return 1;
}
#else
int main(int argc, char **argv)
{
	return run(argc - 1, argv + 1);
}
#endif
