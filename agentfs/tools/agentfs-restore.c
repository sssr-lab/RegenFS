/*
 * agentfs-restore: CLI tool to call OVL_IOC_RESTORE on an overlay mount.
 * Usage: agentfs-restore <mount> <target_gen> <new_upper> <new_work>
 *                        [--routes-file FILE]
 * FILE contains native-endian ovl_ioc_restore_route records; empty is valid.
 * Prints the new epoch generation on success.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <linux/types.h>
#include <sys/stat.h>

#define OVL_IOC_MAGIC 0xF5

struct ovl_ioc_restore {
    __u64 flags;
    __u64 target_gen;
    __u64 generation;
    __u32 upperdir_len;
    __u32 workdir_len;
    __u32 payload_len;
    __u32 nr_routes;
};

#define OVL_RESTORE_TARGET_ROUTES 1
#define OVL_RESTORE_MAX_ROUTES 128
struct ovl_ioc_restore_route {
    __u32 op, scope, path_len, reserved;
    char path[256];
};

#define OVL_IOC_RESTORE _IOWR(OVL_IOC_MAGIC, 3, struct ovl_ioc_restore)

int main(int argc, char **argv) {
    if (argc != 5 && (argc != 7 || strcmp(argv[5], "--routes-file"))) {
        fprintf(stderr, "Usage: %s <mount> <target_gen> <new_upper> <new_work> [--routes-file FILE]\n", argv[0]);
        return 1;
    }

    const char *mnt = argv[1];
    unsigned long long target_gen = strtoull(argv[2], NULL, 10);
    const char *upper = argv[3];
    const char *work = argv[4];

    if (target_gen == 0) {
        fprintf(stderr, "target_gen must be non-zero\n");
        return 1;
    }

    size_t ul = strlen(upper) + 1;
    size_t wl = strlen(work) + 1;
    size_t routes_len = 0;
    FILE *routes = NULL;
    if (argc == 7) {
        struct stat st;
        routes = fopen(argv[6], "rb");
        if (!routes) { perror("open routes"); return 1; }
        if (fstat(fileno(routes), &st) || !S_ISREG(st.st_mode) ||
            st.st_size < 0 ||
            st.st_size > (off_t)(OVL_RESTORE_MAX_ROUTES * sizeof(struct ovl_ioc_restore_route)) ||
            st.st_size % sizeof(struct ovl_ioc_restore_route)) {
            fprintf(stderr, "invalid restore route file size/type\n");
            fclose(routes);
            return 1;
        }
        routes_len = st.st_size;
    }
    size_t pl = ul + wl + routes_len;

    char *buf = calloc(1, sizeof(struct ovl_ioc_restore) + pl);
    if (!buf) { perror("calloc"); if (routes) fclose(routes); return 1; }

    struct ovl_ioc_restore *h = (void *)buf;
    h->flags = routes ? OVL_RESTORE_TARGET_ROUTES : 0;
    h->nr_routes = routes_len / sizeof(struct ovl_ioc_restore_route);
    h->target_gen = target_gen;
    h->upperdir_len = ul;
    h->workdir_len = wl;
    h->payload_len = pl;

    memcpy(buf + sizeof(*h), upper, ul);
    memcpy(buf + sizeof(*h) + ul, work, wl);

    if (routes) {
        size_t got = fread(buf + sizeof(*h) + ul + wl, 1, routes_len, routes);
        int extra = fgetc(routes);
        int failed = ferror(routes);
        fclose(routes);
        if (got != routes_len || extra != EOF || failed) {
            fprintf(stderr, "failed to read stable restore route file\n");
            free(buf);
            return 1;
        }
    }

    int fd = open(mnt, O_RDONLY | O_DIRECTORY);
    if (fd < 0) { perror("open mount"); free(buf); return 1; }

    int r = ioctl(fd, OVL_IOC_RESTORE, buf);
    if (r < 0) {
        fprintf(stderr, "restore failed: %s\n", strerror(errno));
        close(fd);
        free(buf);
        return 1;
    }

    printf("%llu\n", (unsigned long long)h->generation);
    close(fd);
    free(buf);
    return 0;
}
