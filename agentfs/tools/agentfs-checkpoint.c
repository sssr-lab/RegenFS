/*
 * agentfs-checkpoint: CLI tool to call OVL_IOC_CHECKPOINT on an overlay mount.
 * Usage: agentfs-checkpoint <mount> <new_upper> <new_work> <frozen_path>
 * Prints the checkpoint generation number on success.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <linux/types.h>

#define OVL_IOC_MAGIC 0xF5

struct ovl_ioc_checkpoint {
    __u32 flags;
    __u32 payload_len;
    __u32 upperdir_len;
    __u32 workdir_len;
    __u32 frozen_path_len;
    __u32 padding;
    __u64 generation;
};

#define OVL_IOC_CHECKPOINT _IOWR(OVL_IOC_MAGIC, 2, struct ovl_ioc_checkpoint)

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "Usage: %s <mount> <new_upper> <new_work> <frozen_path>\n", argv[0]);
        return 1;
    }

    const char *mnt = argv[1];
    const char *upper = argv[2];
    const char *work = argv[3];
    const char *frozen = argv[4];

    size_t ul = strlen(upper) + 1;
    size_t wl = strlen(work) + 1;
    size_t fl = strlen(frozen) + 1;
    size_t pl = ul + wl + fl;

    char *buf = calloc(1, sizeof(struct ovl_ioc_checkpoint) + pl);
    if (!buf) { perror("calloc"); return 1; }

    struct ovl_ioc_checkpoint *h = (void *)buf;
    h->flags = 0;
    h->payload_len = pl;
    h->upperdir_len = ul;
    h->workdir_len = wl;
    h->frozen_path_len = fl;

    memcpy(buf + sizeof(*h), upper, ul);
    memcpy(buf + sizeof(*h) + ul, work, wl);
    memcpy(buf + sizeof(*h) + ul + wl, frozen, fl);

    int fd = open(mnt, O_RDONLY | O_DIRECTORY);
    if (fd < 0) { perror("open mount"); free(buf); return 1; }

    int r = ioctl(fd, OVL_IOC_CHECKPOINT, buf);
    if (r < 0) {
        fprintf(stderr, "checkpoint failed: %s\n", strerror(errno));
        close(fd);
        free(buf);
        return 1;
    }

    printf("%llu\n", (unsigned long long)h->generation);
    close(fd);
    free(buf);
    return 0;
}
