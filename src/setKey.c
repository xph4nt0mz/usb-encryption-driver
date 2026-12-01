#include <stdio.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include "enc_ioctl.h"

int main(int argc, char **argv) {
    unsigned char buf[4096];
    size_t n;
    FILE *f;
    int fd;
    struct enc_key k;

    if (argc != 2) {
        fprintf(stderr, "usage: %s private_key.der\n", argv[0]);
        return 1;
    }

    f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 1; }
    n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n == 0) { fprintf(stderr, "key file is empty\n"); return 1; }

    fd = open("/dev/mydecrypt", O_RDONLY);
    if (fd < 0) { perror("open /dev/mydecrypt"); return 1; }

    k.data = (uint64_t)(uintptr_t)buf;
    k.len  = (uint32_t)n;
    if (ioctl(fd, ENC_IOC_SET_PRIVKEY, &k) < 0) {
        perror("ioctl");
        close(fd);
        return 1;
    }

    close(fd);
    printf("private key loaded (%zu bytes)\n", n);
    return 0;
}
