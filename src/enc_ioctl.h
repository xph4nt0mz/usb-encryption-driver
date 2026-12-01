#ifndef ENC_IOCTL_H
#define ENC_IOCTL_H
#include <linux/ioctl.h>
#include <linux/types.h>

struct enc_key {
    __u64 data;   /* user-space address of the key bytes */
    __u32 len;    /* key length in bytes */
};

#define ENC_IOC_MAGIC        'E'
#define ENC_IOC_SET_PRIVKEY  _IOW(ENC_IOC_MAGIC, 1, struct enc_key)

#endif
