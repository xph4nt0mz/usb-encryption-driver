#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/fcntl.h>
#include <linux/limits.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include "crypto_core.h"
#include "autoenc.h"

#define AUTO_MAX  64
#define PLAIN_MAX (1 << 20)          /* crypto_core limit: 1 MB */

/* insmod encdriver.ko watch_dir=/mnt/usb */
static char *watch_dir = "";
module_param(watch_dir, charp, 0444);
MODULE_PARM_DESC(watch_dir, "folder on the USB drive to encrypt automatically");

static unsigned int scan_ms = 1000;
module_param(scan_ms, uint, 0444);
MODULE_PARM_DESC(scan_ms, "milliseconds between scans");

struct tracked {
    char name[NAME_MAX + 1];
    loff_t size;      /* size seen at the last scan */
    bool skip;        /* encrypted, failed, or too big: leave alone */
};

static struct tracked track[AUTO_MAX];
static int ntrack;
static struct delayed_work scan_dw;
static bool started;
static bool stopping;

struct scan_ctx {
    struct dir_context ctx;
    char (*names)[NAME_MAX + 1];
    int n;
};

static bool collect(struct dir_context *c, const char *name, int len,
                    loff_t off, u64 ino, unsigned int type)
{
    struct scan_ctx *s = container_of(c, struct scan_ctx, ctx);

    if (len <= 0 || len > NAME_MAX || name[0] == '.')
        return true;
    if (type != DT_REG && type != DT_UNKNOWN)
        return true;
    if (s->n >= AUTO_MAX)
        return true;
    memcpy(s->names[s->n], name, len);
    s->names[s->n][len] = '\0';
    s->n++;
    return true;
}

static struct tracked *find_track(const char *name)
{
    int i;

    for (i = 0; i < ntrack; i++)
        if (!strcmp(track[i].name, name))
            return &track[i];

    i = (ntrack < AUTO_MAX) ? ntrack++ : 0;
    strscpy(track[i].name, name, sizeof(track[i].name));
    track[i].size = -1;
    track[i].skip = false;
    return &track[i];
}

static void handle_file(const char *name)
{
    struct tracked *t = find_track(name);
    struct file *f;
    char *path;
    u8 *buf = NULL, *out = NULL;
    size_t out_len = 0;
    loff_t size, pos;
    ssize_t n;
    int ret;

    path = kasprintf(GFP_KERNEL, "%s/%s", watch_dir, name);
    if (!path)
        return;

    f = filp_open(path, O_RDWR | O_LARGEFILE, 0);
    if (IS_ERR(f))
        goto free_path;
    if (!S_ISREG(file_inode(f)->i_mode))
        goto close_file;

    size = i_size_read(file_inode(f));
    if (size != t->size) {               /* new, or still being copied */
        t->size = size;
        t->skip = false;
        goto close_file;
    }
    if (size <= 0 || t->skip)
        goto close_file;
    if (size > PLAIN_MAX) {
        printk(KERN_WARNING "mydriver: %s too big to encrypt (%lld bytes)\n",
               name, size);
        t->skip = true;
        goto close_file;
    }

    buf = kvmalloc(size, GFP_KERNEL);
    if (!buf)
        goto close_file;

    for (pos = 0; pos < size; ) {
        n = kernel_read(f, buf + pos, size - pos, &pos);
        if (n <= 0) {
            t->skip = true;
            goto wipe;
        }
    }

    if (size >= 4 && !memcmp(buf, "ENC1", 4)) {   /* already encrypted */
        t->skip = true;
        goto wipe;
    }

    ret = encrypt_buffer(buf, size, &out, &out_len);
    if (ret) {
        printk(KERN_ERR "mydriver: auto-encrypt failed for %s (%d)\n", name, ret);
        t->skip = true;
        goto wipe;
    }

    /* encrypted data is larger, so writing from 0 covers the old file */
    for (pos = 0; pos < (loff_t)out_len; ) {
        n = kernel_write(f, out + pos, out_len - pos, &pos);
        if (n <= 0)
            break;
    }
    if (pos < (loff_t)out_len) {
        printk(KERN_ERR "mydriver: write-back failed for %s\n", name);
    } else {
        vfs_fsync(f, 0);
        printk(KERN_INFO "mydriver: auto-encrypted %s (%lld -> %zu bytes)\n",
               name, size, out_len);
    }
    t->size = out_len;
    t->skip = true;
    kfree_sensitive(out);

wipe:
    memzero_explicit(buf, size);
    kvfree(buf);
close_file:
    filp_close(f, NULL);
free_path:
    kfree(path);
}

static void scan_fn(struct work_struct *w)
{
    struct scan_ctx *s;
    struct file *dir;
    int i;

    if (READ_ONCE(stopping))
        return;

    s = kzalloc(sizeof(*s), GFP_KERNEL);
    if (s) {
        s->names = kmalloc_array(AUTO_MAX, NAME_MAX + 1, GFP_KERNEL);
        dir = filp_open(watch_dir, O_RDONLY | O_DIRECTORY, 0);
        if (s->names && !IS_ERR(dir)) {
            s->ctx.actor = collect;
            iterate_dir(dir, &s->ctx);
            for (i = 0; i < s->n; i++)
                handle_file(s->names[i]);
        }
        if (!IS_ERR(dir))
            filp_close(dir, NULL);
        kfree(s->names);
        kfree(s);
    }

    if (!READ_ONCE(stopping))
        schedule_delayed_work(&scan_dw, msecs_to_jiffies(scan_ms));
}

void autoenc_start(void)
{
    if (!watch_dir || !*watch_dir) {
        printk(KERN_INFO "mydriver: auto-encrypt off (no watch_dir)\n");
        return;
    }
    if (scan_ms < 200)
        scan_ms = 200;
    INIT_DELAYED_WORK(&scan_dw, scan_fn);
    started = true;
    schedule_delayed_work(&scan_dw, msecs_to_jiffies(scan_ms));
    printk(KERN_INFO "mydriver: auto-encrypt watching %s every %u ms\n",
           watch_dir, scan_ms);
}

void autoenc_stop(void)
{
    if (!started)
        return;
    WRITE_ONCE(stopping, true);
    cancel_delayed_work_sync(&scan_dw);
}
