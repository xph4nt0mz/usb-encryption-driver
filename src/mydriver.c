#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include "crypto_core.h"
#include "enc_ioctl.h"
#include <linux/mutex.h>
#include "autoenc.h"

#define MAJOR_NUM 255
#define DEVICE_NAME "mydriver"
#define MAX_FILE_SIZE (4 * 1024 * 1024) /*4mb cap space*/

static DEFINE_MUTEX (dev_lock);

static u8 *in_buf = NULL; /*whole file built chunck by chunck */
static size_t in_len = 0; /*bytes stored so far */

static u8 *out_buf = NULL;
static size_t out_len = 0;
static bool tooBig = false;

static u8   *priv_key = NULL; /* set by ioctl, wiped after one decrypt */
static unsigned int priv_len = 0;

static int my_open(struct inode *inode, struct file *pfile) {

    if (!mutex_trylock(&dev_lock))
    return -EBUSY;   

    if (pfile->f_mode & FMODE_WRITE) {
	kfree_sensitive (in_buf);
	in_buf = NULL;
	in_len = 0;
	tooBig = false;
    }	
    printk(KERN_INFO "mydriver: device opened\n");
    return 0;
}

static int my_release(struct inode *inode, struct file *pfile) {
    if ((pfile->f_mode & FMODE_WRITE) && in_len > 0 && !tooBig) {
    int ret;

    kfree_sensitive(out_buf);
    out_buf = NULL;
    out_len = 0;

    if (iminor(inode) == 1) {                          /* /dev/mydecrypt */
        if (!priv_key) {
            printk(KERN_ERR "mydriver: no private key loaded\n");
        } else {
            ret = decrypt_buffer(in_buf, in_len, &out_buf, &out_len,
                                 priv_key, priv_len);
            if (ret)
                printk(KERN_ERR "mydriver: decrypt failed (%d)\n", ret);
            else
                printk(KERN_INFO "mydriver: decrypted %zu -> %zu bytes\n",
                       in_len, out_len);
            kfree_sensitive(priv_key);                 /* one-shot key */
            priv_key = NULL;
            priv_len = 0;
        }
    } else {                                           /* /dev/mydriver */
        ret = encrypt_buffer(in_buf, in_len, &out_buf, &out_len);
        if (ret)
            printk(KERN_ERR "mydriver: encrypt failed (%d)\n", ret);
        else
            printk(KERN_INFO "mydriver: encrypted %zu -> %zu bytes\n",
                   in_len, out_len);
    }

    kfree_sensitive(in_buf);
    in_buf = NULL;
    in_len = 0;
  }
  
  printk(KERN_INFO "mydriver: device closed\n");
    mutex_unlock(&dev_lock);                  /* every close releases the lock */
    return 0;	
}

static ssize_t my_read(struct file *file, char __user *buf, size_t len, loff_t *offset) {
    size_t remaining, n;
    
    if (!out_buf || *offset >= out_len) return 0; /* nothing left, EOF */

    remaining =  out_len - *offset;
    n = len < remaining ? len : remaining; /*don't read past the end*/
    
    if (copy_to_user (buf, out_buf + *offset, n)) return -EFAULT;

    *offset += n;
    printk(KERN_INFO "mydriver: read %zu bytes (pos %lld of %zu)\n",
           n, *offset, out_len);
    return n;
}

static ssize_t my_write (struct file *fileP, const char __user *buf,size_t count, loff_t *fpos) {
  u8 *newbuf;
  if (in_len + count > MAX_FILE_SIZE) {
	  tooBig = true;
	  return -EFBIG; /*file too big*/
	}

  newbuf = krealloc (in_buf, in_len + count, GFP_KERNEL);
  if (!newbuf)  return -ENOMEM;

  in_buf = newbuf;

  if (copy_from_user(in_buf + in_len, buf, count)) return -EFAULT;

  in_len += count;
  printk(KERN_INFO "mydriver: my_write got %zu, total %zu\n", count, in_len);
  return count;

}

static long my_ioctl(struct file *pfile, unsigned int cmd, unsigned long arg) {
    struct enc_key k;
    u8 *buf;

    if (cmd != ENC_IOC_SET_PRIVKEY)
        return -ENOTTY;                          /* unknown command */

    if (copy_from_user(&k, (void __user *)arg, sizeof(k)))
        return -EFAULT;                          /* copy the struct in */

    if (k.len == 0 || k.len > 4096)
        return -EINVAL;                          /* sanity-check the size */

    buf = kmalloc(k.len, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;

    if (copy_from_user(buf, u64_to_user_ptr(k.data), k.len)) {
        kfree_sensitive(buf);
        return -EFAULT;                          /* then copy the key bytes */
    }

    kfree_sensitive(priv_key);                   /* replace any old key */
    priv_key = buf;
    priv_len = k.len;
    printk(KERN_INFO "mydriver: private key loaded (%u bytes)\n", priv_len);
    return 0;
}
        

static struct file_operations fops = {
    .open = my_open,
    .release = my_release,
    .read = my_read,
    .write = my_write,
    .unlocked_ioctl = my_ioctl,
};

static int __init mydriver_init(void) {
    int ret = register_chrdev(MAJOR_NUM, DEVICE_NAME, &fops);
    if(ret<0){
        printk(KERN_ALERT "mydriver: failed to register device (%d)\n", ret);
        return ret;
    }
autoenc_start();
    printk(KERN_INFO "mydriver: loaded successfully\n");
    return 0;
}

static void __exit mydriver_exit(void) {
autoenc_stop();
    kfree_sensitive (in_buf);	
    kfree_sensitive (out_buf);
    kfree_sensitive (priv_key);
    unregister_chrdev(MAJOR_NUM, DEVICE_NAME);
    printk(KERN_INFO "mydriver: unloaded successfully\n");
}

module_init(mydriver_init);
module_exit(mydriver_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Your Name");
MODULE_DESCRIPTION("A simple demo Linux driver");
