#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include "crypto_core.h"
#include <linux/mutex.h>

#define MAJOR_NUM 255
#define DEVICE_NAME "mydriver"
#define MAX_FILE_SIZE (4 * 1024 * 1024) /*4mb cap space*/

static DEFINE_MUTEX (dev_lock);

static u8 *in_buf = NULL; /*whole file built chunck by chunck */
static size_t in_len = 0; /*bytes stored so far */

static u8 *out_buf = NULL;
static size_t out_len = 0;
static bool tooBig = false;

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

	kfree_sensitive (out_buf); /*drop any previous result*/
	out_buf = NULL;
	out_len = 0;

	ret = encrypt_buffer (in_buf, in_len, &out_buf, &out_len);
	if (ret) {
		printk (KERN_ERR "mydriver: encryption failed: (%d)\n",ret);
	} else {
		 printk (KERN_INFO "mydriver: encrypted %zu -> %zu bytes \n", in_len, out_len);
	}

	kfree_sensitive (in_buf); /*wipe the plaintext*/

	in_buf = NULL;
	in_len = 0;
	}

	printk (KERN_INFO "mydriver: device closed\n");

        mutex_unlock(&dev_lock);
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
        

static struct file_operations fops = {
    .open = my_open,
    .release = my_release,
    .read = my_read,
    .write = my_write,
};

static int __init mydriver_init(void) {
    int ret = register_chrdev(MAJOR_NUM, DEVICE_NAME, &fops);
    if(ret<0){
        printk(KERN_ALERT "mydriver: failed to register device (%d)\n", ret);
        return ret;
    }
    printk(KERN_INFO "mydriver: loaded successfully\n");
    return 0;
}

static void __exit mydriver_exit(void) {
    kfree_sensitive (in_buf);	
    kfree_sensitive (out_buf);
    unregister_chrdev(MAJOR_NUM, DEVICE_NAME);
    printk(KERN_INFO "mydriver: unloaded successfully\n");
}

module_init(mydriver_init);
module_exit(mydriver_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Your Name");
MODULE_DESCRIPTION("A simple demo Linux driver");
