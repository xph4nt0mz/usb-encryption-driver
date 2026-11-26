#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>

#define MAJOR_NUM 255
#define DEVICE_NAME "mydriver"
#define MAX_FILE_SIZE (4 * 1024 * 1024) /*4mb cap space*/

static u8 *in_buf = NULL; /*whole file built chunck by chunck */
static size_t in_len = 0; /*bytes stored so far */


static int my_open(struct inode *inode, struct file *pfile) {
    if (pfile->f_mode & FMODE_WRITE) {
	kfree_sensitive (in_buf);
	in_buf = NULL;
	in_len = 0;
    }	
    printk(KERN_INFO "mydriver: device opened\n");
    return 0;
}

static int my_release(struct inode *inode, struct file *file) {
    printk(KERN_INFO "mydriver: device closed\n");
    return 0;
}

static ssize_t my_read(struct file *file, char __user *buf, size_t len, loff_t *offset) {
    printk(KERN_INFO "mydriver: read called\n");
    return 0;
}

static ssize_t my_write (struct file *fileP, const char __user *buf,size_t count, loff_t *fpos) {
  u8 *newbuf;
  if (in_len + count > MAX_FILE_SIZE) return -EFBIG; /*file too big*/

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
    unregister_chrdev(MAJOR_NUM, DEVICE_NAME);
    printk(KERN_INFO "mydriver: unloaded successfully\n");
}

module_init(mydriver_init);
module_exit(mydriver_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Your Name");
MODULE_DESCRIPTION("A simple demo Linux driver");
