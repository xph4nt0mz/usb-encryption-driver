#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/random.h>
#include <linux/errno.h>
#include <linux/scatterlist.h>
#include <crypto/aead.h>
#include <crypto/akcipher.h>
#include "crypto_core.h"
#include "pub_key.h"

#define MAGIC       "ENC1"
#define WRAP_LEN    256
#define IV_LEN      12
#define TAG_LEN     16
#define AES_KEY_LEN 32
#define MAX_DATA    (1 << 20)

/* File layout: header | ciphertext | 16-byte GCM tag */
struct enc_hdr {
    char   magic[4];
    __le32 wrapped_len;
    u8     wrapped_key[WRAP_LEN];
    u8     iv[IV_LEN];
} __packed;

#define HDR_LEN sizeof(struct enc_hdr)

static int rsa_op(bool wrap, const u8 *key, unsigned int key_len,
                  const u8 *in, unsigned int in_len,
                  u8 *out, unsigned int out_cap)
{
    struct crypto_akcipher *tfm;
    int ret;

    tfm = crypto_alloc_akcipher("pkcs1pad(rsa)", 0, 0);
    if (IS_ERR(tfm))
        return PTR_ERR(tfm);

    ret = wrap ? crypto_akcipher_set_pub_key(tfm, key, key_len)
               : crypto_akcipher_set_priv_key(tfm, key, key_len);
    if (ret)
        goto out;

    ret = wrap ? crypto_akcipher_sync_encrypt(tfm, in, in_len, out, out_cap)
               : crypto_akcipher_sync_decrypt(tfm, in, in_len, out, out_cap);
out:
    crypto_free_akcipher(tfm);
    return ret;
}

/* buf must have room for data_len + TAG_LEN bytes; works in place */
static int gcm_op(bool enc, const u8 *key, const u8 *iv_in,
                  u8 *buf, size_t data_len)
{
    struct crypto_aead *tfm;
    struct aead_request *req;
    struct scatterlist sg;
    DECLARE_CRYPTO_WAIT(wait);
    u8 iv[IV_LEN];
    int ret;

    memcpy(iv, iv_in, IV_LEN);
    tfm = crypto_alloc_aead("gcm(aes)", 0, 0);
    if (IS_ERR(tfm))
        return PTR_ERR(tfm);

    ret = crypto_aead_setkey(tfm, key, AES_KEY_LEN);
    if (!ret)
        ret = crypto_aead_setauthsize(tfm, TAG_LEN);
    if (ret)
        goto out_tfm;

    req = aead_request_alloc(tfm, GFP_KERNEL);
    if (!req) {
        ret = -ENOMEM;
        goto out_tfm;
    }

    sg_init_one(&sg, buf, data_len + TAG_LEN);
    aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
                              crypto_req_done, &wait);
    aead_request_set_ad(req, 0);
    aead_request_set_crypt(req, &sg, &sg,
                           enc ? data_len : data_len + TAG_LEN, iv);
    ret = crypto_wait_req(enc ? crypto_aead_encrypt(req)
                              : crypto_aead_decrypt(req), &wait);
    aead_request_free(req);
out_tfm:
    crypto_free_aead(tfm);
    return ret;
}

int encrypt_buffer(const u8 *in, size_t len, u8 **out, size_t *out_len)
{
    struct enc_hdr *h;
    u8 key[AES_KEY_LEN];
    u8 *buf;
    int ret;

    if (len == 0 || len > MAX_DATA)
        return -EINVAL;

    buf = kzalloc(HDR_LEN + len + TAG_LEN, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;

    h = (struct enc_hdr *)buf;
    memcpy(h->magic, MAGIC, 4);
    h->wrapped_len = cpu_to_le32(WRAP_LEN);
    get_random_bytes(key, AES_KEY_LEN);
    get_random_bytes(h->iv, IV_LEN);

    ret = rsa_op(true, pub_der, pub_der_len, key, AES_KEY_LEN,
                 h->wrapped_key, WRAP_LEN);
    if (ret < 0)
        goto fail;

    memcpy(buf + HDR_LEN, in, len);
    ret = gcm_op(true, key, h->iv, buf + HDR_LEN, len);
    if (ret)
        goto fail;

    *out = buf;
    *out_len = HDR_LEN + len + TAG_LEN;
    memzero_explicit(key, AES_KEY_LEN);
    return 0;

fail:
    kfree(buf);
    memzero_explicit(key, AES_KEY_LEN);
    return ret;
}

int decrypt_buffer(const u8 *in, size_t len, u8 **out, size_t *out_len,
                   const u8 *priv_der, unsigned int priv_len)
{
    const struct enc_hdr *h = (const struct enc_hdr *)in;
    u8 key[AES_KEY_LEN];
    u8 *rsa_out, *buf;
    size_t ct_len;
    int ret;

    if (len < HDR_LEN + TAG_LEN)
        return -EINVAL;
    if (memcmp(h->magic, MAGIC, 4) != 0 ||
        le32_to_cpu(h->wrapped_len) != WRAP_LEN)
        return -EBADMSG;

    ct_len = len - HDR_LEN - TAG_LEN;
    if (ct_len == 0 || ct_len > MAX_DATA)
        return -EINVAL;

    rsa_out = kzalloc(WRAP_LEN, GFP_KERNEL);
    if (!rsa_out)
        return -ENOMEM;

    ret = rsa_op(false, priv_der, priv_len, h->wrapped_key, WRAP_LEN,
                 rsa_out, WRAP_LEN);
    if (ret != AES_KEY_LEN) {
        ret = ret < 0 ? ret : -EBADMSG;
        kfree_sensitive(rsa_out);
        return ret;
    }
    memcpy(key, rsa_out, AES_KEY_LEN);
    kfree_sensitive(rsa_out);

    buf = kmalloc(ct_len + TAG_LEN, GFP_KERNEL);
    if (!buf) {
        memzero_explicit(key, AES_KEY_LEN);
        return -ENOMEM;
    }
    memcpy(buf, in + HDR_LEN, ct_len + TAG_LEN);

    ret = gcm_op(false, key, h->iv, buf, ct_len);
    memzero_explicit(key, AES_KEY_LEN);
    if (ret) {
        kfree_sensitive(buf);
        return ret;
    }

    *out = buf;
    *out_len = ct_len;
    return 0;
}
