#ifndef CRYPTO_CORE_H
#define CRYPTO_CORE_H
#include <linux/types.h>

/* Caller frees *out with kfree_sensitive() */
int encrypt_buffer(const u8 *in, size_t len, u8 **out, size_t *out_len);
int decrypt_buffer(const u8 *in, size_t len, u8 **out, size_t *out_len,
                   const u8 *priv_der, unsigned int priv_len);
#endif
