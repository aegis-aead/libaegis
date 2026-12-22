#ifndef aegis256xa_H
#define aegis256xa_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * AEGIS-256XA (adaptive) uses AEGIS-256, AEGIS-256X2 or AEGIS-256X4 depending on the input size.
 *
 * The choice only depends on the longest of the message (without the tag) and the additional data:
 * - AEGIS-256 below 2048 bytes
 * - AEGIS-256X2 below 8192 bytes
 * - AEGIS-256X4 from 8192 bytes
 *
 * The output is the same on all CPUs.
 *
 * Don't use the same key with other variants, and always use the same tag length with a given key.
 */

/* The length of an AEGIS key, in bytes */
#define aegis256xa_KEYBYTES 32

/* The length of an AEGIS nonce, in bytes */
#define aegis256xa_NPUBBYTES 32

/* The minimum length of an AEGIS authentication tag, in bytes */
#define aegis256xa_ABYTES_MIN 16

/* The maximum length of an AEGIS authentication tag, in bytes */
#define aegis256xa_ABYTES_MAX 32

/* The length of an AEGIS key, in bytes */
size_t aegis256xa_keybytes(void);

/* The length of an AEGIS nonce, in bytes */
size_t aegis256xa_npubbytes(void);

/* The minimum length of an AEGIS authentication tag, in bytes */
size_t aegis256xa_abytes_min(void);

/* The maximum length of an AEGIS authentication tag, in bytes */
size_t aegis256xa_abytes_max(void);

/*
 * Encrypt a message with AEGIS in one shot mode, returning the tag and the ciphertext separately.
 *
 * c: ciphertext output buffer
 * mac: authentication tag output buffer
 * maclen: length of the authentication tag to generate (16 or 32)
 * m: plaintext input buffer
 * mlen: length of the plaintext
 * ad: additional data input buffer
 * adlen: length of the additional data
 * npub: nonce input buffer (32 bytes)
 * k: key input buffer (32 bytes)
 */
int aegis256xa_encrypt_detached(uint8_t *c, uint8_t *mac, size_t maclen, const uint8_t *m,
                                size_t mlen, const uint8_t *ad, size_t adlen, const uint8_t *npub,
                                const uint8_t *k);

/*
 * Decrypt a message with AEGIS in one shot mode with a detached tag.
 *
 * m: plaintext output buffer
 * c: ciphertext input buffer
 * clen: length of the ciphertext
 * mac: authentication tag input buffer
 * maclen: length of the authentication tag (16 or 32)
 * ad: additional data input buffer
 * adlen: length of the additional data
 * npub: nonce input buffer (32 bytes)
 * k: key input buffer (32 bytes)
 *
 * Returns 0 if the ciphertext is authentic, -1 otherwise.
 */
AEGIS_WARN_UNUSED_RESULT
int aegis256xa_decrypt_detached(uint8_t *m, const uint8_t *c, size_t clen, const uint8_t *mac,
                                size_t maclen, const uint8_t *ad, size_t adlen, const uint8_t *npub,
                                const uint8_t *k);

/*
 * Encrypt a message with AEGIS in one shot mode, returning the tag and the ciphertext together.
 *
 * c: ciphertext output buffer
 * maclen: length of the authentication tag to generate (16 or 32)
 * m: plaintext input buffer
 * mlen: length of the plaintext
 * ad: additional data input buffer
 * adlen: length of the additional data
 * npub: nonce input buffer (32 bytes)
 * k: key input buffer (32 bytes)
 */
int aegis256xa_encrypt(uint8_t *c, size_t maclen, const uint8_t *m, size_t mlen, const uint8_t *ad,
                       size_t adlen, const uint8_t *npub, const uint8_t *k);

/*
 * Decrypt a message with AEGIS in one shot mode, with the tag at the end of the ciphertext.
 *
 * m: plaintext output buffer
 * c: ciphertext input buffer
 * clen: length of the ciphertext, including the tag
 * maclen: length of the authentication tag (16 or 32)
 * ad: additional data input buffer
 * adlen: length of the additional data
 * npub: nonce input buffer (32 bytes)
 * k: key input buffer (32 bytes)
 *
 * Returns 0 if the ciphertext is authentic, -1 otherwise.
 */
AEGIS_WARN_UNUSED_RESULT
int aegis256xa_decrypt(uint8_t *m, const uint8_t *c, size_t clen, size_t maclen, const uint8_t *ad,
                       size_t adlen, const uint8_t *npub, const uint8_t *k);

#ifdef __cplusplus
}
#endif

#endif
