#include <stddef.h>
#include <stdint.h>

#include "../common/common.h"

size_t
aegis128xa_keybytes(void)
{
    return aegis128xa_KEYBYTES;
}

size_t
aegis128xa_npubbytes(void)
{
    return aegis128xa_NPUBBYTES;
}

size_t
aegis128xa_abytes_min(void)
{
    return aegis128xa_ABYTES_MIN;
}

size_t
aegis128xa_abytes_max(void)
{
    return aegis128xa_ABYTES_MAX;
}

int
aegis128xa_encrypt_detached(uint8_t *c, uint8_t *mac, size_t maclen, const uint8_t *m, size_t mlen,
                            const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k)
{
    const size_t len = mlen > adlen ? mlen : adlen;

    if (len < AEGIS_XA_X2_MIN) {
        return aegis128l_encrypt_detached(c, mac, maclen, m, mlen, ad, adlen, npub, k);
    }
    if (len < AEGIS_XA_X4_MIN) {
        return aegis128x2_encrypt_detached(c, mac, maclen, m, mlen, ad, adlen, npub, k);
    }
    return aegis128x4_encrypt_detached(c, mac, maclen, m, mlen, ad, adlen, npub, k);
}

int
aegis128xa_decrypt_detached(uint8_t *m, const uint8_t *c, size_t clen, const uint8_t *mac,
                            size_t maclen, const uint8_t *ad, size_t adlen, const uint8_t *npub,
                            const uint8_t *k)
{
    const size_t len = clen > adlen ? clen : adlen;

    if (len < AEGIS_XA_X2_MIN) {
        return aegis128l_decrypt_detached(m, c, clen, mac, maclen, ad, adlen, npub, k);
    }
    if (len < AEGIS_XA_X4_MIN) {
        return aegis128x2_decrypt_detached(m, c, clen, mac, maclen, ad, adlen, npub, k);
    }
    return aegis128x4_decrypt_detached(m, c, clen, mac, maclen, ad, adlen, npub, k);
}

int
aegis128xa_encrypt(uint8_t *c, size_t maclen, const uint8_t *m, size_t mlen, const uint8_t *ad,
                   size_t adlen, const uint8_t *npub, const uint8_t *k)
{
    return aegis128xa_encrypt_detached(c, c + mlen, maclen, m, mlen, ad, adlen, npub, k);
}

int
aegis128xa_decrypt(uint8_t *m, const uint8_t *c, size_t clen, size_t maclen, const uint8_t *ad,
                   size_t adlen, const uint8_t *npub, const uint8_t *k)
{
    int ret = -1;

    if (clen >= maclen) {
        ret = aegis128xa_decrypt_detached(m, c, clen - maclen, c + clen - maclen, maclen, ad, adlen,
                                          npub, k);
    }
    return ret;
}
