#if defined(__i386__) || defined(_M_IX86) || defined(__x86_64__) || defined(_M_AMD64)

#    include <stddef.h>
#    include <stdint.h>

#    include "../common/common.h"
#    include "aegis128x4.h"
#    include "aegis128x4_aesni.h"

#    ifdef __clang__
#        pragma clang attribute push(__attribute__((target("aes,avx"))), apply_to = function)
#    elif defined(__GNUC__)
#        pragma GCC push_options
#        pragma GCC target("aes,avx")
#    endif

#    include <immintrin.h>
#    include <wmmintrin.h>

#    define AES_BLOCK_LENGTH 64

typedef struct {
    __m128i b0;
    __m128i b1;
    __m128i b2;
    __m128i b3;
} aes_block_t;

static inline aes_block_t
AES_BLOCK_XOR(const aes_block_t a, const aes_block_t b)
{
    return (aes_block_t) { _mm_xor_si128(a.b0, b.b0), _mm_xor_si128(a.b1, b.b1),
                           _mm_xor_si128(a.b2, b.b2), _mm_xor_si128(a.b3, b.b3) };
}

static inline aes_block_t
AES_BLOCK_AND(const aes_block_t a, const aes_block_t b)
{
    return (aes_block_t) { _mm_and_si128(a.b0, b.b0), _mm_and_si128(a.b1, b.b1),
                           _mm_and_si128(a.b2, b.b2), _mm_and_si128(a.b3, b.b3) };
}

static inline aes_block_t
AES_BLOCK_LOAD(const uint8_t *a)
{
    return (aes_block_t) { _mm_loadu_si128((const __m128i *) (const void *) a),
                           _mm_loadu_si128((const __m128i *) (const void *) (a + 16)),
                           _mm_loadu_si128((const __m128i *) (const void *) (a + 32)),
                           _mm_loadu_si128((const __m128i *) (const void *) (a + 48)) };
}

static inline aes_block_t
AES_BLOCK_LOAD_64x2(uint64_t a, uint64_t b)
{
    const __m128i t = _mm_set_epi64x((long long) a, (long long) b);
    return (aes_block_t) { t, t, t, t };
}

static inline void
AES_BLOCK_STORE(uint8_t *a, const aes_block_t b)
{
    _mm_storeu_si128((__m128i *) (void *) a, b.b0);
    _mm_storeu_si128((__m128i *) (void *) (a + 16), b.b1);
    _mm_storeu_si128((__m128i *) (void *) (a + 32), b.b2);
    _mm_storeu_si128((__m128i *) (void *) (a + 48), b.b3);
}

static inline aes_block_t
AES_ENC(const aes_block_t a, const aes_block_t b)
{
    return (aes_block_t) { _mm_aesenc_si128(a.b0, b.b0), _mm_aesenc_si128(a.b1, b.b1),
                           _mm_aesenc_si128(a.b2, b.b2), _mm_aesenc_si128(a.b3, b.b3) };
}

static inline void
aegis128x4_update(aes_block_t *const state, const aes_block_t d1, const aes_block_t d2)
{
    aes_block_t tmp;

    tmp      = state[7];
    state[7] = AES_ENC(state[6], state[7]);
    state[6] = AES_ENC(state[5], state[6]);
    state[5] = AES_ENC(state[4], state[5]);
    state[4] = AES_ENC(state[3], state[4]);
    state[3] = AES_ENC(state[2], state[3]);
    state[2] = AES_ENC(state[1], state[2]);
    state[1] = AES_ENC(state[0], state[1]);
    state[0] = AES_ENC(tmp, state[0]);

    state[0] = AES_BLOCK_XOR(state[0], d1);
    state[4] = AES_BLOCK_XOR(state[4], d2);
}

#    include "aegis128x4_common.h"

#    if defined(__x86_64__) || defined(_M_AMD64)

static AEGIS_ALWAYS_INLINE void
aegis128x4_lane_blocks(uint8_t *dst, const uint8_t *src, size_t len, aes_block_t *const state,
                       size_t lane, const enum aegis_bulk_operation operation)
{
    __m128i s[8];
    __m128i msg0, msg1, z0, z1, tmp;
    size_t  i;

    for (i = 0; i < 8; i++) {
        s[i] = _mm_loadu_si128(
            (const __m128i *) (const void *) ((const uint8_t *) &state[i] + 16 * lane));
    }
    for (i = 0; i < len; i += RATE) {
        msg0 = _mm_loadu_si128((const __m128i *) (const void *) (src + i));
        msg1 = _mm_loadu_si128((const __m128i *) (const void *) (src + i + AES_BLOCK_LENGTH));
        if (operation != AEGIS_BULK_ABSORB) {
            z0 = _mm_xor_si128(_mm_xor_si128(msg0, s[6]), s[1]);
            z1 = _mm_xor_si128(_mm_xor_si128(msg1, s[5]), s[2]);
            z0 = _mm_xor_si128(z0, _mm_and_si128(s[2], s[3]));
            z1 = _mm_xor_si128(z1, _mm_and_si128(s[6], s[7]));
            if (dst != NULL) {
                _mm_storeu_si128((__m128i *) (void *) (dst + i), z0);
                _mm_storeu_si128((__m128i *) (void *) (dst + i + AES_BLOCK_LENGTH), z1);
            }
            if (operation == AEGIS_BULK_DECRYPT) {
                msg0 = z0;
                msg1 = z1;
            }
        }
        tmp  = s[7];
        s[7] = _mm_aesenc_si128(s[6], s[7]);
        s[6] = _mm_aesenc_si128(s[5], s[6]);
        s[5] = _mm_aesenc_si128(s[4], s[5]);
        s[4] = _mm_aesenc_si128(s[3], s[4]);
        s[3] = _mm_aesenc_si128(s[2], s[3]);
        s[2] = _mm_aesenc_si128(s[1], s[2]);
        s[1] = _mm_aesenc_si128(s[0], s[1]);
        s[0] = _mm_xor_si128(_mm_aesenc_si128(tmp, s[0]), msg0);
        s[4] = _mm_xor_si128(s[4], msg1);
    }
    for (i = 0; i < 8; i++) {
        _mm_storeu_si128((__m128i *) (void *) ((uint8_t *) &state[i] + 16 * lane), s[i]);
    }
}

static AEGIS_ALWAYS_INLINE size_t
aegis128x4_lanes(uint8_t *dst, const uint8_t *src, size_t len, aes_block_t *const state,
                 const enum aegis_bulk_operation operation)
{
    const size_t full = len & ~(size_t) (RATE - 1);
    const size_t tile = full <= 16384 ? full : 1024;
    size_t       pos, n, lane;

    for (pos = 0; pos < full; pos += n) {
        n = full - pos;
        if (n > tile) {
            n = tile;
        }
        for (lane = 0; lane < 4; lane++) {
            aegis128x4_lane_blocks(dst == NULL ? NULL : dst + pos + 16 * lane,
                                   src + pos + 16 * lane, n, state, lane, operation);
        }
    }
    return full;
}

static void
aegis128x4_lanes_init(const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k,
                      aes_block_t *const state)
{
    CRYPTO_ALIGN(ALIGNMENT) uint8_t src[RATE];
    size_t                          i;

    aegis128x4_init(k, npub, state);
    i = aegis128x4_lanes(NULL, ad, adlen, state, AEGIS_BULK_ABSORB);
    if (adlen % RATE) {
        memset(src, 0, RATE);
        memcpy(src, ad + i, adlen % RATE);
        aegis128x4_absorb(src, state);
    }
}

static int
encrypt_detached_lanes(uint8_t *c, uint8_t *mac, size_t maclen, const uint8_t *m, size_t mlen,
                       const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k)
{
    aegis_blocks                    state;
    CRYPTO_ALIGN(ALIGNMENT) uint8_t src[RATE];
    CRYPTO_ALIGN(ALIGNMENT) uint8_t dst[RATE];
    size_t                          i;

    aegis128x4_lanes_init(ad, adlen, npub, k, state);
    i = aegis128x4_lanes(c, m, mlen, state, AEGIS_BULK_ENCRYPT);
    if (mlen % RATE) {
        memset(src, 0, RATE);
        memcpy(src, m + i, mlen % RATE);
        aegis128x4_enc(dst, src, state);
        memcpy(c + i, dst, mlen % RATE);
    }
    aegis128x4_mac(mac, maclen, adlen, mlen, state);

    return 0;
}

static int
decrypt_detached_lanes(uint8_t *m, const uint8_t *c, size_t clen, const uint8_t *mac, size_t maclen,
                       const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k)
{
    aegis_blocks                    state;
    CRYPTO_ALIGN(ALIGNMENT) uint8_t dst[RATE];
    CRYPTO_ALIGN(16) uint8_t        computed_mac[32];
    size_t                          i;
    int                             ret;

    aegis128x4_lanes_init(ad, adlen, npub, k, state);
    i = aegis128x4_lanes(m, c, clen, state, AEGIS_BULK_DECRYPT);
    if (clen % RATE) {
        aegis128x4_declast(m != NULL ? m + i : dst, c + i, clen % RATE, state);
    }
    aegis128x4_mac(computed_mac, maclen, adlen, clen, state);
    ret = maclen == 16 ? aegis_verify_16(computed_mac, mac) : aegis_verify_32(computed_mac, mac);
    if (ret != 0 && m != NULL) {
        memset(m, 0, clen);
    }
    return ret;
}

#    else
#        define encrypt_detached_lanes NULL
#        define decrypt_detached_lanes NULL
#    endif

struct aegis128x4_implementation aegis128x4_aesni_implementation = {
    .encrypt_detached        = encrypt_detached,
    .decrypt_detached        = decrypt_detached,
    .encrypt_detached_large  = encrypt_detached_lanes,
    .decrypt_detached_large  = decrypt_detached_lanes,
    .encrypt_unauthenticated = encrypt_unauthenticated,
    .decrypt_unauthenticated = decrypt_unauthenticated,
    .stream                  = stream,
    .stream_xor              = stream_xor,
    .state_init              = state_init,
    .state_encrypt_update    = state_encrypt_update,
    .state_encrypt_final     = state_encrypt_final,
    .state_decrypt_update    = state_decrypt_update,
    .state_decrypt_final     = state_decrypt_final,
    .state_mac_init          = state_mac_init,
    .state_mac_update        = state_mac_update,
    .state_mac_final         = state_mac_final,
    .state_mac_reset         = state_mac_reset,
    .state_mac_clone         = state_mac_clone,
    .state_mac_verify        = state_mac_verify,
};

#    ifdef __clang__
#        pragma clang attribute pop
#    elif defined(__GNUC__)
#        pragma GCC pop_options
#    endif

#endif
