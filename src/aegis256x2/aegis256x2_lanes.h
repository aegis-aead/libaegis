#if defined(__x86_64__) || defined(_M_AMD64)

static AEGIS_ALWAYS_INLINE void
aegis256x2_lane_blocks(uint8_t *dst, const uint8_t *src, size_t len, aes_block_t *const state,
                       size_t offset, const enum aegis_bulk_operation operation)
{
    LANES_T s[2][6];
    LANES_T msg, z, tmp;
    size_t  i, j;

    for (i = 0; i < 6; i++) {
        s[0][i] = LANES_LOAD((const uint8_t *) &state[i] + offset);
        s[1][i] = LANES_LOAD((const uint8_t *) &state[i] + offset + LANES_BYTES);
    }
    for (i = 0; i < len; i += RATE) {
        for (j = 0; j < 2; j++) {
            msg = LANES_LOAD(src + i + LANES_BYTES * j);
            if (operation != AEGIS_BULK_ABSORB) {
                z = LANES_XOR(LANES_XOR(msg, s[j][5]), s[j][4]);
                z = LANES_XOR(LANES_XOR(z, s[j][1]), LANES_AND(s[j][2], s[j][3]));
                if (operation == AEGIS_BULK_ENCRYPT || dst != NULL) {
                    LANES_STORE(dst + i + LANES_BYTES * j, z);
                }
                if (operation == AEGIS_BULK_DECRYPT) {
                    msg = z;
                }
            }
            tmp     = s[j][5];
            s[j][5] = LANES_ENC(s[j][4], s[j][5]);
            s[j][4] = LANES_ENC(s[j][3], s[j][4]);
            s[j][3] = LANES_ENC(s[j][2], s[j][3]);
            s[j][2] = LANES_ENC(s[j][1], s[j][2]);
            s[j][1] = LANES_ENC(s[j][0], s[j][1]);
            s[j][0] = LANES_XOR(LANES_ENC(tmp, s[j][0]), msg);
        }
    }
    for (i = 0; i < 6; i++) {
        LANES_STORE((uint8_t *) &state[i] + offset, s[0][i]);
        LANES_STORE((uint8_t *) &state[i] + offset + LANES_BYTES, s[1][i]);
    }
}

static AEGIS_ALWAYS_INLINE size_t
aegis256x2_lanes(uint8_t *dst, const uint8_t *src, size_t len, aes_block_t *const state,
                 const enum aegis_bulk_operation operation)
{
    const size_t full = len & ~(size_t) (RATE - 1);
    size_t       pos, n, offset;

    for (pos = 0; pos < full; pos += n) {
        n = full - pos;
        if (n > 1024) {
            n = 1024;
        }
        for (offset = 0; offset < AES_BLOCK_LENGTH; offset += 2 * LANES_BYTES) {
            aegis256x2_lane_blocks(dst == NULL ? NULL : dst + pos + offset, src + pos + offset, n,
                                   state, offset, operation);
        }
    }
    return full;
}

static AEGIS_NOINLINE void
aegis256x2_lanes_absorb(const uint8_t *ad, size_t adlen, aes_block_t *const state)
{
    CRYPTO_ALIGN(ALIGNMENT) uint8_t src[RATE];
    size_t                          i;

    i = aegis256x2_lanes(NULL, ad, adlen, state, AEGIS_BULK_ABSORB);
    if (adlen % RATE) {
        memset(src, 0, RATE);
        memcpy(src, ad + i, adlen % RATE);
        aegis256x2_absorb(src, state);
    }
}

static AEGIS_NOINLINE void
aegis256x2_lanes_init(const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k,
                      aes_block_t *const state)
{
    aegis256x2_init(k, npub, state);
    aegis256x2_lanes_absorb(ad, adlen, state);
}

static int
encrypt_detached_lanes(uint8_t *c, uint8_t *mac, size_t maclen, const uint8_t *m, size_t mlen,
                       const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k)
{
    aegis_blocks                    state;
    CRYPTO_ALIGN(ALIGNMENT) uint8_t src[RATE];
    CRYPTO_ALIGN(ALIGNMENT) uint8_t dst[RATE];
    size_t                          i;

    aegis256x2_lanes_init(ad, adlen, npub, k, state);
    i = aegis256x2_lanes(c, m, mlen, state, AEGIS_BULK_ENCRYPT);
    if (mlen % RATE) {
        memset(src, 0, RATE);
        memcpy(src, m + i, mlen % RATE);
        aegis256x2_enc(dst, src, state);
        memcpy(c + i, dst, mlen % RATE);
    }
    aegis256x2_mac(mac, maclen, adlen, mlen, state);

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

    aegis256x2_lanes_init(ad, adlen, npub, k, state);
    if (m != NULL) {
        i = aegis256x2_lanes(m, c, clen, state, AEGIS_BULK_DECRYPT);
    } else {
        i = aegis256x2_lanes(NULL, c, clen, state, AEGIS_BULK_DECRYPT);
    }
    if (clen % RATE) {
        aegis256x2_declast(m != NULL ? m + i : dst, c + i, clen % RATE, state);
    }
    aegis256x2_mac(computed_mac, maclen, adlen, clen, state);
    ret = maclen == 16 ? aegis_verify_16(computed_mac, mac) : aegis_verify_32(computed_mac, mac);
    if (ret != 0 && m != NULL) {
        memset(m, 0, clen);
    }
    return ret;
}

#else
#    define encrypt_detached_lanes NULL
#    define decrypt_detached_lanes NULL
#endif
