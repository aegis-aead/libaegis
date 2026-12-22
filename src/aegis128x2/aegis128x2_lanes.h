#if defined(__x86_64__) || defined(_M_AMD64)

static AEGIS_ALWAYS_INLINE void
aegis128x2_lane_blocks(uint8_t *dst, const uint8_t *src, size_t len, aes_block_t *const state,
                       size_t lane, const enum aegis_bulk_operation operation)
{
    LANES_T s[8];
    LANES_T msg0, msg1, z0, z1, tmp;
    size_t  i;

    for (i = 0; i < 8; i++) {
        s[i] = LANES_LOAD((const uint8_t *) &state[i] + LANES_BYTES * lane);
    }
    for (i = 0; i < len; i += RATE) {
        msg0 = LANES_LOAD(src + i);
        msg1 = LANES_LOAD(src + i + AES_BLOCK_LENGTH);
        if (operation != AEGIS_BULK_ABSORB) {
            z0 = LANES_XOR(LANES_XOR(msg0, s[6]), s[1]);
            z1 = LANES_XOR(LANES_XOR(msg1, s[5]), s[2]);
            z0 = LANES_XOR(z0, LANES_AND(s[2], s[3]));
            z1 = LANES_XOR(z1, LANES_AND(s[6], s[7]));
            if (operation == AEGIS_BULK_ENCRYPT || dst != NULL) {
                LANES_STORE(dst + i, z0);
                LANES_STORE(dst + i + AES_BLOCK_LENGTH, z1);
            }
            if (operation == AEGIS_BULK_DECRYPT) {
                msg0 = z0;
                msg1 = z1;
            }
        }
        tmp  = s[7];
        s[7] = LANES_ENC(s[6], s[7]);
        s[6] = LANES_ENC(s[5], s[6]);
        s[5] = LANES_ENC(s[4], s[5]);
        s[4] = LANES_ENC(s[3], s[4]);
        s[3] = LANES_ENC(s[2], s[3]);
        s[2] = LANES_ENC(s[1], s[2]);
        s[1] = LANES_ENC(s[0], s[1]);
        s[0] = LANES_XOR(LANES_ENC(tmp, s[0]), msg0);
        s[4] = LANES_XOR(s[4], msg1);
    }
    for (i = 0; i < 8; i++) {
        LANES_STORE((uint8_t *) &state[i] + LANES_BYTES * lane, s[i]);
    }
}

static AEGIS_ALWAYS_INLINE size_t
aegis128x2_lanes(uint8_t *dst, const uint8_t *src, size_t len, aes_block_t *const state,
                 const enum aegis_bulk_operation operation)
{
    const size_t full = len & ~(size_t) (RATE - 1);
    size_t       pos, n, lane;

    for (pos = 0; pos < full; pos += n) {
        n = full - pos;
        if (n > 1024) {
            n = 1024;
        }
        for (lane = 0; lane < AES_BLOCK_LENGTH / LANES_BYTES; lane++) {
            aegis128x2_lane_blocks(dst == NULL ? NULL : dst + pos + LANES_BYTES * lane,
                                   src + pos + LANES_BYTES * lane, n, state, lane, operation);
        }
    }
    return full;
}

static AEGIS_NOINLINE void
aegis128x2_lanes_absorb(const uint8_t *ad, size_t adlen, aes_block_t *const state)
{
    CRYPTO_ALIGN(ALIGNMENT) uint8_t src[RATE];
    size_t                          i;

    i = aegis128x2_lanes(NULL, ad, adlen, state, AEGIS_BULK_ABSORB);
    if (adlen % RATE) {
        memset(src, 0, RATE);
        memcpy(src, ad + i, adlen % RATE);
        aegis128x2_absorb(src, state);
    }
}

static AEGIS_NOINLINE void
aegis128x2_lanes_init(const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k,
                      aes_block_t *const state)
{
    aegis128x2_init(k, npub, state);
    aegis128x2_lanes_absorb(ad, adlen, state);
}

static int
encrypt_detached_lanes(uint8_t *c, uint8_t *mac, size_t maclen, const uint8_t *m, size_t mlen,
                       const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k)
{
    aegis_blocks                    state;
    CRYPTO_ALIGN(ALIGNMENT) uint8_t src[RATE];
    CRYPTO_ALIGN(ALIGNMENT) uint8_t dst[RATE];
    size_t                          i;

    aegis128x2_lanes_init(ad, adlen, npub, k, state);
    i = aegis128x2_lanes(c, m, mlen, state, AEGIS_BULK_ENCRYPT);
    if (mlen % RATE) {
        memset(src, 0, RATE);
        memcpy(src, m + i, mlen % RATE);
        aegis128x2_enc(dst, src, state);
        memcpy(c + i, dst, mlen % RATE);
    }
    aegis128x2_mac(mac, maclen, adlen, mlen, state);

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

    aegis128x2_lanes_init(ad, adlen, npub, k, state);
    if (m != NULL) {
        i = aegis128x2_lanes(m, c, clen, state, AEGIS_BULK_DECRYPT);
    } else {
        i = aegis128x2_lanes(NULL, c, clen, state, AEGIS_BULK_DECRYPT);
    }
    if (clen % RATE) {
        aegis128x2_declast(m != NULL ? m + i : dst, c + i, clen % RATE, state);
    }
    aegis128x2_mac(computed_mac, maclen, adlen, clen, state);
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
