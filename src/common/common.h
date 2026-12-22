#ifndef common_H
#define common_H

#include <stddef.h>
#include <stdint.h>

#if defined(__wasm__) && !defined(__wasi__)
static int errno;
#    define memcpy(A, B, C) __builtin_memcpy((A), (B), (C))
#    define memset(A, B, C) __builtin_memset((A), (B), (C))
#    define memcmp(A, B, C) __builtin_memcmp((A), (B), (C))
#else
#    include <errno.h>
#    include <stdlib.h>
#    include <string.h>
#endif

#include "aegis.h"

#define AEGIS_XA_X2_MIN 2048
#define AEGIS_XA_X4_MIN 8192

enum aegis_bulk_operation {
    AEGIS_BULK_ENCRYPT,
    AEGIS_BULK_DECRYPT,
    AEGIS_BULK_ABSORB,
    AEGIS_BULK_STREAM,
    AEGIS_BULK_STREAM_XOR
};

#ifdef __linux__
#    define HAVE_SYS_AUXV_H
#    define HAVE_GETAUXVAL
#endif
#ifdef __ANDROID_API__
#    if __ANDROID_API__ < 18
#        undef HAVE_GETAUXVAL
#        define HAVE_ANDROID_GETCPUFEATURES
#    endif
#endif
#if defined(__i386__) || defined(_M_IX86) || defined(__x86_64__) || defined(_M_AMD64)
#    define HAVE_CPUID
#    define NATIVE_LITTLE_ENDIAN
#    if defined(__clang__) || defined(__GNUC__)
#        define HAVE_AVX_ASM
#    endif
#    define HAVE_AVXINTRIN_H
#    define HAVE_AVX2INTRIN_H
#    define HAVE_AVX512FINTRIN_H
#    define HAVE_TMMINTRIN_H
#    define HAVE_WMMINTRIN_H
#    define HAVE_VAESINTRIN_H
#    ifdef __GNUC__
#        if !__has_include(<vaesintrin.h>)
#            undef HAVE_VAESINTRIN_H
#        endif
#    endif

/* target pragmas don't define these flags on clang-cl (an alternative clang driver for Windows) */
#    if defined(__clang__) && defined(_MSC_BUILD) && defined(_MSC_VER) && \
        (defined(_M_IX86) || defined(_M_AMD64)) && !defined(__SSE3__)
#        undef __SSE3__
#        undef __SSSE3__
#        undef __SSE4_1__
#        undef __AVX__
#        undef __AVX2__
#        undef __AVX512F__
#        undef __AES__
#        undef __VAES__

#        define __SSE3__    1
#        define __SSSE3__   1
#        define __SSE4_1__  1
#        define __AVX__     1
#        define __AVX2__    1
#        define __AVX512F__ 1
#        define __AES__     1
#        define __VAES__    1
#    endif

#endif

#ifdef DISABLE_AVX2
#    undef HAVE_AVXINTRIN_H
#    undef HAVE_AVX2INTRIN_H
#    undef HAVE_AVX512FINTRIN_H
#    undef HAVE_VAESINTRIN_H
#endif
#ifdef DISABLE_AVX512
#    undef HAVE_AVX512FINTRIN_H
#endif

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#    ifndef NATIVE_LITTLE_ENDIAN
#        define NATIVE_LITTLE_ENDIAN
#    endif
#endif

#if defined(__INTEL_COMPILER) || defined(_MSC_VER)
#    define CRYPTO_ALIGN(x) __declspec(align(x))
#else
#    define CRYPTO_ALIGN(x) __attribute__((aligned(x)))
#endif

#if defined(__GNUC__) || defined(__clang__)
#    define AEGIS_ALWAYS_INLINE inline __attribute__((always_inline))
#    define AEGIS_NOINLINE      __attribute__((noinline))
#elif defined(_MSC_VER)
#    define AEGIS_ALWAYS_INLINE __forceinline
#    define AEGIS_NOINLINE      __declspec(noinline)
#endif

/*
 * With ASan, GCC can place a 64-byte stack buffer at an address that isn't 64-byte aligned, and still use aligned AVX-512 moves on it, which crash.
 * Hiding the address from GCC makes it use unaligned moves.
 */
#if defined(__SANITIZE_ADDRESS__) && defined(__GNUC__) && !defined(__clang__)
#    define AEGIS_ASAN_UNALIGNED(P)       \
        __extension__({                   \
            __typeof__((P) + 0) p_ = (P); \
            __asm__("" : "+r"(p_));       \
            p_;                           \
        })
#else
#    define AEGIS_ASAN_UNALIGNED(P) (P)
#endif

/* GCC reuses one zeroed register and copies it before every AESE, which is slow. This gives each AESE a fresh zero instead. */
#if defined(__aarch64__) && defined(__GNUC__) && !defined(__clang__)
#    define AEGIS_NEON_ZERO()                                   \
        __extension__({                                         \
            uint8x16_t z_;                                      \
            __asm__ __volatile__("movi %0.16b, #0" : "=w"(z_)); \
            z_;                                                 \
        })
#else
#    define AEGIS_NEON_ZERO() vmovq_n_u8(0)
#endif

/* GCC 8 only has the 16-bit forms of EOR3 and BCAX. They are bitwise, so the lane size doesn't matter. */
#if defined(__aarch64__) && defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 9
#    define veor3q_u8(A, B, C) \
        vreinterpretq_u8_u16(  \
            veor3q_u16(vreinterpretq_u16_u8(A), vreinterpretq_u16_u8(B), vreinterpretq_u16_u8(C)))
#    define vbcaxq_u8(A, B, C) \
        vreinterpretq_u8_u16(  \
            vbcaxq_u16(vreinterpretq_u16_u8(A), vreinterpretq_u16_u8(B), vreinterpretq_u16_u8(C)))
#endif

#if defined(__has_attribute)
#    if __has_attribute(code_align)
#        define CRYPTO_ALIGN_LOOP(x) __attribute__((code_align(x)))
#    endif
#endif
#ifndef CRYPTO_ALIGN_LOOP
#    define CRYPTO_ALIGN_LOOP(x)
#endif

static inline void
aegis_memzero(void *buf, size_t len)
{
#if defined(__GNUC__) || defined(__clang__)
    memset(buf, 0, len);
    __asm__ __volatile__("" : : "r"(buf) : "memory");
#else
    volatile unsigned char * volatile p = (volatile unsigned char * volatile) buf;
    size_t                  i;

    for (i = 0; i < len; i++) {
        p[i] = 0;
    }
#endif
}

#define LOAD32_LE(SRC) load32_le(SRC)
static inline uint32_t
load32_le(const uint8_t src[4])
{
#ifdef NATIVE_LITTLE_ENDIAN
    uint32_t w;
    memcpy(&w, src, sizeof w);
    return w;
#else
    uint32_t w = (uint32_t) src[0];
    w |= (uint32_t) src[1] << 8;
    w |= (uint32_t) src[2] << 16;
    w |= (uint32_t) src[3] << 24;
    return w;
#endif
}

#define STORE32_LE(DST, W) store32_le((DST), (W))
static inline void
store32_le(uint8_t dst[4], uint32_t w)
{
#ifdef NATIVE_LITTLE_ENDIAN
    memcpy(dst, &w, sizeof w);
#else
    dst[0] = (uint8_t) w;
    w >>= 8;
    dst[1] = (uint8_t) w;
    w >>= 8;
    dst[2] = (uint8_t) w;
    w >>= 8;
    dst[3] = (uint8_t) w;
#endif
}

#define ROTL32(X, B) rotl32((X), (B))
static inline uint32_t
rotl32(const uint32_t x, const int b)
{
    return (x << b) | (x >> (32 - b));
}

#define COMPILER_ASSERT(X) (void) sizeof(char[(X) ? 1 : -1])

static inline int
aegis_tag_compare(const uint8_t *x, const uint8_t *y, const size_t n)
{
#if defined(__GNUC__) || defined(__clang__)
    uint64_t acc64 = 0U;
    uint64_t x64, y64;
    uint16_t acc;
    size_t   i;

    for (i = 0; i < n; i += 8) {
        memcpy(&x64, x + i, sizeof x64);
        memcpy(&y64, y + i, sizeof y64);
        acc64 |= x64 ^ y64;
    }
    acc64 |= acc64 >> 32;
    acc64 |= acc64 >> 16;
    acc64 |= acc64 >> 8;
    acc = (uint16_t) (acc64 & 0xff);
    __asm__("" : "+r"(acc) :);
    acc--;
    acc >>= 15;

    return (int) acc - 1;
#else
    return n == 16 ? aegis_verify_16(x, y) : aegis_verify_32(x, y);
#endif
}

#ifndef ERANGE
#    define ERANGE 34
#endif
#ifndef EINVAL
#    define EINVAL 22
#endif

#endif
