#include "main.h"
#include <intrin.h>

static PVOID Km5Memset(PVOID dst, ULONG64 len)
{
    RtlZeroMemory(dst, (SIZE_T)len);
    return dst;
}

UCHAR* Km5ClearByte(UCHAR* p)
{
    if (p) *p = 0;
    return p;
}

static ULONG64 CipherBlock(UCHAR* key, ULONG keyLen, ULONG64 counter, ULONG alg)
{
    ULONG64 v  = counter;
    ULONG64 t, t2, r;
    ULONG64 mix;
    ULONG   i;

    switch (alg) {
    case 1:
        for (i = 0; i < keyLen && i < 9; i++)
            v ^= (ULONG64)key[i] << (9 * i);
        t  = (v >> (key[9] + 10)) ^ v;
        t2 = (((t << key[10]) ^ t) >> (key[11] + 10)) ^ (t << key[10]) ^ t;
        r  = _rotl64(t2, key[12] + 20);
        v  = ((counter ^ r) >> (key[13] + 10)) ^ counter ^ r;
        break;
    case 2:
        for (i = 0; i < keyLen && i < 10; i++)
            v ^= (ULONG64)key[i] << (10 * i);
        t  = (v << (key[10] + 10)) ^ v;
        t2 = (((t >> key[11]) ^ t) << (key[12] + 10)) ^ (t >> key[11]) ^ t;
        r  = _rotl64(t2, key[13] + 20);
        v  = ((counter ^ r) << (key[14] + 10)) ^ counter ^ r;
        break;
    case 3:
        for (i = 0; i < keyLen && i < 11; i++)
            v ^= (ULONG64)key[i] << (11 * (12 - i));
        t  = (v >> (key[11] + 5)) ^ v;
        t2 = (t << (key[12] + 5)) ^ t;
        r  = _rotl64((t2 >> (key[13] + 5)) ^ t2, key[14] + 15);
        v  = ((counter ^ r) << (key[15] + 5)) ^ counter ^ r;
        break;
    case 4:
        mix = 0;
        for (i = 0; i < keyLen && i < 8; i++)
            mix ^= (ULONG64)key[i] << ((7 * i) % 64);
        r  = _rotl64(mix ^ counter, key[12] + 7);
        t  = ((counter ^ r) >> (key[13] + 12)) ^ counter ^ r;
        t2 = (t << (key[14] + 8)) ^ t;
        v  = (t2 >> (key[15] + 12)) ^ t2;
        break;
    case 5:
        for (i = 0; i < keyLen && i < 4; i++)
            v ^= (ULONG64)key[i] << (16 * i + 8);
        r  = _rotl64(v, key[13] + 10);
        t  = ((counter ^ r) << (key[14] + 5)) ^ counter ^ r;
        t2 = (t >> (key[15] + 15)) ^ t;
        v  = _rotr64((t2 << (key[16] + 5)) ^ t2, key[17] + 15);
        break;
    default:
        break;
    }
    return v;
}

static void XorBlock(ULONG64 dst, ULONG64 len, ULONG64 keyBase,
                      ULONG keyLen, ULONG64* counter, ULONG alg)
{
    ULONG64 i    = 0;
    ULONG64 ctr;
    ULONG64 ks;
    ULONG64 rem;
    ULONG64 j;
    UCHAR*   kp   = (UCHAR*)keyBase;

    if (!dst || !keyBase || !keyLen || !counter) return;
    ctr = *counter;

    for (; i + 8 <= len; i += 8) {
        ks = CipherBlock(kp, keyLen, ctr++, alg);
        *(ULONG64*)(dst + i) ^= ks;
    }
    if (i < len) {
        ks  = CipherBlock(kp, keyLen, ctr++, alg);
        rem = len - i;
        for (j = 0; j < rem; j++)
            ((UCHAR*)(dst + i))[j] ^= ((UCHAR*)&ks)[j];
    }
    *counter = ctr;
}

NTSTATUS CipherKeyValidate(ULONG64 ctx)
{
    UCHAR* p;
    ULONG alg;
    ULONG klen;

    if (!ctx) return STATUS_INVALID_PARAMETER;
    p = (UCHAR*)ctx;
    if (!p[0]) return STATUS_SUCCESS;
    alg = *(ULONG*)(p + 4);
    if (alg < 1 || alg > 5) return STATUS_INVALID_PARAMETER;
    klen = *(ULONG*)(p + 40);
    if (klen && klen <= 0x20) return STATUS_SUCCESS;
    return STATUS_INVALID_PARAMETER;
}

void CipherKeyReset(ULONG64 ctx)
{
    UCHAR* p;
    if (!ctx) return;
    p = (UCHAR*)ctx;
    RtlZeroMemory(p + 8,  0x20);
    RtlZeroMemory(p + 56, 0x103);
    RtlZeroMemory(p + 315, 0x103);
    p[0] = 0;
    *(ULONG*)(p + 4)  = 0;
    *(ULONG*)(p + 40) = 0;
    *(ULONG64*)(p + 48) = 0;
}

void CipherKeyActivate(ULONG64 ctx)
{
    UCHAR* p;
    if (!ctx) return;
    p = (UCHAR*)ctx;
    if (*(ULONG*)(p + 4) && *(ULONG*)(p + 40))
        p[0] = 1;
}

BOOLEAN CipherKeyActive(ULONG64 ctx)
{
    UCHAR* p;
    if (!ctx) return FALSE;
    p = (UCHAR*)ctx;
    return (BOOLEAN)(p[0] && *(ULONG*)(p + 4));
}

NTSTATUS CipherKeySet(ULONG64 ctx, UCHAR* keyData, ULONG keyLen, ULONG alg)
{
    UCHAR* p;
    KLOCK_QUEUE_HANDLE lh;

    if (!ctx) return STATUS_INVALID_PARAMETER;
    if (alg && (!keyData || !keyLen)) return STATUS_INVALID_PARAMETER;
    if (keyLen > 0x20) return STATUS_INVALID_PARAMETER;

    p = (UCHAR*)ctx;
    KeAcquireInStackQueuedSpinLock((PKSPIN_LOCK)(ctx + 576), &lh);
    RtlZeroMemory(p + 8, 32);
    *(ULONG*)(p + 4) = alg;
    if (alg) {
        RtlCopyMemory(p + 8, keyData, keyLen);
        *(ULONG*)(p + 40)   = keyLen;
        *(ULONG64*)(p + 48) = 0;
        p[0] = 1;
    } else {
        *(ULONG*)(p + 40) = 0;
        p[0] = 0;
    }
    KeReleaseInStackQueuedSpinLock(&lh);
    return STATUS_SUCCESS;
}

void CipherKeyApply(ULONG64 ctx, ULONG64 dst, ULONG64 len)
{
    UCHAR* p;
    if (!ctx || !len) return;
    p = (UCHAR*)ctx;
    if (!p[0] || !*(ULONG*)(p + 4) || !*(ULONG*)(p + 40)) return;
    XorBlock(dst, len, ctx + 8, *(ULONG*)(p + 40),
             (ULONG64*)(p + 48), *(ULONG*)(p + 4));
}


