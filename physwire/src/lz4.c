#include "main.h"
#include <intrin.h>

static BOOLEAN LZ4UseBsf(void) { return TRUE; }

static ULONG64 LZ4ByteOff(ULONG64 diff)
{
    ULONG64 idx;
    if (LZ4UseBsf())
        _BitScanForward64(&idx, diff);
    else
        _BitScanReverse64(&idx, diff);
    return (ULONG)(idx) >> 3;
}

static ULONG64 Lz4ReadQ(ULONG64 p)
{
    ULONG64 v;
    RtlCopyMemory(&v, (PVOID)(ULONG_PTR)p, 8);
    return v;
}

static ULONG Lz4ReadD(ULONG64 p)
{
    ULONG v;
    RtlCopyMemory(&v, (PVOID)(ULONG_PTR)p, 4);
    return v;
}

static USHORT Lz4ReadW(ULONG64 p)
{
    USHORT v;
    RtlCopyMemory(&v, (PVOID)(ULONG_PTR)p, 2);
    return v;
}

static ULONG64 LZ4HashIdx(ULONG64 val, ULONG mode)
{
    UCHAR bits = (mode == 3) ? 13 : 12;
    return (0xB185EBCA87000000ULL * val) >> (64 - bits);
}

static ULONG64 LZ4MulHash(ULONG val, ULONG mode)
{
    ULONG h = (ULONG)((-1640531535) * (int)val);
    return (mode == 3) ? (h >> 19) : (h >> 20);
}

static ULONG LZ4Hash(ULONG64 p, ULONG mode)
{
    if (mode == 3) {
        ULONG d = Lz4ReadD(p);
        return (ULONG)LZ4MulHash(d, 3);
    }
    return (ULONG)LZ4HashIdx(Lz4ReadQ(p), mode);
}

static ULONG64 LZ4HashGet(ULONG idx, ULONG64 table, ULONG mode, ULONG64 base)
{
    if (mode == 1) return *(ULONG64*)(table + 8ULL * idx);
    if (mode == 2) return (ULONG64)(*(ULONG*)(table + 4ULL * idx)) + base;
    return (ULONG64)(*(USHORT*)(table + 2ULL * idx)) + base;
}

static void LZ4HashPut(ULONG64 pos, ULONG idx, ULONG64 table, ULONG mode, ULONG64 base)
{
    if      (mode == 1) *(ULONG64*)(table + 8ULL * idx) = pos;
    else if (mode == 2) *(ULONG*)(table + 4ULL * idx)   = (ULONG)(pos - base);
    else                *(USHORT*)(table + 2ULL * idx)   = (USHORT)(pos - base);
}

static void LZ4HashInsert(ULONG64 p, ULONG64 table, ULONG mode, ULONG64 base)
{
    ULONG idx = LZ4Hash(p, mode);
    LZ4HashPut(p, idx, table, mode, base);
}

static ULONG64 LZ4HashLookup(ULONG64 p, ULONG64 table, ULONG mode, ULONG64 base)
{
    ULONG idx = LZ4Hash(p, mode);
    return LZ4HashGet(idx, table, mode, base);
}

static void Lz4WriteW(UCHAR* dst, USHORT val)
{
    RtlCopyMemory(dst, &val, 2);
}

static void Lz4WriteD(ULONG64 p, INT val)
{
    RtlCopyMemory((PVOID)(ULONG_PTR)p, &val, 4);
}

static ULONG64 Lz4CopyRun(ULONG64 dst, ULONG64 src, ULONG64 end)
{
    ULONG64 v;
    do {
        RtlCopyMemory(&v, (PVOID)(ULONG_PTR)src, 8);
        RtlCopyMemory((PVOID)(ULONG_PTR)dst, &v, 8);
        dst += 8; src += 8;
    } while (dst < end);
    return dst;
}

ULONG LZ4MaxOutputSize(ULONG srcLen)
{
    if (srcLen > 0x7E000000U) return 0;
    return srcLen + srcLen / 255 + 16;
}

static ULONG64 LZ4CountMatch(ULONG64 a, ULONG64 b, ULONG64 limit)
{
    ULONG64 startA = a;
    ULONG64 qa, qb, diff;
    ULONG   da, db;
    USHORT  wa, wb;

    if (a < limit - 7) {
        RtlCopyMemory(&qb, (PVOID)(ULONG_PTR)b, 8);
        RtlCopyMemory(&qa, (PVOID)(ULONG_PTR)a, 8);
        diff = qa ^ qb;
        if (!diff) { a += 8; b += 8; goto scan_loop; }
        return LZ4ByteOff(diff);
    }

scan_loop:
    while (a < limit - 7) {
        RtlCopyMemory(&qb, (PVOID)(ULONG_PTR)b, 8);
        RtlCopyMemory(&qa, (PVOID)(ULONG_PTR)a, 8);
        diff = qa ^ qb;
        if (diff) return (ULONG64)((ULONG)LZ4ByteOff(diff)) + a - startA;
        a += 8; b += 8;
    }
    if (a < limit - 3) {
        RtlCopyMemory(&db, (PVOID)(ULONG_PTR)b, 4);
        RtlCopyMemory(&da, (PVOID)(ULONG_PTR)a, 4);
        if (da == db) { a += 4; b += 4; }
    }
    if (a < limit - 1) {
        RtlCopyMemory(&wb, (PVOID)(ULONG_PTR)b, 2);
        RtlCopyMemory(&wa, (PVOID)(ULONG_PTR)a, 2);
        if (wa == wb) { a += 2; b += 2; }
    }
    if (a < limit && *(UCHAR*)(ULONG_PTR)b == *(UCHAR*)(ULONG_PTR)a) ++a;
    return a - startA;
}

static ULONG64 LZ4CompressCore(
    ULONG64 hashTable, ULONG64 src, UCHAR* dst,
    ULONG srcLen, ULONG dstLen, INT bounded, ULONG mode, ULONG accel)
{
    ULONG64  srcEnd      = src + srcLen;
    ULONG64  matchLimit  = srcEnd - 11;
    ULONG64  curPos      = src;
    ULONG64  anchor      = src;
    UCHAR*    op          = dst;
    UCHAR*    opLimit     = dst + dstLen;
    ULONG    curHash;
    ULONG64  nextPos;
    INT      step;
    INT      stepInc;
    ULONG    savedHash;
    ULONG64  savedPos;
    ULONG64  match;
    ULONG64  mWalk, sWalk;
    ULONG    litLen;
    UCHAR*    tokenPos;
    ULONG64  remLit;
    ULONG64  opEnd;
    ULONG    matchLen;
    ULONG    remM;
    UCHAR*    tail;
    ULONG64  r2;
    INT      rem;

    if (srcLen > 2113929216U) return 0;
    if (dstLen < 1)           return 0;
    if (mode == 3 && srcLen >= 65547U) return 0;

    if (srcLen >= 13) {
        LZ4HashInsert(curPos, hashTable, mode, src);
        curHash  = LZ4Hash(curPos + 1, mode);
        nextPos  = curPos + 1;
        step     = 1;
        stepInc  = (INT)(accel << 6);

        while (1) {
            savedHash = curHash;
            savedPos  = nextPos;
            nextPos  += (ULONG64)step;
            step      = stepInc++ >> 6;

            if (nextPos > matchLimit) break;

            match    = LZ4HashGet(curHash, hashTable, mode, src);
            curHash  = LZ4Hash(nextPos, mode);
            LZ4HashPut(savedPos, savedHash, hashTable, mode, src);

            if (match + 0xFFFF >= savedPos) {
                if (Lz4ReadD(match) == (ULONG)Lz4ReadD(savedPos)) {
                    mWalk = match;
                    sWalk = savedPos;
                    while (mWalk > src && sWalk > anchor &&
                           *(UCHAR*)(ULONG_PTR)(sWalk-1) == *(UCHAR*)(ULONG_PTR)(mWalk-1)) {
                        --mWalk; --sWalk;
                    }

                    litLen   = (ULONG)(sWalk - anchor);
                    tokenPos = op++;

                    if (bounded &&
                        (ULONG64)(op + litLen + 8 + litLen/255) > (ULONG64)opLimit)
                        return 0;

                    if (litLen < 15) {
                        *tokenPos = (UCHAR)(16 * litLen);
                    } else {
                        rem = (INT)(litLen - 15);
                        *tokenPos = 0xF0;
                        while (rem >= 255) { *op++ = 0xFF; rem -= 255; }
                        *op++ = (UCHAR)rem;
                    }

                    opEnd = (ULONG64)(op + litLen);
                    Lz4CopyRun((ULONG64)(ULONG_PTR)op, anchor, opEnd);
                    op = (UCHAR*)(ULONG_PTR)opEnd;

                    while (1) {
                        Lz4WriteW(op, (USHORT)(sWalk - mWalk));
                        op += 2;

                        matchLen = (ULONG)LZ4CountMatch(
                            sWalk + 4, mWalk + 4, srcEnd - 5);
                        sWalk += (ULONG64)matchLen + 4;

                        if (bounded &&
                            (ULONG64)(op + (matchLen+240)/255 + 6) > (ULONG64)opLimit)
                            return 0;

                        if (matchLen < 15) {
                            *tokenPos += (UCHAR)matchLen;
                        } else {
                            *tokenPos += 15;
                            remM = matchLen - 15;
                            Lz4WriteD((ULONG64)(ULONG_PTR)op, -1);
                            while (remM >= 0x3FC) {
                                op += 4;
                                Lz4WriteD((ULONG64)(ULONG_PTR)op, -1);
                                remM -= 1020;
                            }
                            tail  = op + remM / 255;
                            *tail = (UCHAR)(remM % 255);
                            op    = tail + 1;
                        }

                        anchor = sWalk;
                        if (sWalk >= matchLimit) goto lz4_finalize;

                        LZ4HashInsert(sWalk - 2, hashTable, mode, src);
                        match = LZ4HashLookup(sWalk, hashTable, mode, src);
                        LZ4HashInsert(sWalk, hashTable, mode, src);

                        if (match + 0xFFFF < sWalk) break;
                        if (Lz4ReadD(match) != (ULONG)Lz4ReadD(sWalk)) break;

                        tokenPos  = op++;
                        *tokenPos = 0;
                        mWalk     = match;
                    }

                    nextPos = sWalk + 1;
                    curHash = LZ4Hash(nextPos, mode);
                    continue;
                }
            }
        }
    }

lz4_finalize:
    remLit = srcEnd - anchor;
    if (bounded &&
        (ULONG64)(op + 1 + remLit + (remLit+240)/255) > (ULONG64)opLimit)
        return 0;

    if (remLit < 15) {
        *op++ = (UCHAR)(16 * remLit);
    } else {
        r2    = remLit - 15;
        *op++ = 0xF0;
        while (r2 >= 255) { *op++ = 0xFF; r2 -= 255; }
        *op++ = (UCHAR)r2;
    }
    RtlCopyMemory(op, (PVOID)(ULONG_PTR)anchor, (SIZE_T)remLit);
    op += remLit;
    return (ULONG64)(op - dst);
}

ULONG64 LZ4Compress(ULONG64 src, UCHAR* dst,
                     ULONG srcLen, ULONG dstLen, ULONG accel)
{
    ULONG64 result;
    UCHAR*   table = (UCHAR*)ExAllocatePoolWithTag(
                        NonPagedPool, (SIZE_T)0x4010, TAG_GENERIC);
    ULONG   mode;

    if (!table) return 0;
    RtlZeroMemory(table, 0x4010);
    mode   = (srcLen >= 65547U) ? 2 : 3;
    result = LZ4CompressCore((ULONG64)(ULONG_PTR)table, src, dst,
                              srcLen, dstLen, 1, mode, accel);
    ExFreePoolWithTag(table, TAG_GENERIC);
    return result;
}


