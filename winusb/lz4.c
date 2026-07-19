/*
 * lz4.c - LZ4 Decompression Implementation (User Mode)
 * Minimal implementation for decompression only
 */

#include <string.h>

//=============================================================================
// LZ4 Constants
//=============================================================================

#define MINMATCH            4
#define WILDCOPYLENGTH      8
#define LASTLITERALS        5
#define MFLIMIT             12
#define ML_BITS             4
#define ML_MASK             ((1U << ML_BITS) - 1)
#define RUN_BITS            (8 - ML_BITS)
#define RUN_MASK            ((1U << RUN_BITS) - 1)

//=============================================================================
// Helper Macros
//=============================================================================

#define LZ4_READ_LITTLEENDIAN_16(p)  (*(const unsigned short*)(p))

static void LZ4_wildCopy8(void* dstPtr, const void* srcPtr, void* dstEnd) {
    unsigned char* d = (unsigned char*)dstPtr;
    const unsigned char* s = (const unsigned char*)srcPtr;
    unsigned char* e = (unsigned char*)dstEnd;
    do {
        memcpy(d, s, 8);
        d += 8;
        s += 8;
    } while (d < e);
}

//=============================================================================
// LZ4_decompress_safe
//=============================================================================

int LZ4_decompress_safe(const char* src, char* dst, int compressedSize, int dstCapacity) {
    const unsigned char* ip = (const unsigned char*)src;
    const unsigned char* const iend = ip + compressedSize;

    unsigned char* op = (unsigned char*)dst;
    unsigned char* const oend = op + dstCapacity;
    unsigned char* cpy;

    const unsigned char* const shortiend = iend - 14;
    const unsigned char* const shortoend = oend - 14;

    if (compressedSize <= 0 || dstCapacity <= 0) {
        return -1;
    }

    while (1) {
        size_t length;
        const unsigned char* match;
        size_t offset;

        // Get literal length
        unsigned int const token = *ip++;
        length = token >> ML_BITS;

        // Literal copy
        if (length == RUN_MASK) {
            unsigned int s;
            do {
                s = *ip++;
                length += s;
            } while (s == 255 && ip < iend);
            if ((size_t)(op + length) > (size_t)oend || ip + length > iend) {
                goto _output_error;
            }
        }

        cpy = op + length;
        if ((cpy > shortoend) || (ip + length > shortiend)) {
            if (cpy > oend || ip + length > iend) {
                goto _output_error;
            }
            memcpy(op, ip, length);
            ip += length;
            op += length;
            if (ip >= iend) {
                break;
            }
        } else {
            LZ4_wildCopy8(op, ip, cpy);
            ip += length;
            op = cpy;
        }

        // Get offset
        offset = LZ4_READ_LITTLEENDIAN_16(ip);
        ip += 2;
        match = op - offset;

        if (match < (unsigned char*)dst) {
            goto _output_error;
        }

        // Get match length
        length = token & ML_MASK;
        if (length == ML_MASK) {
            unsigned int s;
            do {
                s = *ip++;
                length += s;
            } while (s == 255 && ip < iend);
            if ((size_t)(op + length + MINMATCH) > (size_t)oend) {
                goto _output_error;
            }
        }

        length += MINMATCH;

        // Copy match
        cpy = op + length;
        if (offset < 8) {
            // Overlapping match
            op[0] = match[0];
            op[1] = match[1];
            op[2] = match[2];
            op[3] = match[3];
            match += 4 - (int)(offset & 3);
            op += 4;
            
            while (op < cpy) {
                *op++ = *match++;
            }
        } else {
            // Non-overlapping
            if (cpy > shortoend) {
                memcpy(op, match, length);
                op = cpy;
            } else {
                LZ4_wildCopy8(op, match, cpy);
                op = cpy;
            }
        }
    }

    return (int)(op - (unsigned char*)dst);

_output_error:
    return -1;
}
