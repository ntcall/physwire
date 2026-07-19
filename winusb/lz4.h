/*
 * lz4.h - LZ4 Decompression Header (User Mode)
 */

#ifndef LZ4_H
#define LZ4_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * LZ4_decompress_safe
 * Decompress LZ4 compressed data safely
 * 
 * src: compressed data
 * dst: output buffer
 * compressedSize: size of compressed data
 * dstCapacity: size of output buffer
 * 
 * Returns: number of bytes decompressed, or negative on error
 */
int LZ4_decompress_safe(const char* src, char* dst, int compressedSize, int dstCapacity);

#ifdef __cplusplus
}
#endif

#endif /* LZ4_H */
