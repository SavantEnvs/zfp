/*
 * decode_bound.h — how many bytes zfp_decompress() can read for a field.
 *
 * The zfp bit stream reader does no bounds checking (stream_read_word just
 * dereferences the next word), so the caller must hand zfp_decompress a buffer
 * covering everything the decoder may read. zfp_stream_maximum_size() bounds
 * what the ENCODER emits; on arbitrary input the variable-precision decoder can
 * read a little more per block: the block header (sign/exponent, at most
 * 1+1+11+6 bits), at most 64 bit planes of 4^d value bits, up to 4^d
 * significance "one" bits and 4^d unary-scan bits overall, a terminating test
 * bit per plane, padded up to minbits. Taking the larger of the two keeps the
 * harnesses from reporting reads past a buffer they sized themselves.
 */
#ifndef MAYHEM_DECODE_BOUND_H
#define MAYHEM_DECODE_BOUND_H
#include <stddef.h>
#include "zfp.h"

static size_t decode_bound_bytes(const zfp_stream *zfp, const zfp_field *field)
{
  size_t maxsize = zfp_stream_maximum_size(zfp, field);
  if (!maxsize)
    return 0;
  unsigned dims = zfp_field_dimensionality(field);
  size_t values = (size_t)1 << (2 * dims);
  size_t per_block = 1 + 1 + 11 + 6 + values * (64 + 2) + 64;
  if (per_block < zfp->minbits)
    per_block = zfp->minbits;
  size_t bits = ZFP_HEADER_MAX_BITS + zfp_field_blocks(field) * per_block;
  size_t bytes = ((bits + 63) / 64) * 8 + 8;
  return bytes > maxsize ? bytes : maxsize;
}
#endif
