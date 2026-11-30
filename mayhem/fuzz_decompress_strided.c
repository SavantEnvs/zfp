/*
 * fuzz_decompress_strided — headerless zfp_decompress with caller-supplied
 * (expert) parameters into a strided, possibly negatively-strided field: the
 * decode_strided / partial-block paths in src/template/decompress.c that a
 * contiguous header+decompress never takes.
 *
 * Layout: byte 0 scalar type, byte 1 dimensionality, bytes 2..5 extents
 * (1..12), bytes 6..9 signed strides, byte 10 mode selector, bytes 11..18
 * either a 64-bit zfp_stream_set_mode() word or minbits/maxbits/maxprec/minexp
 * for zfp_stream_set_params(); the rest is the compressed stream.
 *
 * Preconditions from the library's contract (zfp.h): invalid parameters make
 * zfp_stream_set_mode/set_params fail, and such inputs are rejected; the output
 * array must cover every element addressed through the strides (allocated here
 * from the min/max strided offsets), and the bit stream buffer must hold
 * everything the decoder reads; the reader has no bounds check, so the input
 * is zero-padded to the decoder's worst-case read (decode_bound.h).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "zfp.h"
#include "decode_bound.h"

#define PARAM_BYTES 19

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < PARAM_BYTES)
    return -1;

  static const zfp_type types[4] = { zfp_type_int32, zfp_type_int64, zfp_type_float, zfp_type_double };
  zfp_type type = types[data[0] & 3];
  unsigned dims = 1 + (data[1] & 3);
  size_t n[4];
  ptrdiff_t s[4];
  for (unsigned i = 0; i < 4; i++) {
    n[i] = i < dims ? 1 + data[2 + i] % 12 : 1;
    s[i] = i < dims ? (ptrdiff_t)(int8_t)data[6 + i] : 0;
  }

  zfp_field *field = zfp_field_alloc();
  zfp_field_set_type(field, type);
  switch (dims) {
    case 1: zfp_field_set_size_1d(field, n[0]);
            zfp_field_set_stride_1d(field, s[0]); break;
    case 2: zfp_field_set_size_2d(field, n[0], n[1]);
            zfp_field_set_stride_2d(field, s[0], s[1]); break;
    case 3: zfp_field_set_size_3d(field, n[0], n[1], n[2]);
            zfp_field_set_stride_3d(field, s[0], s[1], s[2]); break;
    default: zfp_field_set_size_4d(field, n[0], n[1], n[2], n[3]);
             zfp_field_set_stride_4d(field, s[0], s[1], s[2], s[3]); break;
  }

  /* extent of the strided offsets (a zero stride means zfp's per-dim default) */
  ptrdiff_t es[4] = { 0, 0, 0, 0 }, lo = 0, hi = 0;
  zfp_field_stride(field, es);
  for (unsigned i = 0; i < dims; i++) {
    ptrdiff_t span = (ptrdiff_t)(n[i] - 1) * es[i];
    if (span < 0) lo += span; else hi += span;
  }

  zfp_stream *zfp = zfp_stream_open(NULL);
  const uint8_t *p = data + 11;
  uint64_t word = 0;
  for (int i = 7; i >= 0; i--)
    word = (word << 8) | p[i];
  int ok;
  if (data[10] & 1) {
    ok = zfp_stream_set_mode(zfp, word) != zfp_mode_null;
  } else {
    unsigned minbits = (unsigned)(word & 0xffff);
    unsigned maxbits = (unsigned)((word >> 16) & 0xffff);
    unsigned maxprec = (unsigned)((word >> 32) & 0x7f);
    int minexp = (int)(int16_t)(word >> 48);
    ok = zfp_stream_set_params(zfp, minbits, maxbits, maxprec, minexp);
  }
  if (data[10] & 2)
    zfp_stream_set_reversible(zfp);

  size_t maxsize = ok ? decode_bound_bytes(zfp, field) : 0;
  if (!maxsize) {
    zfp_stream_close(zfp);
    zfp_field_free(field);
    return -1;
  }

  const uint8_t *z = data + PARAM_BYTES;
  size_t zlen = size - PARAM_BYTES;
  size_t cap = ((maxsize > zlen ? maxsize : zlen) + 15) & ~(size_t)7;
  void *buffer = calloc(1, cap);
  memcpy(buffer, z, zlen);
  bitstream *stream = stream_open(buffer, cap);
  zfp_stream_set_bit_stream(zfp, stream);
  zfp_stream_rewind(zfp);

  size_t elem = zfp_type_size(type);
  size_t count = (size_t)(hi - lo + 1);
  unsigned char *out = calloc(count, elem);
  zfp_field_set_pointer(field, out - lo * (ptrdiff_t)elem);

  zfp_decompress(zfp, field);

  free(out);
  stream_close(stream);
  zfp_stream_close(zfp);
  zfp_field_free(field);
  free(buffer);
  return 0;
}
