/*
 * fuzz_roundtrip — raw numeric arrays through zfp_compress (with a full header)
 * and back through zfp_read_header + zfp_decompress. The array bytes come
 * straight from the input, so subnormals, NaNs and infinities reach the
 * float/double encoder's exponent/quantization code.
 *
 * Layout: byte 0 scalar type, byte 1 dimensionality, bytes 2..5 extents
 * (1..16 each), byte 6 mode, bytes 7..14 mode parameters, rest = array data
 * (zero-filled if short).
 *
 * Lossy modes get only what zfp documents they accept: finite floats, and
 * 31/63-bit integers (see below); reversible mode takes any bit pattern.
 *
 * Oracles: the compressed size never exceeds zfp_stream_maximum_size(); the
 * header written by zfp_write_header reads back to the same field/mode; and in
 * reversible (lossless) mode the decompressed array equals the input bit for bit.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "zfp.h"

#define PARAM_BYTES 15

static uint32_t get_u32(const uint8_t *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < PARAM_BYTES)
    return -1;

  static const zfp_type types[4] = { zfp_type_int32, zfp_type_int64, zfp_type_float, zfp_type_double };
  zfp_type type = types[data[0] & 3];
  unsigned dims = 1 + (data[1] & 3);
  size_t nx = 1 + (data[2] & 15), ny = 1 + (data[3] & 15), nz = 1 + (data[4] & 15), nw = 1 + (data[5] & 15);
  unsigned mode = data[6] % 5;
  const uint8_t *p = data + 7;

  zfp_field *field;
  size_t elem = zfp_type_size(type);
  switch (dims) {
    case 1: field = zfp_field_1d(NULL, type, nx); break;
    case 2: field = zfp_field_2d(NULL, type, nx, ny); break;
    case 3: field = zfp_field_3d(NULL, type, nx, ny, nz); break;
    default: field = zfp_field_4d(NULL, type, nx, ny, nz, nw); break;
  }
  size_t n = zfp_field_size(field, NULL);
  size_t bytes = n * elem;

  void *in = calloc(1, bytes);
  void *out = calloc(1, bytes);
  size_t avail = size - PARAM_BYTES;
  memcpy(in, data + PARAM_BYTES, avail < bytes ? avail : bytes);
  zfp_field_set_pointer(field, in);

  zfp_stream *zfp = zfp_stream_open(NULL);
  int reversible = 0;
  int valid = 1;
  switch (mode) {
    case 0:
      /* an actual rate of 0 (under one bit per block) is a mode that stores nothing,
       * which the 64-bit header mode word cannot express (maxbits 0 reads back as 1) */
      valid = zfp_stream_set_rate(zfp, (double)(p[0] % 65) + p[1] / 256.0, type, dims, (zfp_bool)(p[2] & 1)) > 0;
      break;
    case 1:
      zfp_stream_set_precision(zfp, 1 + p[0] % 64);
      break;
    case 2: {
      double tol;
      memcpy(&tol, p, sizeof(tol));
      valid = isfinite(tol) != 0; /* the tolerance is passed through frexp() */
      if (valid)
        zfp_stream_set_accuracy(zfp, tol);
      break;
    }
    case 3:
      zfp_stream_set_reversible(zfp);
      reversible = 1;
      break;
    default: {
      uint32_t a = get_u32(p), b = get_u32(p + 4);
      unsigned minbits = a & 0xffff, maxbits = a >> 16;
      unsigned maxprec = b & 0x7f;
      int minexp = (int)(int16_t)(b >> 16);
      /* zfp_write_header stores expert parameters in the 64-bit mode word, which holds
       * minbits-1 / maxbits-1 in 15 bits each and minexp+16495 in 15 bits (zfp_stream_mode /
       * zfp_stream_set_mode, src/zfp.c); out-of-range values are silently clamped, so a stream
       * with them is not one the header can describe. Keep block sizes within
       * [ZFP_MIN_BITS, ZFP_MAX_BITS] (high-level-api.rst: ZFP_MAX_BITS is "the largest possible
       * compressed block size") and minexp within the stored range. */
      if (minbits < ZFP_MIN_BITS || maxbits > ZFP_MAX_BITS ||
          minexp < -16495 || minexp > 0x7fff - 16495)
        valid = 0;
      else if (!zfp_stream_set_params(zfp, minbits, maxbits, maxprec, minexp))
        zfp_stream_set_reversible(zfp), reversible = 1;
      break;
    }
  }

  /* zfp's lossy integer path takes 31-bit int32 / 63-bit int64 data (docs/source/faq.rst:
   * "shift ... into the most significant bits of 31-bit (not 32-bit) integers"); full-width
   * values overflow its decorrelating transform by design. Map the raw bytes into that range
   * with an arithmetic shift; the reversible path takes the full range as is. */
  if (!reversible) {
    /* lossy modes "support only finite floating-point values" (docs/source/faq.rst Q6):
     * reject NaN/inf there; subnormals are documented as handled and stay in. */
    int finite = 1;
    if (type == zfp_type_float) {
      const float *v = (const float *)in;
      for (size_t i = 0; i < n; i++) finite &= isfinite(v[i]) != 0;
    } else if (type == zfp_type_double) {
      const double *v = (const double *)in;
      for (size_t i = 0; i < n; i++) finite &= isfinite(v[i]) != 0;
    }
    if (!finite || !valid) {
      zfp_stream_close(zfp);
      zfp_field_free(field);
      free(in);
      free(out);
      return -1;
    }
    if (type == zfp_type_int32) {
      int32_t *v = (int32_t *)in;
      for (size_t i = 0; i < n; i++) v[i] >>= 1;
    } else if (type == zfp_type_int64) {
      int64_t *v = (int64_t *)in;
      for (size_t i = 0; i < n; i++) v[i] >>= 1;
    }
  }

  size_t maxsize = zfp_stream_maximum_size(zfp, field);
  if (!maxsize)
    abort(); /* every mode above is valid for this field */
  size_t cap = (maxsize + 7) & ~(size_t)7;
  void *buffer = calloc(1, cap);
  bitstream *stream = stream_open(buffer, cap);
  zfp_stream_set_bit_stream(zfp, stream);
  zfp_stream_rewind(zfp);

  size_t hbits = zfp_write_header(zfp, field, ZFP_HEADER_FULL);
  if (!hbits)
    abort();
  size_t zsize = zfp_compress(zfp, field);
  if (!zsize || zsize > maxsize)
    abort(); /* compressed size must fit the documented worst-case bound */

  /* decode with a fresh stream object and field read back from the header */
  zfp_stream *dz = zfp_stream_open(stream);
  zfp_field *dfield = zfp_field_alloc();
  zfp_stream_rewind(dz);
  if (zfp_read_header(dz, dfield, ZFP_HEADER_FULL) != hbits)
    abort();
  if (dfield->type != type || zfp_field_size(dfield, NULL) != n ||
      zfp_stream_mode(dz) != zfp_stream_mode(zfp))
    abort();
  zfp_field_set_pointer(dfield, out);
  size_t dsize = zfp_decompress(dz, dfield);
  if (!dsize || dsize != zsize)
    abort(); /* decoder must consume exactly what the encoder produced */
  if (reversible && memcmp(in, out, bytes) != 0)
    abort(); /* lossless mode must be bit-exact */

  zfp_field_free(dfield);
  zfp_stream_close(dz);
  stream_close(stream);
  zfp_stream_close(zfp);
  zfp_field_free(field);
  free(buffer);
  free(in);
  free(out);
  return 0;
}
