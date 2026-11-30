/*
 * fuzz_decompress — a full zfp stream (what `zfp -h -z in.zfp -o out` reads):
 * zfp_read_header(ZFP_HEADER_FULL) parses magic + field metadata + (short or
 * long/expert) mode, then zfp_decompress decodes every block of the 1-4D
 * float/double/int32/int64 field.
 *
 * Preconditions taken from the library's contract (zfp.h / docs "High-level
 * C API"): the caller supplies an output array of zfp_field_size() scalars and
 * a bit stream buffer holding everything the decoder reads. The bit stream
 * reader does no bounds checking of its own, so the input is copied into a
 * zero-filled buffer of the decoder's worst-case read (decode_bound.h; bytes
 * past the input read as zeros).
 * Fields larger than MAX_VALUES scalars are rejected only to bound memory/time.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "zfp.h"
#include "decode_bound.h"

#define MAX_VALUES ((size_t)1 << 18)
#define HEADER_BYTES 32 /* >= ZFP_HEADER_MAX_BITS (148) rounded up to words */

static size_t round_words(size_t n) { return (n + 7) & ~(size_t)7; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  int ret = -1;
  zfp_field *field = zfp_field_alloc();
  zfp_stream *zfp = zfp_stream_open(NULL);
  bitstream *stream = NULL;
  void *buffer = NULL, *out = NULL;

  /* 1) parse the header from a zero-padded copy */
  size_t hdr_len = round_words(size > HEADER_BYTES ? size : HEADER_BYTES);
  buffer = calloc(1, hdr_len + 8);
  if (!buffer)
    goto done;
  memcpy(buffer, data, size);
  stream = stream_open(buffer, hdr_len);
  zfp_stream_set_bit_stream(zfp, stream);
  zfp_stream_rewind(zfp);
  if (!zfp_read_header(zfp, field, ZFP_HEADER_FULL))
    goto done;

  size_t elem = zfp_type_size(field->type);
  size_t n = zfp_field_size(field, NULL);
  if (!elem || !n || n > MAX_VALUES)
    goto done;
  size_t maxsize = decode_bound_bytes(zfp, field);
  if (!maxsize)
    goto done;

  /* 2) re-open on a buffer that covers the worst-case compressed size */
  size_t len = round_words((maxsize > size ? maxsize : size) + HEADER_BYTES);
  stream_close(stream);
  stream = NULL;
  free(buffer);
  buffer = calloc(1, len + 8);
  out = malloc(n * elem);
  if (!buffer || !out)
    goto done;
  memcpy(buffer, data, size);
  stream = stream_open(buffer, len);
  zfp_stream_set_bit_stream(zfp, stream);
  zfp_stream_rewind(zfp);
  if (!zfp_read_header(zfp, field, ZFP_HEADER_FULL))
    abort(); /* the same bytes parsed a moment ago */
  zfp_field_set_pointer(field, out);

  size_t consumed = zfp_decompress(zfp, field);
  if (consumed > len)
    abort(); /* decoder claims to have consumed more than the buffer held */
  ret = 0;

done:
  if (stream)
    stream_close(stream);
  zfp_stream_close(zfp);
  zfp_field_free(field);
  free(buffer);
  free(out);
  return ret;
}
