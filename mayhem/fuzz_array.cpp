// fuzz_array — deserialization of a zfp compressed array (C++ API):
// zfp::array1d::header(data, 12) (the zfp codec header) parses the serialized short header, then
// zfp::array::construct() builds an array{1,2,3,4}{f,d} from header + payload
// and every element is decoded through the block cache, iterators and
// get(); when all decoded values are finite, a few elements are then written back
// and the cache flushed (encoder).
//
// zfp::exception is the API's documented error signal and is caught. Arrays
// larger than MAX_VALUES elements are rejected only to bound memory/time.
#include <cstddef>
#include <cstdint>
#include <cmath>
#include <cstring>
#include <vector>
#include "zfp/array1.hpp"
#include "zfp/array2.hpp"
#include "zfp/array3.hpp"
#include "zfp/array4.hpp"
#include "zfp/factory.hpp"

static const size_t MAX_VALUES = size_t(1) << 18;
static const size_t HEADER_BYTES = 12; // 32-bit magic + 52-bit meta + 12-bit mode

template <class A>
static void exercise(zfp::array* base)
{
  A* a = dynamic_cast<A*>(base);
  if (!a)
    abort(); // construct() returned a type that disagrees with the header
  typedef typename A::value_type T;
  size_t n = a->size();
  std::vector<T> v(n);
  a->get(&v[0]);
  // element access through the cache, then iterator traversal
  volatile double sum = 0;
  for (size_t i = 0; i < n; i++)
    sum = sum + double((*a)[i]);
  for (typename A::iterator it = a->begin(); it != a->end(); ++it)
    sum = sum + double(*it);
  // writes force re-encoding of the touched blocks, in the array's fixed-rate (lossy) mode,
  // which "supports only finite floating-point values" (docs/source/faq.rst Q6): a garbage
  // payload can decode to NaN/inf, and re-encoding such a block is undefined behavior by
  // contract, so the write/flush phase runs only when every decoded value is finite.
  for (size_t i = 0; i < n; i++)
    if (!std::isfinite(v[i]))
      return;
  (*a)[0] = T(1);
  (*a)[n - 1] = v[0];
  a->flush_cache();
  a->set_cache_size(0);
  (void)sum;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  if (size < HEADER_BYTES)
    return -1;
  zfp::array* arr = 0;
  try {
    // the zfp codec header parses type and dimensionality from the stream itself
    zfp::array1d::header h(data, HEADER_BYTES);
    size_t n = h.size_x() ? h.size_x() : 1;
    if (h.size_y()) n *= h.size_y();
    if (h.size_z()) n *= h.size_z();
    if (h.size_w()) n *= h.size_w();
    if (n > MAX_VALUES)
      return -1;
    size_t rest = size - HEADER_BYTES;
    // a zero buffer size means "unknown" to construct(), so pass no payload then
    arr = zfp::array::construct(h, rest ? data + HEADER_BYTES : 0, rest);
  }
  catch (const zfp::exception&) {
    return 0;
  }
  if (!arr)
    return 0;
  bool dbl = arr->scalar_type() == zfp_type_double;
  switch (arr->dimensionality()) {
    case 1: dbl ? exercise<zfp::array1d>(arr) : exercise<zfp::array1f>(arr); break;
    case 2: dbl ? exercise<zfp::array2d>(arr) : exercise<zfp::array2f>(arr); break;
    case 3: dbl ? exercise<zfp::array3d>(arr) : exercise<zfp::array3f>(arr); break;
    case 4: dbl ? exercise<zfp::array4d>(arr) : exercise<zfp::array4f>(arr); break;
    default: abort();
  }
  delete arr;
  return 0;
}
