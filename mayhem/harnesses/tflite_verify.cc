// Model pre-check for the fuzz_tensorflow target.
//
// TFLite-micro (as bundled in Espruino) trusts the model flatbuffer completely: it never runs the
// flatbuffers Verifier, so nearly every byte string handed to require('tensorflow').create()
// dereferences a wild offset in flatbuffers::ReadScalar before any Espruino code runs. That makes
// the target crash on the empty input and on every mutation, so it can't fuzz at all.
// The harness therefore only passes inputs that are structurally valid TFLite models (the
// check an application loading untrusted models is expected to do), and the fuzzer explores
// model loading, tensor allocation and the kernels with well-formed-but-hostile models.
#include <stddef.h>
#include <stdint.h>

#include "flatbuffers/flatbuffers.h"
#include "tensorflow/lite/schema/schema_generated.h"

extern "C" int fuzz_tflite_model_ok(const uint8_t *data, size_t size) {
  if (size < 8 || size > 0x7fffffff) return 0;
  flatbuffers::Verifier verifier(data, size);
  return tflite::VerifyModelBuffer(verifier) ? 1 : 0;
}
