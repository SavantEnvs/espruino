#!/usr/bin/env bash
# mayhem/build.sh — build Espruino (BOARD=LINUX) twice:
#   1) the upstream build with upstream's own flags (gcc) -> bin_test/espruino, for mayhem/test.sh;
#   2) a clang ASan+UBSan+SanCov build -> bin_fuzz/espruino (the CLI Mayhem target) and the
#      libFuzzer harnesses bin_fuzz/fuzz_* (+ *-standalone reproducers).
# All outputs go to directories upstream's .gitignore already covers (obj/*, gen/*, bin_*/*).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
cd "$SRC"

# --- 1) functional-test build: upstream's default recipe and flags (gcc, as upstream CI) -----------
mkdir -p gen bin_test
env -u CFLAGS -u CCFLAGS -u LDFLAGS -u CC -u CXX \
  CFLAGS="-Wall -Wextra -Wconversion -fno-strict-aliasing -g $COVERAGE_FLAGS" LDFLAGS="-Winline -g $COVERAGE_FLAGS" \
  make -j"$MAYHEM_JOBS" PYTHON=python3 OBJDIR=obj/test BINDIR=bin_test >/dev/null 2>&1 || { echo "test build failed" >&2; exit 1; }
mkdir -p bin_test
test -x bin_test/espruino

# --- 2) fuzz build ----------------------------------------------------------------------------------
# UBSan checks relaxed (ASan and the rest of UBSan stay on and halting):
#  function          - every builtin is called through a generic function-pointer type (jsnative.c)
#  alignment         - JsVar records are packed on purpose; misaligned loads on every startup
#  nonnull-attribute - memcpy(dst, NULL, 0) on every JS function call (jsparse.c)
#  shift-base        - left shifts of negative values throughout the fixed-point graphics code
#  float-cast-overflow - double->int casts on every Date/number print (jsutils.c)
# -fsanitize-address-use-after-return=never: Espruino measures free stack from &local vs STACK_BASE;
#  ASan's fake stack puts locals on the heap and every script is "Execution Interrupted" at 1:1.
# -fdelayed-template-parsing: TensorFlow's bundled flatbuffers doesn't compile with clang 19 otherwise.
RELAX="-fno-sanitize=function,alignment,nonnull-attribute,shift-base,float-cast-overflow -fsanitize-address-use-after-return=never"
FUZZ_C="-Wall -fno-strict-aliasing $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
FUZZ_LD="$SANITIZER_FLAGS $RELAX $DEBUG_FLAGS"
FUZZ_MAKE=(PYTHON=python3 CC="$CC" LD="$CC" GENDIR=gen/fuzz OBJDIR=obj/fuzz BINDIR=bin_fuzz
           BLACKLIST="$SRC/mayhem/fuzz_blacklist.json")
mkdir -p gen/fuzz bin_fuzz
env -u CFLAGS -u CCFLAGS -u LDFLAGS \
  CFLAGS="$FUZZ_C" CCFLAGS="-fdelayed-template-parsing" LDFLAGS="$FUZZ_LD" \
  make -j"$MAYHEM_JOBS" "${FUZZ_MAKE[@]}" >/dev/null 2>&1 || { echo "fuzz build failed" >&2; exit 1; }
test -x bin_fuzz/espruino

# harness: same preprocessor flags as the board build
HARNESS_CFLAGS=$(env -u CFLAGS -u CCFLAGS -u LDFLAGS make -s -f Makefile -f mayhem/printvars.mk "${FUZZ_MAKE[@]}" print-cflags | tail -1)
mapfile -t OBJS < <(find obj/fuzz -name '*.o' ! -path 'obj/fuzz/targets/linux/main.o' | LC_ALL=C sort)
$CC $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS -c mayhem/lsan_off.c -o obj/fuzz/lsan_off.o.x
$CC $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o obj/fuzz/standalone_main.o.x
# fuzz_tensorflow only: flatbuffers Verifier pre-check on the model (see the file's comment)
TF_INC="-Ilibs/tensorflow -Ilibs/tensorflow/tensorflow -Ilibs/tensorflow/third_party/flatbuffers/include"
$CXX -std=c++11 -fdelayed-template-parsing -fno-rtti -DTF_LITE_STATIC_MEMORY $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS \
    -fsanitize=fuzzer-no-link $TF_INC -c mayhem/harnesses/tflite_verify.cc -o obj/fuzz/tflite_verify.o.x
mode=0
for t in eval json regexp image font heatshrink storage tensorflow pretokenise builtins repl; do
  mode=$((mode+1))
  $CC -std=gnu99 $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS -fsanitize=fuzzer-no-link $HARNESS_CFLAGS \
      -DFUZZ_MODE=$mode -c mayhem/harnesses/fuzz_espruino.c -o obj/fuzz/fuzz_$t.o.x
  extra=(); [ "$t" = tensorflow ] && extra=(obj/fuzz/tflite_verify.o.x)
  $CXX $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS $LIB_FUZZING_ENGINE obj/fuzz/fuzz_$t.o.x obj/fuzz/lsan_off.o.x "${extra[@]}" \
      "${OBJS[@]}" -lpthread -lm -lstdc++ -o bin_fuzz/fuzz_$t
  $CXX $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS obj/fuzz/standalone_main.o.x obj/fuzz/fuzz_$t.o.x obj/fuzz/lsan_off.o.x "${extra[@]}" \
      "${OBJS[@]}" -lpthread -lm -lstdc++ -o bin_fuzz/fuzz_$t-standalone
done
# the CLI target also gets the LSan-off hook
$CXX $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS obj/fuzz/lsan_off.o.x \
    $(find obj/fuzz -name '*.o' | LC_ALL=C sort) -lpthread -lm -lstdc++ -o bin_fuzz/espruino
ls -la bin_fuzz
