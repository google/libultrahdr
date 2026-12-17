#!/bin/bash -eu
#
# Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
# https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
# <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
# option. This file may not be copied, modified, or distributed
# except according to those terms.
#
################################################################################
# Ensure SRC, WORK and OUT are set
test "${SRC}" != "" || exit 1
test "${WORK}" != "" || exit 1
test "${OUT}" != "" || exit 1

# Build libultrahdr
build_dir="$WORK/build"
rm -rf "$build_dir"
enable_jxl=OFF
if [[ "${UHDR_ENABLE_JXL:-0}" == 1 || "${UHDR_ENABLE_JXL:-0}" == ON ]]; then
  enable_jxl=ON
fi
cmake -S "$SRC/libultrahdr" -B "$build_dir" \
  -DUHDR_BUILD_FUZZERS=1 -DUHDR_MAX_DIMENSION=1280 -DUHDR_BUILD_DEPS=1 -DBUILD_SHARED_LIBS=OFF \
  -DUHDR_ENABLE_HEIF="${UHDR_ENABLE_HEIF:-ON}" -DUHDR_ENABLE_JXL="$enable_jxl"
cmake --build "$build_dir" --parallel "$(nproc)" \
  --target ultrahdr_dec_fuzzer ultrahdr_enc_fuzzer ultrahdr_legacy_fuzzer
cp "$build_dir"/ultrahdr_{dec,enc,legacy}_fuzzer "$OUT/"

decoder_corpus_zip="$OUT/ultrahdr_dec_fuzzer_seed_corpus.zip"
if [[ -f "$decoder_corpus_zip" ]]; then
  # Info-ZIP returns 12 when no entry matches the deletion pattern.
  delete_status=0
  delete_output=$(zip -qd "$decoder_corpus_zip" 'jxl_*.seed' 2>&1) || delete_status=$?
  if [[ "$delete_status" != 0 && "$delete_status" != 12 ]]; then
    printf '%s\n' "$delete_output" >&2
    exit "$delete_status"
  fi
  listing=$(LC_ALL=C zip -sf "$decoder_corpus_zip")
  if [[ "$listing" == *$'\n'"Total 0 entries (0 bytes)" ]]; then
    rm "$decoder_corpus_zip"
  fi
fi

if [[ "$enable_jxl" == ON ]]; then
  zip -j -X "$decoder_corpus_zip" \
    "$SRC/libultrahdr/fuzzer/decoder_corpus"/jxl_*.seed
fi
