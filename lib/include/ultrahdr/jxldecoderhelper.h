// SPDX-License-Identifier: Apache-2.0 OR MIT
#ifndef ULTRAHDR_JXLDECODERHELPER_H
#define ULTRAHDR_JXLDECODERHELPER_H

#ifdef UHDR_ENABLE_JXL

#include <cstdint>
#include <memory>
#include <vector>

#include "ultrahdr/ultrahdrcommon.h"

namespace ultrahdr {

struct JxlGainMapInfo {
  uint32_t width = 0;
  uint32_t height = 0;
  uint32_t gainmap_width = 0;
  uint32_t gainmap_height = 0;
  int gainmap_channels = 0;
  int gainmap_bit_depth = 0;
  uhdr_gainmap_metadata_t metadata{};
  std::vector<uint8_t> exif;
  std::vector<uint8_t> icc;
  std::vector<uint8_t> gainmap_codestream;
};

/*
 * Call after the compressed-input dispatcher has identified a JXL container.
 * Malformed/invalid input returns UHDR_CODEC_INVALID_PARAM; a valid but
 * unsupported JXL feature returns UHDR_CODEC_UNSUPPORTED_FEATURE.
 */
uhdr_error_info_t getJxlGainMapInfo(const uhdr_compressed_image_t* image, JxlGainMapInfo* info);

/*
 * Outputs are allocated and replaced only on success. On failure, caller-owned
 * output pointers remain unchanged.
 */
uhdr_error_info_t decodeJxlGainMap(const uhdr_compressed_image_t* image, float max_display_boost,
                                   uhdr_color_transfer_t output_transfer,
                                   uhdr_img_fmt_t output_format,
                                   std::unique_ptr<uhdr_raw_image_ext_t>& output,
                                   std::unique_ptr<uhdr_raw_image_ext_t>& map_output);

}  // namespace ultrahdr

#endif  // UHDR_ENABLE_JXL

#endif  // ULTRAHDR_JXLDECODERHELPER_H
