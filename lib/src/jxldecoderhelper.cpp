// SPDX-License-Identifier: Apache-2.0 OR MIT
#include "ultrahdr/jxldecoderhelper.h"

#ifdef UHDR_ENABLE_JXL

#include <jxl/color_encoding.h>
#include <jxl/decode.h>
#include <jxl/gain_map.h>
#include <jxl/resizable_parallel_runner.h>
#include <jxl/types.h>

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <exception>
#include <iterator>
#include <limits>
#include <new>
#include <utility>
#include <vector>

#include "ultrahdr/gainmapmath.h"
#include "ultrahdr/gainmapmetadata.h"

namespace ultrahdr {
namespace {

constexpr size_t kMaxInputBytes = size_t{512} * 1024 * 1024;
constexpr size_t kMaxJxlBoxBytes = size_t{256} * 1024 * 1024;
constexpr size_t kMaxExifBytes = size_t{16} * 1024 * 1024;
constexpr size_t kMaxIccBytes = size_t{16} * 1024 * 1024;
constexpr size_t kMaxDecodedBufferBytes = size_t{512} * 1024 * 1024;
constexpr size_t kBoxChunkBytes = size_t{1024} * 1024;
constexpr float kUint16Maximum = 65535.0f;

uhdr_error_info_t makeError(uhdr_codec_err_t code, const char* format, ...) {
  uhdr_error_info_t status{};
  status.error_code = code;
  status.has_detail = 1;
  va_list args;
  va_start(args, format);
  vsnprintf(status.detail, sizeof(status.detail), format, args);
  va_end(args);
  return status;
}

uhdr_error_info_t invalidInput(const char* message) {
  return makeError(UHDR_CODEC_INVALID_PARAM, "%s", message);
}

uhdr_error_info_t unsupported(const char* message) {
  return makeError(UHDR_CODEC_UNSUPPORTED_FEATURE, "%s", message);
}

bool checkedMultiply(size_t lhs, size_t rhs, size_t* result) {
  if (result == nullptr || (rhs != 0 && lhs > std::numeric_limits<size_t>::max() / rhs)) {
    return false;
  }
  *result = lhs * rhs;
  return true;
}

bool checkedImageSize(uint32_t width, uint32_t height, size_t channels, size_t bytes_per_channel,
                      size_t limit, size_t* bytes) {
  size_t pixels = 0;
  size_t samples = 0;
  return width != 0 && height != 0 && checkedMultiply(width, height, &pixels) &&
         checkedMultiply(pixels, channels, &samples) &&
         checkedMultiply(samples, bytes_per_channel, bytes) && *bytes <= limit;
}

bool validInput(const uhdr_compressed_image_t* image) {
  return image != nullptr && image->data != nullptr && image->data_sz >= 12 &&
         image->data_sz <= image->capacity && image->data_sz <= kMaxInputBytes;
}

struct DecoderDeleter {
  void operator()(JxlDecoder* decoder) const {
    if (decoder != nullptr) JxlDecoderDestroy(decoder);
  }
};

using DecoderPtr = std::unique_ptr<JxlDecoder, DecoderDeleter>;

DecoderPtr makeDecoder() { return DecoderPtr(JxlDecoderCreate(nullptr)); }

struct ParallelRunnerDeleter {
  void operator()(void* runner) const {
    if (runner != nullptr) JxlResizableParallelRunnerDestroy(runner);
  }
};

using ParallelRunnerPtr = std::unique_ptr<void, ParallelRunnerDeleter>;

ParallelRunnerPtr makeDecodeParallelRunner(uint32_t base_width, uint32_t base_height,
                                           uint32_t map_width, uint32_t map_height) {
  const uint64_t base_pixels = static_cast<uint64_t>(base_width) * base_height;
  const uint64_t map_pixels = static_cast<uint64_t>(map_width) * map_height;
  const bool map_is_larger = map_pixels > base_pixels;
  const uint32_t width = map_is_larger ? map_width : base_width;
  const uint32_t height = map_is_larger ? map_height : base_height;
  const uint32_t suggested_threads = JxlResizableParallelRunnerSuggestThreads(width, height);
  if (suggested_threads <= 1) return {};

#if defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)
  constexpr uint32_t kMaxDecodeThreads = 4;
  const size_t thread_count = (std::min)(suggested_threads, kMaxDecodeThreads);
  ParallelRunnerPtr runner;
  try {
    runner.reset(JxlResizableParallelRunnerCreate(nullptr));
    if (!runner) return {};
    JxlResizableParallelRunnerSetThreads(runner.get(), thread_count);
  } catch (...) {
    // Destroy a partially started pool before returning to the serial path.
    runner.reset();
    return {};
  }
  return runner;
#else
  (void)width;
  (void)height;
  return {};
#endif
}

struct SupportedProfile {
  uhdr_color_gamut_t gamut = UHDR_CG_UNSPECIFIED;
  enum class SampleTransfer { kSrgb, kBt709, kLinear } transfer = SampleTransfer::kSrgb;
};

bool getSupportedGamut(const JxlColorEncoding& encoding, bool allow_gray,
                       uhdr_color_gamut_t* gamut) {
  if (gamut == nullptr || encoding.white_point != JXL_WHITE_POINT_D65) return false;
  if (encoding.color_space == JXL_COLOR_SPACE_GRAY && allow_gray) {
    *gamut = UHDR_CG_BT_709;
    return true;
  }
  if (encoding.color_space != JXL_COLOR_SPACE_RGB) return false;
  switch (encoding.primaries) {
    case JXL_PRIMARIES_SRGB:
      *gamut = UHDR_CG_BT_709;
      return true;
    case JXL_PRIMARIES_P3:
      *gamut = UHDR_CG_DISPLAY_P3;
      return true;
    case JXL_PRIMARIES_2100:
      *gamut = UHDR_CG_BT_2100;
      return true;
    default:
      return false;
  }
}

bool getSupportedBaseTransfer(const JxlColorEncoding& encoding,
                              SupportedProfile::SampleTransfer* transfer) {
  if (transfer == nullptr) return false;
  switch (encoding.transfer_function) {
    case JXL_TRANSFER_FUNCTION_SRGB:
      *transfer = SupportedProfile::SampleTransfer::kSrgb;
      return true;
    case JXL_TRANSFER_FUNCTION_709:
      *transfer = SupportedProfile::SampleTransfer::kBt709;
      return true;
    case JXL_TRANSFER_FUNCTION_LINEAR:
      *transfer = SupportedProfile::SampleTransfer::kLinear;
      return true;
    default:
      return false;
  }
}

bool isSupportedAlternateTransfer(JxlTransferFunction transfer) {
  switch (transfer) {
    case JXL_TRANSFER_FUNCTION_SRGB:
    case JXL_TRANSFER_FUNCTION_709:
    case JXL_TRANSFER_FUNCTION_LINEAR:
    case JXL_TRANSFER_FUNCTION_PQ:
    case JXL_TRANSFER_FUNCTION_HLG:
      return true;
    default:
      return false;
  }
}

bool equivalentSampleEncoding(const JxlColorEncoding& lhs, const JxlColorEncoding& rhs) {
  // The original profile is checked against the supported structured-profile whitelist first.
  return lhs.color_space == rhs.color_space && lhs.white_point == rhs.white_point &&
         lhs.transfer_function == rhs.transfer_function &&
         (lhs.color_space == JXL_COLOR_SPACE_GRAY || lhs.primaries == rhs.primaries);
}

uhdr_error_info_t validateBaseBasicInfo(JxlDecoder* decoder, const JxlBasicInfo& basic,
                                        bool is_gain_map, size_t* pixel_channels, bool* has_alpha) {
  if (decoder == nullptr || pixel_channels == nullptr || has_alpha == nullptr) {
    return invalidInput("missing JPEG XL image information");
  }
  if (basic.xsize == 0 || basic.ysize == 0 || basic.xsize > static_cast<uint32_t>(kMaxWidth) ||
      basic.ysize > static_cast<uint32_t>(kMaxHeight)) {
    return unsupported("JPEG XL dimensions exceed the supported image bounds");
  }
  size_t pixel_count = 0;
  if (!checkedMultiply(basic.xsize, basic.ysize, &pixel_count) ||
      pixel_count > static_cast<size_t>(kMaxWidth) * static_cast<size_t>(kMaxHeight)) {
    return unsupported("JPEG XL pixel count exceeds the supported image bounds");
  }
  if (basic.bits_per_sample < 8 || basic.bits_per_sample > 16 ||
      basic.exponent_bits_per_sample != 0) {
    return unsupported(
        "JPEG XL primary and map samples must be unsigned integers from 8 to 16 bits");
  }
  if (basic.num_color_channels != 1 && basic.num_color_channels != 3) {
    return unsupported("JPEG XL images must have one or three color channels");
  }
  if (basic.have_animation) return unsupported("animated JPEG XL gain maps are unsupported");
  if (basic.orientation != JXL_ORIENT_IDENTITY) {
    return unsupported("JPEG XL image orientation is unsupported");
  }

  *has_alpha = basic.alpha_bits != 0;
  if (is_gain_map && (*has_alpha || basic.num_extra_channels != 0)) {
    return unsupported("JPEG XL gain maps with extra channels are unsupported");
  }
  if (!is_gain_map) {
    if (*has_alpha) {
      if (basic.num_extra_channels != 1 || basic.alpha_premultiplied ||
          basic.alpha_exponent_bits != 0 || basic.alpha_bits > 16) {
        return unsupported("only straight integer alpha from 1 to 16 bits is supported");
      }
      JxlExtraChannelInfo alpha_info{};
      if (JxlDecoderGetExtraChannelInfo(decoder, 0, &alpha_info) != JXL_DEC_SUCCESS ||
          alpha_info.type != JXL_CHANNEL_ALPHA || alpha_info.dim_shift != 0 ||
          alpha_info.alpha_premultiplied) {
        return unsupported("unsupported JPEG XL alpha channel layout");
      }
    } else if (basic.num_extra_channels != 0) {
      return unsupported("JPEG XL extra channels other than straight alpha are unsupported");
    }
  }
  *pixel_channels = basic.num_color_channels + (*has_alpha ? 1u : 0u);
  return g_no_error;
}

uhdr_error_info_t getStructuredProfile(JxlDecoder* decoder, const JxlBasicInfo& basic,
                                       bool is_gain_map, JxlColorEncoding* original,
                                       SupportedProfile* profile) {
  if (decoder == nullptr || original == nullptr || profile == nullptr) {
    return invalidInput("missing JPEG XL color profile destination");
  }
  if (JxlDecoderGetColorAsEncodedProfile(decoder, JXL_COLOR_PROFILE_TARGET_ORIGINAL, original) !=
      JXL_DEC_SUCCESS) {
    return unsupported("JPEG XL custom ICC profiles are unsupported");
  }
  if ((basic.num_color_channels == 1 && original->color_space != JXL_COLOR_SPACE_GRAY) ||
      (basic.num_color_channels == 3 && original->color_space != JXL_COLOR_SPACE_RGB)) {
    return unsupported("JPEG XL sample channels do not match their structured color profile");
  }
  if (!getSupportedGamut(*original, basic.num_color_channels == 1, &profile->gamut)) {
    return unsupported("JPEG XL color primaries and white point are unsupported");
  }
  if (!getSupportedBaseTransfer(*original, &profile->transfer)) {
    return unsupported(
        is_gain_map ? "JPEG XL map transfer function must be structured sRGB, BT.709, or linear"
                    : "JPEG XL base transfer function must be sRGB, BT.709, or linear");
  }
  return g_no_error;
}

uhdr_error_info_t requestAndVerifyOriginalProfile(JxlDecoder* decoder,
                                                  const JxlColorEncoding& original) {
  if (JxlDecoderSetOutputColorProfile(decoder, &original, nullptr, 0) != JXL_DEC_SUCCESS) {
    return unsupported("libjxl cannot provide the requested original JPEG XL sample encoding");
  }
  JxlColorEncoding data{};
  if (JxlDecoderGetColorAsEncodedProfile(decoder, JXL_COLOR_PROFILE_TARGET_DATA, &data) !=
          JXL_DEC_SUCCESS ||
      !equivalentSampleEncoding(original, data)) {
    return unsupported("libjxl output sample encoding differs from the requested original profile");
  }
  return g_no_error;
}

uhdr_error_info_t appendIccIfAvailable(JxlDecoder* decoder, std::vector<uint8_t>* icc) {
  if (decoder == nullptr || icc == nullptr) return invalidInput("missing ICC destination");
  size_t icc_size = 0;
  if (JxlDecoderGetICCProfileSize(decoder, JXL_COLOR_PROFILE_TARGET_ORIGINAL, &icc_size) !=
          JXL_DEC_SUCCESS ||
      icc_size == 0) {
    return g_no_error;
  }
  if (icc_size > kMaxIccBytes)
    return unsupported("JPEG XL ICC profile exceeds the supported size limit");
  std::vector<uint8_t> profile(icc_size);
  if (JxlDecoderGetColorAsICCProfile(decoder, JXL_COLOR_PROFILE_TARGET_ORIGINAL, profile.data(),
                                     profile.size()) == JXL_DEC_SUCCESS) {
    *icc = std::move(profile);
  }
  return g_no_error;
}

struct BoxContents {
  enum class Target { kNone, kGainMap, kExif } target = Target::kNone;
  bool compressed = false;
  bool size_known = false;
  size_t size_limit = 0;
  size_t expected_size = 0;
  std::vector<uint8_t> data;
  std::vector<uint8_t> chunk;

  void reset() {
    target = Target::kNone;
    compressed = false;
    size_known = false;
    size_limit = 0;
    expected_size = 0;
    data.clear();
    chunk.clear();
  }
};

uhdr_error_info_t appendCurrentBoxChunk(JxlDecoder* decoder, BoxContents* box, bool box_complete) {
  if (decoder == nullptr || box == nullptr || box->target == BoxContents::Target::kNone) {
    return invalidInput("JPEG XL box output state is inconsistent");
  }
  const size_t remaining = JxlDecoderReleaseBoxBuffer(decoder);
  if (remaining > box->chunk.size())
    return invalidInput("libjxl returned an invalid box buffer size");
  const size_t written = box->chunk.size() - remaining;
  if (written > box->size_limit - box->data.size()) {
    return unsupported("JPEG XL metadata box exceeds the supported size limit");
  }
  if (box_complete && box->size_known && !box->compressed && box->data.empty() &&
      written == box->expected_size && box->chunk.size() == box->expected_size) {
    box->chunk.resize(written);
    box->data = std::move(box->chunk);
    return g_no_error;
  }
  box->data.insert(box->data.end(), box->chunk.begin(), box->chunk.begin() + written);
  return g_no_error;
}

uhdr_error_info_t startTargetBox(JxlDecoder* decoder, const JxlBoxType raw_type,
                                 const JxlBoxType output_type, uint64_t raw_size,
                                 uint64_t contents_size, BoxContents* box) {
  if (decoder == nullptr || box == nullptr) return invalidInput("missing JPEG XL box state");
  box->reset();
  if (std::memcmp(output_type, "jhgm", 4) == 0) {
    box->target = BoxContents::Target::kGainMap;
    box->size_limit = kMaxJxlBoxBytes;
  } else if (std::memcmp(output_type, "Exif", 4) == 0) {
    box->target = BoxContents::Target::kExif;
    box->size_limit = kMaxExifBytes;
  } else {
    return g_no_error;
  }
  box->compressed = std::memcmp(raw_type, "brob", 4) == 0;
  box->size_known = raw_size != 0;
  if (contents_size > box->size_limit) {
    return unsupported("JPEG XL metadata box exceeds the supported size limit");
  }
  if (box->size_known && contents_size == 0) {
    return invalidInput("JPEG XL metadata box is empty");
  }
  box->expected_size = box->size_known ? static_cast<size_t>(contents_size) : 0;
  const size_t first_buffer_size = box->size_known && !box->compressed
                                       ? box->expected_size
                                       : (std::min)(box->size_limit, kBoxChunkBytes);
  box->chunk.resize(first_buffer_size);
  if (JxlDecoderSetBoxBuffer(decoder, box->chunk.data(), box->chunk.size()) != JXL_DEC_SUCCESS) {
    return invalidInput("libjxl rejected a JPEG XL metadata box output buffer");
  }
  return g_no_error;
}

uhdr_error_info_t continueTargetBox(JxlDecoder* decoder, BoxContents* box) {
  UHDR_ERR_CHECK(appendCurrentBoxChunk(decoder, box, false));
  if (box->data.size() >= box->size_limit) {
    return unsupported("decompressed JPEG XL metadata box exceeds the supported size limit");
  }
  const size_t next_size = (std::min)(kBoxChunkBytes, box->size_limit - box->data.size());
  if (next_size == 0)
    return unsupported("decompressed JPEG XL metadata box exceeds the supported size limit");
  box->chunk.assign(next_size, 0);
  if (JxlDecoderSetBoxBuffer(decoder, box->chunk.data(), box->chunk.size()) != JXL_DEC_SUCCESS) {
    return invalidInput("libjxl rejected a continued JPEG XL metadata box output buffer");
  }
  return g_no_error;
}

uhdr_error_info_t finishTargetBox(JxlDecoder* decoder, BoxContents* box, bool* has_gain_map,
                                  std::vector<uint8_t>* gain_map, bool* has_exif,
                                  std::vector<uint8_t>* exif) {
  if (box->target == BoxContents::Target::kNone) return g_no_error;
  UHDR_ERR_CHECK(appendCurrentBoxChunk(decoder, box, true));
  if (box->size_known && !box->compressed && box->data.size() != box->expected_size) {
    return invalidInput("JPEG XL metadata box contents are truncated");
  }
  if (box->target == BoxContents::Target::kGainMap) {
    if (*has_gain_map) return invalidInput("JPEG XL container contains duplicate gain-map boxes");
    *has_gain_map = true;
    *gain_map = std::move(box->data);
  } else {
    if (*has_exif) return invalidInput("JPEG XL container contains duplicate Exif boxes");
    *has_exif = true;
    const std::vector<uint8_t>& contents = box->data;
    if (contents.size() < 4) return invalidInput("JPEG XL Exif box is truncated");
    const uint32_t offset =
        (static_cast<uint32_t>(contents[0]) << 24) | (static_cast<uint32_t>(contents[1]) << 16) |
        (static_cast<uint32_t>(contents[2]) << 8) | static_cast<uint32_t>(contents[3]);
    if (offset > contents.size() - 4) return invalidInput("JPEG XL Exif offset is out of bounds");
    const size_t tiff_start = static_cast<size_t>(offset) + 4;
    if (tiff_start == contents.size()) return invalidInput("JPEG XL Exif box has no TIFF payload");
    static constexpr uint8_t kExifPrefix[] = {'E', 'x', 'i', 'f', 0, 0};
    exif->assign(std::begin(kExifPrefix), std::end(kExifPrefix));
    exif->insert(exif->end(), contents.begin() + tiff_start, contents.end());
  }
  box->reset();
  return g_no_error;
}

struct ParsedJxl {
  JxlGainMapInfo public_info;
  JxlBasicInfo base_basic{};
  JxlColorEncoding base_encoding{};
  SupportedProfile base_profile{};
  uhdr_color_gamut_t alternate_gamut = UHDR_CG_UNSPECIFIED;
  uhdr_gainmap_metadata_ext_t metadata;
};

uhdr_error_info_t parseGainMapBundle(ParsedJxl* parsed, const std::vector<uint8_t>& box_bytes) {
  if (parsed == nullptr || box_bytes.empty() || box_bytes.size() > kMaxJxlBoxBytes) {
    return invalidInput("JPEG XL gain-map bundle is empty or too large");
  }
  JxlGainMapBundle bundle{};
  size_t bytes_read = 0;
  if (!JxlGainMapReadBundle(&bundle, box_bytes.data(), box_bytes.size(), &bytes_read) ||
      bytes_read != box_bytes.size()) {
    return invalidInput("JPEG XL gain-map bundle is malformed");
  }
  if (bundle.jhgm_version != 0 || bundle.gain_map_metadata == nullptr ||
      bundle.gain_map_metadata_size == 0 || bundle.gain_map == nullptr ||
      bundle.gain_map_size == 0) {
    return unsupported("JPEG XL gain-map bundle version or payload is unsupported");
  }
  if (bundle.alt_icc_size != 0) {
    return unsupported("JPEG XL alternate custom ICC profiles are unsupported");
  }

  std::vector<uint8_t> metadata_bytes(bundle.gain_map_metadata,
                                      bundle.gain_map_metadata + bundle.gain_map_metadata_size);
  uhdr_gainmap_metadata_frac fraction{};
  UHDR_ERR_CHECK(uhdr_gainmap_metadata_frac::decodeGainmapMetadata(metadata_bytes, &fraction));
  if (fraction.baseHdrHeadroomD == 0 || fraction.alternateHdrHeadroomD == 0) {
    return invalidInput("JPEG XL gain-map headroom denominator is zero");
  }
  if (fraction.backwardDirection) {
    return unsupported("HDR-base JPEG XL gain maps are not supported");
  }
  if (fraction.baseHdrHeadroomN != 0 || fraction.alternateHdrHeadroomN == 0) {
    return unsupported(
        "only SDR-base JPEG XL gain maps with positive alternate headroom are supported");
  }
  UHDR_ERR_CHECK(
      uhdr_gainmap_metadata_frac::gainmapMetadataFractionToFloat(&fraction, &parsed->metadata));

  if (bundle.has_color_encoding) {
    if (!isSupportedAlternateTransfer(bundle.color_encoding.transfer_function)) {
      return unsupported("JPEG XL alternate transfer function is unsupported");
    }
    if (!getSupportedGamut(bundle.color_encoding, false, &parsed->alternate_gamut)) {
      return unsupported("JPEG XL alternate color encoding must use supported D65 RGB primaries");
    }
  } else {
    // An omitted alternate encoding uses the primary gamut for reconstruction. The metadata flag
    // separately controls which color space gain-map samples are applied in.
    parsed->alternate_gamut = parsed->base_profile.gamut;
  }
  parsed->public_info.gainmap_codestream.assign(bundle.gain_map,
                                               bundle.gain_map + bundle.gain_map_size);
  return g_no_error;
}

uhdr_error_info_t probeGainMapCodestream(const std::vector<uint8_t>& codestream,
                                         JxlBasicInfo* basic, SupportedProfile* profile) {
  if (codestream.empty() || codestream.size() > kMaxInputBytes || basic == nullptr ||
      profile == nullptr) {
    return invalidInput("invalid JPEG XL gain-map codestream");
  }
  DecoderPtr decoder = makeDecoder();
  if (!decoder) return makeError(UHDR_CODEC_MEM_ERROR, "failed to allocate libjxl decoder");
  if (JxlDecoderSetKeepOrientation(decoder.get(), JXL_TRUE) != JXL_DEC_SUCCESS ||
      JxlDecoderSubscribeEvents(decoder.get(), JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(decoder.get(), codestream.data(), codestream.size()) != JXL_DEC_SUCCESS) {
    return invalidInput("libjxl could not initialize the gain-map codestream decoder");
  }
  JxlDecoderCloseInput(decoder.get());
  bool have_basic = false;
  bool have_profile = false;
  for (;;) {
    const JxlDecoderStatus result = JxlDecoderProcessInput(decoder.get());
    if (result == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(decoder.get(), basic) != JXL_DEC_SUCCESS) {
        return invalidInput("libjxl could not read gain-map basic information");
      }
      size_t channels = 0;
      bool alpha = false;
      UHDR_ERR_CHECK(validateBaseBasicInfo(decoder.get(), *basic, true, &channels, &alpha));
      if (basic->have_container)
        return invalidInput("JPEG XL bundle map is not a naked codestream");
      have_basic = true;
    } else if (result == JXL_DEC_COLOR_ENCODING) {
      if (!have_basic)
        return invalidInput("gain-map color profile appeared before basic information");
      JxlColorEncoding original{};
      UHDR_ERR_CHECK(getStructuredProfile(decoder.get(), *basic, true, &original, profile));
      UHDR_ERR_CHECK(requestAndVerifyOriginalProfile(decoder.get(), original));
      have_profile = true;
      break;
    } else if (result == JXL_DEC_SUCCESS) {
      break;
    } else if (result == JXL_DEC_NEED_MORE_INPUT || result == JXL_DEC_ERROR) {
      return invalidInput("JPEG XL gain-map codestream header is truncated or invalid");
    }
  }
  if (!have_basic || !have_profile)
    return invalidInput("JPEG XL gain-map codestream has no valid header");
  return g_no_error;
}

uhdr_error_info_t parseJxlContainer(const uhdr_compressed_image_t* image, ParsedJxl* parsed) {
  if (!validInput(image) || parsed == nullptr) return invalidInput("invalid JPEG XL input image");
  DecoderPtr decoder = makeDecoder();
  if (!decoder) return makeError(UHDR_CODEC_MEM_ERROR, "failed to allocate libjxl decoder");
  const int events =
      JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING | JXL_DEC_BOX | JXL_DEC_BOX_COMPLETE;
  if (JxlDecoderSetKeepOrientation(decoder.get(), JXL_TRUE) != JXL_DEC_SUCCESS ||
      JxlDecoderSetDecompressBoxes(decoder.get(), JXL_TRUE) != JXL_DEC_SUCCESS ||
      JxlDecoderSubscribeEvents(decoder.get(), events) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(decoder.get(), static_cast<const uint8_t*>(image->data), image->data_sz) !=
          JXL_DEC_SUCCESS) {
    return invalidInput("libjxl could not initialize the JPEG XL container decoder");
  }
  JxlDecoderCloseInput(decoder.get());
  JxlDecoderSkipFrames(decoder.get(), 1);

  bool have_basic = false;
  bool have_profile = false;
  bool have_gain_map = false;
  bool have_exif = false;
  std::vector<uint8_t> gain_map_box;
  BoxContents pending_box;

  for (;;) {
    const JxlDecoderStatus result = JxlDecoderProcessInput(decoder.get());
    if (result == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(decoder.get(), &parsed->base_basic) != JXL_DEC_SUCCESS) {
        return invalidInput("libjxl could not read JPEG XL primary basic information");
      }
      if (!parsed->base_basic.have_container)
        return invalidInput("JPEG XL gain-map input has no container");
      size_t channels = 0;
      bool alpha = false;
      UHDR_ERR_CHECK(
          validateBaseBasicInfo(decoder.get(), parsed->base_basic, false, &channels, &alpha));
      have_basic = true;
    } else if (result == JXL_DEC_COLOR_ENCODING) {
      if (!have_basic)
        return invalidInput("JPEG XL color profile appeared before basic information");
      UHDR_ERR_CHECK(getStructuredProfile(decoder.get(), parsed->base_basic, false,
                                          &parsed->base_encoding, &parsed->base_profile));
      UHDR_ERR_CHECK(requestAndVerifyOriginalProfile(decoder.get(), parsed->base_encoding));
      UHDR_ERR_CHECK(appendIccIfAvailable(decoder.get(), &parsed->public_info.icc));
      have_profile = true;
    } else if (result == JXL_DEC_BOX) {
      if (pending_box.target != BoxContents::Target::kNone) {
        return invalidInput("libjxl reported a new box before finishing the current metadata box");
      }
      JxlBoxType raw_type{};
      JxlBoxType output_type{};
      uint64_t box_raw_size = 0;
      uint64_t box_contents_size = 0;
      if (JxlDecoderGetBoxType(decoder.get(), raw_type, JXL_FALSE) != JXL_DEC_SUCCESS ||
          JxlDecoderGetBoxType(decoder.get(), output_type, JXL_TRUE) != JXL_DEC_SUCCESS ||
          JxlDecoderGetBoxSizeRaw(decoder.get(), &box_raw_size) != JXL_DEC_SUCCESS ||
          JxlDecoderGetBoxSizeContents(decoder.get(), &box_contents_size) != JXL_DEC_SUCCESS) {
        return invalidInput("libjxl could not read a JPEG XL box header");
      }
      UHDR_ERR_CHECK(startTargetBox(decoder.get(), raw_type, output_type, box_raw_size,
                                    box_contents_size, &pending_box));
    } else if (result == JXL_DEC_BOX_NEED_MORE_OUTPUT) {
      UHDR_ERR_CHECK(continueTargetBox(decoder.get(), &pending_box));
    } else if (result == JXL_DEC_BOX_COMPLETE) {
      UHDR_ERR_CHECK(finishTargetBox(decoder.get(), &pending_box, &have_gain_map, &gain_map_box,
                                     &have_exif, &parsed->public_info.exif));
    } else if (result == JXL_DEC_SUCCESS) {
      if (pending_box.target != BoxContents::Target::kNone) {
        if (pending_box.compressed) {
          return invalidInput("JPEG XL compressed metadata box did not report completion");
        }
        UHDR_ERR_CHECK(finishTargetBox(decoder.get(), &pending_box, &have_gain_map, &gain_map_box,
                                       &have_exif, &parsed->public_info.exif));
      }
      break;
    } else if (result == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      return unsupported("libjxl requires pixel output during the JPEG XL metadata probe");
    } else if (result == JXL_DEC_NEED_MORE_INPUT || result == JXL_DEC_ERROR) {
      return invalidInput("JPEG XL container is truncated or invalid");
    }
  }
  if (!have_basic || !have_profile || !have_gain_map) {
    return unsupported(
        "JPEG XL container is missing primary information, color profile, or gain map");
  }
  UHDR_ERR_CHECK(parseGainMapBundle(parsed, gain_map_box));

  JxlBasicInfo map_basic{};
  SupportedProfile map_profile{};
  UHDR_ERR_CHECK(
      probeGainMapCodestream(parsed->public_info.gainmap_codestream, &map_basic, &map_profile));
  parsed->public_info.width = parsed->base_basic.xsize;
  parsed->public_info.height = parsed->base_basic.ysize;
  parsed->public_info.gainmap_width = map_basic.xsize;
  parsed->public_info.gainmap_height = map_basic.ysize;
  parsed->public_info.gainmap_channels = static_cast<int>(map_basic.num_color_channels);
  parsed->public_info.gainmap_bit_depth = static_cast<int>(map_basic.bits_per_sample);
  parsed->public_info.metadata = parsed->metadata;
  return g_no_error;
}

struct DecodedPixels {
  JxlBasicInfo basic{};
  JxlColorEncoding encoding{};
  SupportedProfile profile{};
  size_t channels = 0;
  bool has_alpha = false;
  std::vector<uint16_t> samples;
};

uhdr_error_info_t decodeJxlPixels(const uint8_t* data, size_t data_size, bool expect_container,
                                  bool is_gain_map, JxlParallelRunner parallel_runner,
                                  void* parallel_runner_opaque, DecodedPixels* decoded) {
  if (data == nullptr || data_size == 0 || data_size > kMaxInputBytes || decoded == nullptr) {
    return invalidInput("invalid JPEG XL codestream for pixel decoding");
  }
  DecoderPtr decoder = makeDecoder();
  if (!decoder) return makeError(UHDR_CODEC_MEM_ERROR, "failed to allocate libjxl pixel decoder");
  if (parallel_runner != nullptr &&
      JxlDecoderSetParallelRunner(decoder.get(), parallel_runner, parallel_runner_opaque) !=
          JXL_DEC_SUCCESS) {
    return makeError(UHDR_CODEC_ERROR, "libjxl rejected the configured JPEG XL decode runner");
  }
  const int events =
      JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING | JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE;
  if (JxlDecoderSetKeepOrientation(decoder.get(), JXL_TRUE) != JXL_DEC_SUCCESS ||
      JxlDecoderSubscribeEvents(decoder.get(), events) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(decoder.get(), data, data_size) != JXL_DEC_SUCCESS) {
    return invalidInput("libjxl could not initialize the JPEG XL pixel decoder");
  }
  JxlDecoderCloseInput(decoder.get());

  bool have_basic = false;
  bool have_profile = false;
  bool have_full_image = false;
  JxlPixelFormat format{};
  format.data_type = JXL_TYPE_UINT16;
  format.endianness = JXL_NATIVE_ENDIAN;
  format.align = 0;

  for (;;) {
    const JxlDecoderStatus result = JxlDecoderProcessInput(decoder.get());
    if (result == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(decoder.get(), &decoded->basic) != JXL_DEC_SUCCESS) {
        return invalidInput("libjxl could not read JPEG XL pixel basic information");
      }
      if (decoded->basic.have_container != (expect_container ? JXL_TRUE : JXL_FALSE)) {
        return invalidInput("JPEG XL input container mode does not match the requested decode");
      }
      UHDR_ERR_CHECK(validateBaseBasicInfo(decoder.get(), decoded->basic, is_gain_map,
                                           &decoded->channels, &decoded->has_alpha));
      have_basic = true;
    } else if (result == JXL_DEC_COLOR_ENCODING) {
      if (!have_basic)
        return invalidInput("JPEG XL color profile appeared before basic information");
      UHDR_ERR_CHECK(getStructuredProfile(decoder.get(), decoded->basic, is_gain_map,
                                          &decoded->encoding, &decoded->profile));
      UHDR_ERR_CHECK(requestAndVerifyOriginalProfile(decoder.get(), decoded->encoding));
      have_profile = true;
    } else if (result == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_basic || !have_profile)
        return invalidInput("JPEG XL decoder requested output before its header");
      format.num_channels = static_cast<uint32_t>(decoded->channels);
      size_t output_size = 0;
      if (JxlDecoderImageOutBufferSize(decoder.get(), &format, &output_size) != JXL_DEC_SUCCESS) {
        return invalidInput("libjxl could not determine JPEG XL output buffer size");
      }
      size_t expected_size = 0;
      if (!checkedImageSize(decoded->basic.xsize, decoded->basic.ysize, decoded->channels,
                            sizeof(uint16_t), kMaxDecodedBufferBytes, &expected_size) ||
          output_size != expected_size) {
        return unsupported("JPEG XL UINT16 output buffer exceeds the supported size limit");
      }
      decoded->samples.resize(expected_size / sizeof(uint16_t));
      if (JxlDecoderSetImageOutBuffer(decoder.get(), &format, decoded->samples.data(),
                                      output_size) != JXL_DEC_SUCCESS) {
        return invalidInput("libjxl rejected the JPEG XL UINT16 output buffer");
      }
    } else if (result == JXL_DEC_FULL_IMAGE) {
      have_full_image = true;
    } else if (result == JXL_DEC_SUCCESS) {
      break;
    } else if (result == JXL_DEC_NEED_MORE_INPUT || result == JXL_DEC_ERROR) {
      return invalidInput("JPEG XL pixel codestream is truncated or invalid");
    }
  }
  if (!have_basic || !have_profile || !have_full_image || decoded->samples.empty()) {
    return invalidInput("JPEG XL decoder did not produce a complete image");
  }
  return g_no_error;
}

float normalizedSample(const DecodedPixels& decoded, size_t x, size_t y, size_t channel) {
  const size_t pixel_offset = (y * decoded.basic.xsize + x) * decoded.channels;
  return static_cast<float>(decoded.samples[pixel_offset + channel]) / kUint16Maximum;
}

Color sampleBaseLinear(const DecodedPixels& base, size_t x, size_t y) {
  const float first = normalizedSample(base, x, y, 0);
  const float second = base.basic.num_color_channels == 1 ? first : normalizedSample(base, x, y, 1);
  const float third = base.basic.num_color_channels == 1 ? first : normalizedSample(base, x, y, 2);
  Color encoded = {{{first, second, third}}};
  if (base.profile.transfer == SupportedProfile::SampleTransfer::kSrgb) return srgbInvOetf(encoded);
  if (base.profile.transfer == SupportedProfile::SampleTransfer::kLinear) return encoded;
  auto inverseBt709 = [](float value) {
    return value < 0.081f ? value / 4.5f : std::pow((value + 0.099f) / 1.099f, 1.0f / 0.45f);
  };
  return {{{inverseBt709(encoded.r), inverseBt709(encoded.g), inverseBt709(encoded.b)}}};
}

Color interpolateGain(const DecodedPixels& map, uint32_t base_width, uint32_t base_height,
                      uint32_t base_x, uint32_t base_y) {
  const double mapped_x = (static_cast<double>(base_x) + 0.5) * map.basic.xsize / base_width - 0.5;
  const double mapped_y = (static_cast<double>(base_y) + 0.5) * map.basic.ysize / base_height - 0.5;
  const double clamped_x =
      (std::max)(0.0, (std::min)(mapped_x, static_cast<double>(map.basic.xsize - 1)));
  const double clamped_y =
      (std::max)(0.0, (std::min)(mapped_y, static_cast<double>(map.basic.ysize - 1)));
  const size_t x0 = static_cast<size_t>(std::floor(clamped_x));
  const size_t y0 = static_cast<size_t>(std::floor(clamped_y));
  const size_t x1 = (std::min)(x0 + 1, static_cast<size_t>(map.basic.xsize - 1));
  const size_t y1 = (std::min)(y0 + 1, static_cast<size_t>(map.basic.ysize - 1));
  const float fx = static_cast<float>(clamped_x - x0);
  const float fy = static_cast<float>(clamped_y - y0);
  auto code = [&](size_t x, size_t y, size_t channel) {
    const size_t selected = map.basic.num_color_channels == 1 ? 0 : channel;
    const size_t index = (y * map.basic.xsize + x) * map.channels + selected;
    return static_cast<float>(map.samples[index]) / kUint16Maximum;
  };
  auto channelValue = [&](size_t channel) {
    const float top = code(x0, y0, channel) * (1.0f - fx) + code(x1, y0, channel) * fx;
    const float bottom = code(x0, y1, channel) * (1.0f - fx) + code(x1, y1, channel) * fx;
    return top * (1.0f - fy) + bottom * fy;
  };
  return {{{channelValue(0), channelValue(1), channelValue(2)}}};
}

uhdr_error_info_t validateOutput(uhdr_color_transfer_t transfer, uhdr_img_fmt_t format) {
  const bool valid = (transfer == UHDR_CT_SRGB && format == UHDR_IMG_FMT_32bppRGBA8888) ||
                     (transfer == UHDR_CT_LINEAR && format == UHDR_IMG_FMT_64bppRGBAHalfFloat) ||
                     ((transfer == UHDR_CT_HLG || transfer == UHDR_CT_PQ) &&
                      format == UHDR_IMG_FMT_32bppRGBA1010102);
  if (!valid) return invalidInput("output transfer and RGBA format are not a supported pair");
  return g_no_error;
}

uint8_t toByte(float value) {
  const float clipped = clampPixelFloat(value);
  return static_cast<uint8_t>(clipped * 255.0f + 0.5f);
}

void writeRgba8888(uhdr_raw_image_ext_t* image, size_t x, size_t y, Color encoded, float alpha) {
  uint8_t* bytes = static_cast<uint8_t*>(image->planes[UHDR_PLANE_PACKED]);
  const size_t pixel = (y * image->stride[UHDR_PLANE_PACKED] + x) * 4;
  bytes[pixel] = toByte(encoded.r);
  bytes[pixel + 1] = toByte(encoded.g);
  bytes[pixel + 2] = toByte(encoded.b);
  bytes[pixel + 3] = toByte(alpha);
}

void writeRgbaHalf(uhdr_raw_image_ext_t* image, size_t x, size_t y, Color linear, float alpha) {
  const size_t pixel = y * image->stride[UHDR_PLANE_PACKED] + x;
  uint64_t packed = colorToRgbaF16(linear);
  packed &= UINT64_C(0x0000ffffffffffff);
  packed |= static_cast<uint64_t>(floatToHalf(alpha)) << 48;
  reinterpret_cast<uint64_t*>(image->planes[UHDR_PLANE_PACKED])[pixel] = packed;
}

void writeRgba1010102(uhdr_raw_image_ext_t* image, size_t x, size_t y, Color encoded, float alpha) {
  const size_t pixel = y * image->stride[UHDR_PLANE_PACKED] + x;
  uint32_t packed = colorToRgba1010102(encoded);
  const uint32_t alpha_code = static_cast<uint32_t>(clampPixelFloat(alpha) * 3.0f + 0.5f);
  packed = (packed & UINT32_C(0x3fffffff)) | (alpha_code << 30);
  reinterpret_cast<uint32_t*>(image->planes[UHDR_PLANE_PACKED])[pixel] = packed;
}

uhdr_error_info_t allocateOutput(uhdr_img_fmt_t format, uhdr_color_gamut_t gamut,
                                 uhdr_color_transfer_t transfer, uint32_t width, uint32_t height,
                                 std::unique_ptr<uhdr_raw_image_ext_t>* output) {
  if (output == nullptr) return invalidInput("missing output image destination");
  const size_t bytes_per_pixel = format == UHDR_IMG_FMT_64bppRGBAHalfFloat ? 8 : 4;
  size_t output_size = 0;
  if (!checkedImageSize(width, height, bytes_per_pixel, 1, kMaxDecodedBufferBytes, &output_size)) {
    return unsupported("JPEG XL output image exceeds the supported allocation limit");
  }
  std::unique_ptr<uhdr_raw_image_ext_t> image = std::make_unique<uhdr_raw_image_ext_t>(
      format, gamut, transfer, UHDR_CR_FULL_RANGE, width, height, 1);
  if (image->planes[UHDR_PLANE_PACKED] == nullptr) {
    return makeError(UHDR_CODEC_MEM_ERROR, "failed to allocate JPEG XL output image");
  }
  *output = std::move(image);
  return g_no_error;
}

constexpr uint32_t kRowsPerParallelTask = 16;

JxlParallelRetCode initializeRowTasks(void*, size_t thread_count) {
  return thread_count > 0 && thread_count <= 4 ? JXL_PARALLEL_RET_SUCCESS
                                               : JXL_PARALLEL_RET_RUNNER_ERROR;
}

JxlParallelRetCode runRowTasks(void* runner, void* opaque, JxlParallelRunFunction function,
                               uint32_t image_height) {
  const uint32_t task_count =
      image_height / kRowsPerParallelTask + (image_height % kRowsPerParallelTask == 0 ? 0 : 1);
  if (runner != nullptr) {
    return JxlResizableParallelRunner(runner, opaque, initializeRowTasks, function, 0, task_count);
  }
  const JxlParallelRetCode init_status = initializeRowTasks(opaque, 1);
  if (init_status != JXL_PARALLEL_RET_SUCCESS) return init_status;
  for (uint32_t task = 0; task < task_count; ++task) function(opaque, task, 0);
  return JXL_PARALLEL_RET_SUCCESS;
}

struct MapOutputRowsContext {
  const DecodedPixels* map;
  uhdr_raw_image_ext_t* image;
};

void makeMapOutputRows(void* opaque, uint32_t task, size_t) {
  const auto* context = static_cast<const MapOutputRowsContext*>(opaque);
  const DecodedPixels& map = *context->map;
  uhdr_raw_image_ext_t* image = context->image;
  const size_t first_row = static_cast<size_t>(task) * kRowsPerParallelTask;
  const size_t end_row =
      (std::min)(first_row + kRowsPerParallelTask, static_cast<size_t>(map.basic.ysize));
  for (size_t y = first_row; y < end_row; ++y) {
    for (size_t x = 0; x < map.basic.xsize; ++x) {
      const size_t offset = (y * map.basic.xsize + x) * map.channels;
      const float r = static_cast<float>(map.samples[offset]) / kUint16Maximum;
      const float g = map.basic.num_color_channels == 1
                          ? r
                          : static_cast<float>(map.samples[offset + 1]) / kUint16Maximum;
      const float b = map.basic.num_color_channels == 1
                          ? r
                          : static_cast<float>(map.samples[offset + 2]) / kUint16Maximum;
      const uint64_t packed = colorToRgbaF16(Color{{{r, g, b}}});
      reinterpret_cast<uint64_t*>(
          image->planes[UHDR_PLANE_PACKED])[y * image->stride[UHDR_PLANE_PACKED] + x] = packed;
    }
  }
}

uhdr_error_info_t makeMapOutput(const DecodedPixels& map, void* runner,
                                std::unique_ptr<uhdr_raw_image_ext_t>* output) {
  UHDR_ERR_CHECK(allocateOutput(UHDR_IMG_FMT_64bppRGBAHalfFloat, UHDR_CG_UNSPECIFIED,
                                UHDR_CT_LINEAR, map.basic.xsize, map.basic.ysize, output));
  MapOutputRowsContext context{&map, output->get()};
  if (runRowTasks(runner, &context, makeMapOutputRows, map.basic.ysize) !=
      JXL_PARALLEL_RET_SUCCESS) {
    return makeError(UHDR_CODEC_ERROR,
                     "libjxl parallel runner failed during map output conversion");
  }
  return g_no_error;
}

struct ReconstructionRowsContext {
  const ParsedJxl* parsed;
  const DecodedPixels* base;
  const DecodedPixels* map;
  ColorTransformFn base_to_alternate;
  uhdr_gainmap_metadata_ext_t metadata;
  uhdr_raw_image_ext_t* output;
  uhdr_color_transfer_t output_transfer;
  bool sdr_output;
  float gain_weight;
};

void reconstructRows(void* opaque, uint32_t task, size_t) {
  auto* context = static_cast<ReconstructionRowsContext*>(opaque);
  const ParsedJxl& parsed = *context->parsed;
  const DecodedPixels& base = *context->base;
  const DecodedPixels& map = *context->map;
  uhdr_raw_image_ext_t* output = context->output;
  const size_t first_row = static_cast<size_t>(task) * kRowsPerParallelTask;
  const size_t end_row =
      (std::min)(first_row + kRowsPerParallelTask, static_cast<size_t>(base.basic.ysize));
  for (size_t y = first_row; y < end_row; ++y) {
    for (size_t x = 0; x < base.basic.xsize; ++x) {
      Color base_linear = sampleBaseLinear(base, x, y);
      const float alpha =
          base.has_alpha ? normalizedSample(base, x, y, base.basic.num_color_channels) : 1.0f;
      if (context->sdr_output) {
        Color encoded = clampPixelFloat(srgbOetf(base_linear));
        writeRgba8888(output, x, y, encoded, alpha);
        continue;
      }

      Color hdr_linear = base_linear;
      if (context->gain_weight > 0.0f) {
        Color gain_base =
            parsed.metadata.use_base_cg ? base_linear : context->base_to_alternate(base_linear);
        const Color gain_map = interpolateGain(map, base.basic.xsize, base.basic.ysize,
                                               static_cast<uint32_t>(x), static_cast<uint32_t>(y));
        // applyGain keeps a mutable legacy pointer but reads metadata only.
        hdr_linear = applyGain(gain_base, gain_map, &context->metadata, context->gain_weight);
        if (parsed.metadata.use_base_cg) hdr_linear = context->base_to_alternate(hdr_linear);
      } else {
        hdr_linear = context->base_to_alternate(base_linear);
      }

      if (context->output_transfer == UHDR_CT_LINEAR) {
        writeRgbaHalf(output, x, y, clampPixelFloatLinear(hdr_linear), alpha);
      } else if (context->output_transfer == UHDR_CT_HLG) {
        Color hlg_linear = hdr_linear * (kSdrWhiteNits / kHlgMaxNits);
        hlg_linear = clampPixelFloat(hlgInverseOotfApprox(clampPixelFloat(hlg_linear)));
        writeRgba1010102(output, x, y, hlgOetf(hlg_linear), alpha);
      } else {
        Color pq_linear = hdr_linear * (kSdrWhiteNits / kPqMaxNits);
        writeRgba1010102(output, x, y, pqOetf(clampPixelFloat(pq_linear)), alpha);
      }
    }
  }
}

uhdr_error_info_t reconstruct(const ParsedJxl& parsed, const DecodedPixels& base,
                              const DecodedPixels& map, float max_display_boost,
                              uhdr_color_transfer_t output_transfer, uhdr_img_fmt_t output_format,
                              void* runner, std::unique_ptr<uhdr_raw_image_ext_t>* output) {
  if (output == nullptr || !std::isfinite(max_display_boost) || max_display_boost < 1.0f) {
    return invalidInput("max display boost must be finite and at least 1.0");
  }
  UHDR_ERR_CHECK(validateOutput(output_transfer, output_format));
  const bool sdr_output = output_transfer == UHDR_CT_SRGB;
  const uhdr_color_gamut_t output_gamut =
      sdr_output ? parsed.base_profile.gamut : parsed.alternate_gamut;
  UHDR_ERR_CHECK(allocateOutput(output_format, output_gamut, output_transfer, base.basic.xsize,
                                base.basic.ysize, output));
  const ColorTransformFn base_to_alternate =
      getGamutConversionFn(parsed.alternate_gamut, parsed.base_profile.gamut);
  if (base_to_alternate == nullptr)
    return unsupported("no supported base-to-alternate gamut conversion");
  const float display_boost = (std::min)(max_display_boost, parsed.metadata.hdr_capacity_max);
  float gain_weight = 0.0f;
  if (display_boost > parsed.metadata.hdr_capacity_min) {
    const float span =
        std::log2(parsed.metadata.hdr_capacity_max) - std::log2(parsed.metadata.hdr_capacity_min);
    if (!(span > 0.0f)) return invalidInput("gain-map HDR capacity range is invalid");
    gain_weight =
        CLIP3((std::log2(display_boost) - std::log2(parsed.metadata.hdr_capacity_min)) / span, 0.0f,
              1.0f);
  }

  ReconstructionRowsContext context{&parsed,           &base,           &map,
                                    base_to_alternate, parsed.metadata, output->get(),
                                    output_transfer,   sdr_output,      gain_weight};
  if (runRowTasks(runner, &context, reconstructRows, base.basic.ysize) !=
      JXL_PARALLEL_RET_SUCCESS) {
    return makeError(UHDR_CODEC_ERROR, "libjxl parallel runner failed during reconstruction");
  }
  return g_no_error;
}

uhdr_error_info_t decodeJxlGainMapInternal(const uhdr_compressed_image_t* image,
                                           float max_display_boost,
                                           uhdr_color_transfer_t output_transfer,
                                           uhdr_img_fmt_t output_format,
                                           std::unique_ptr<uhdr_raw_image_ext_t>& output,
                                           std::unique_ptr<uhdr_raw_image_ext_t>& map_output) {
  ParsedJxl parsed;
  UHDR_ERR_CHECK(parseJxlContainer(image, &parsed));
  ParallelRunnerPtr runner =
      makeDecodeParallelRunner(parsed.base_basic.xsize, parsed.base_basic.ysize,
                               parsed.public_info.gainmap_width, parsed.public_info.gainmap_height);
  const JxlParallelRunner parallel_runner = runner ? JxlResizableParallelRunner : nullptr;
  void* const parallel_runner_opaque = runner.get();
  DecodedPixels base;
  UHDR_ERR_CHECK(decodeJxlPixels(static_cast<const uint8_t*>(image->data), image->data_sz, true,
                                 false, parallel_runner, parallel_runner_opaque, &base));
  if (base.basic.xsize != parsed.base_basic.xsize || base.basic.ysize != parsed.base_basic.ysize ||
      base.profile.gamut != parsed.base_profile.gamut ||
      base.profile.transfer != parsed.base_profile.transfer) {
    return invalidInput("JPEG XL primary header changed between probe and pixel decode");
  }
  DecodedPixels map;
  UHDR_ERR_CHECK(decodeJxlPixels(parsed.public_info.gainmap_codestream.data(),
                                 parsed.public_info.gainmap_codestream.size(), false, true,
                                 parallel_runner, parallel_runner_opaque, &map));
  if (map.basic.xsize != parsed.public_info.gainmap_width ||
      map.basic.ysize != parsed.public_info.gainmap_height ||
      map.basic.bits_per_sample != static_cast<uint32_t>(parsed.public_info.gainmap_bit_depth) ||
      map.basic.num_color_channels != static_cast<uint32_t>(parsed.public_info.gainmap_channels)) {
    return invalidInput("JPEG XL gain-map header changed between probe and pixel decode");
  }

  std::unique_ptr<uhdr_raw_image_ext_t> decoded_output;
  std::unique_ptr<uhdr_raw_image_ext_t> decoded_map_output;
  UHDR_ERR_CHECK(reconstruct(parsed, base, map, max_display_boost, output_transfer, output_format,
                             runner.get(), &decoded_output));
  UHDR_ERR_CHECK(makeMapOutput(map, runner.get(), &decoded_map_output));
  output = std::move(decoded_output);
  map_output = std::move(decoded_map_output);
  return g_no_error;
}

}  // namespace

uhdr_error_info_t getJxlGainMapInfo(const uhdr_compressed_image_t* image, JxlGainMapInfo* info) {
#if defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)
  try {
#endif
    if (info == nullptr) return invalidInput("JPEG XL gain-map info destination is null");
    ParsedJxl parsed;
    UHDR_ERR_CHECK(parseJxlContainer(image, &parsed));
    *info = std::move(parsed.public_info);
    return g_no_error;
#if defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)
  } catch (const std::bad_alloc&) {
    return makeError(UHDR_CODEC_MEM_ERROR, "memory allocation failed while parsing JPEG XL input");
  } catch (const std::exception& error) {
    return makeError(UHDR_CODEC_ERROR, "JPEG XL metadata probe failed: %s", error.what());
  } catch (...) {
    return makeError(UHDR_CODEC_UNKNOWN_ERROR, "unknown exception while parsing JPEG XL input");
  }
#endif
}

uhdr_error_info_t decodeJxlGainMap(const uhdr_compressed_image_t* image, float max_display_boost,
                                   uhdr_color_transfer_t output_transfer,
                                   uhdr_img_fmt_t output_format,
                                   std::unique_ptr<uhdr_raw_image_ext_t>& output,
                                   std::unique_ptr<uhdr_raw_image_ext_t>& map_output) {
#if defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)
  try {
#endif
    return decodeJxlGainMapInternal(image, max_display_boost, output_transfer, output_format,
                                    output, map_output);
#if defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)
  } catch (const std::bad_alloc&) {
    return makeError(UHDR_CODEC_MEM_ERROR, "memory allocation failed while decoding JPEG XL input");
  } catch (const std::exception& error) {
    return makeError(UHDR_CODEC_ERROR, "JPEG XL decode failed: %s", error.what());
  } catch (...) {
    return makeError(UHDR_CODEC_UNKNOWN_ERROR, "unknown exception while decoding JPEG XL input");
  }
#endif
}

}  // namespace ultrahdr

#endif  // UHDR_ENABLE_JXL
