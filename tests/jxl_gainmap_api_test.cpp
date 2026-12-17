#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <type_traits>
#include <utility>
#include <vector>

#include "ultrahdr_api.h"

#if defined(UHDR_ENABLE_JXL)

#include <jxl/decode.h>
#include <jxl/encode.h>
#include <jxl/gain_map.h>

#include "ultrahdr/gainmapmath.h"
#include "ultrahdr/gainmapmetadata.h"
#include "ultrahdr/ultrahdrcommon.h"

namespace {

using ultrahdr::uhdr_gainmap_metadata_frac;
constexpr size_t kMaxJxlTestEncodedBytes = 8u * 1024u * 1024u;
constexpr size_t kJxlTestBoxChunkBytes = 1024u * 1024u;
constexpr uint32_t kLargeRgbMapDimension = 768;

struct JxlFixtureOptions {
  bool rgb_map = false;
  bool sixteen_bit_base = false;
  bool use_base_color_space = true;
  bool hdr_base = false;
  bool adjacent_16bit_map_signal = false;
  bool constant_1x1_map = false;
  bool large_rgb_map = false;
  bool compress_gain_map_box = false;
  bool omit_alternate_encoding = false;
  uint32_t image_width = 2;
  uint32_t image_height = 2;
  JxlTransferFunction base_transfer = JXL_TRANSFER_FUNCTION_SRGB;
  JxlPrimaries base_primaries = JXL_PRIMARIES_SRGB;
  JxlPrimaries alternate_primaries = JXL_PRIMARIES_SRGB;
};

struct EncoderDeleter {
  void operator()(JxlEncoder* encoder) const { JxlEncoderDestroy(encoder); }
};

using EncoderPtr = std::unique_ptr<JxlEncoder, EncoderDeleter>;

struct JxlDecoderDeleter {
  void operator()(JxlDecoder* decoder) const { JxlDecoderDestroy(decoder); }
};

using JxlDecoderPtr = std::unique_ptr<JxlDecoder, JxlDecoderDeleter>;

std::vector<uint8_t> finishJxlEncoding(JxlEncoder& encoder) {
  JxlEncoderCloseInput(&encoder);
  std::vector<uint8_t> output(1024);
  size_t used = 0;
  for (;;) {
    uint8_t* next_output = output.data() + used;
    size_t available_output = output.size() - used;
    const JxlEncoderStatus status =
        JxlEncoderProcessOutput(&encoder, &next_output, &available_output);
    used = static_cast<size_t>(next_output - output.data());
    if (status == JXL_ENC_SUCCESS) {
      output.resize(used);
      return output;
    }
    if (status != JXL_ENC_NEED_MORE_OUTPUT || output.size() > kMaxJxlTestEncodedBytes) return {};
    output.resize(output.size() * 2);
  }
}

template <typename Sample>
std::vector<uint8_t> encodeJxlGainMap(uint32_t width, uint32_t height, uint32_t channels,
                                      const std::vector<Sample>& samples, uint32_t bit_depth) {
  EncoderPtr encoder(JxlEncoderCreate(nullptr));
  if (!encoder || JxlEncoderUseContainer(encoder.get(), JXL_FALSE) != JXL_ENC_SUCCESS) {
    return {};
  }
  JxlBasicInfo basic_info;
  JxlEncoderInitBasicInfo(&basic_info);
  basic_info.xsize = width;
  basic_info.ysize = height;
  basic_info.bits_per_sample = bit_depth;
  basic_info.uses_original_profile = JXL_TRUE;
  basic_info.num_color_channels = channels;
  if (JxlEncoderSetBasicInfo(encoder.get(), &basic_info) != JXL_ENC_SUCCESS) return {};

  JxlColorEncoding color_encoding;
  JxlColorEncodingSetToSRGB(&color_encoding, channels == 1 ? JXL_TRUE : JXL_FALSE);
  if (JxlEncoderSetColorEncoding(encoder.get(), &color_encoding) != JXL_ENC_SUCCESS) return {};

  JxlEncoderFrameSettings* settings = JxlEncoderFrameSettingsCreate(encoder.get(), nullptr);
  if (settings == nullptr || JxlEncoderSetFrameLossless(settings, JXL_TRUE) != JXL_ENC_SUCCESS) {
    return {};
  }
  JxlPixelFormat pixel_format{};
  pixel_format.num_channels = channels;
  pixel_format.data_type = std::is_same<Sample, uint8_t>::value ? JXL_TYPE_UINT8 : JXL_TYPE_UINT16;
  pixel_format.endianness = JXL_NATIVE_ENDIAN;
  if (JxlEncoderAddImageFrame(settings, &pixel_format, samples.data(),
                              samples.size() * sizeof(Sample)) != JXL_ENC_SUCCESS) {
    return {};
  }
  return finishJxlEncoding(*encoder);
}

std::vector<uint8_t> ensureNakedCodestream(std::vector<uint8_t> encoded) {
  if (encoded.empty()) return {};
  const JxlSignature signature = JxlSignatureCheck(encoded.data(), encoded.size());
  if (signature == JXL_SIG_CODESTREAM) return encoded;
  if (signature != JXL_SIG_CONTAINER) return {};

  JxlDecoderPtr decoder(JxlDecoderCreate(nullptr));
  if (!decoder ||
      JxlDecoderSubscribeEvents(decoder.get(), JXL_DEC_BOX | JXL_DEC_BOX_COMPLETE) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(decoder.get(), encoded.data(), encoded.size()) != JXL_DEC_SUCCESS) {
    return {};
  }
  JxlDecoderCloseInput(decoder.get());

  std::vector<uint8_t> codestream;
  std::vector<uint8_t> box_contents;
  bool collecting_codestream = false;
  size_t expected_size = 0;
  for (;;) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(decoder.get());
    if (status == JXL_DEC_BOX) {
      JxlBoxType box_type{};
      if (JxlDecoderGetBoxType(decoder.get(), box_type, JXL_FALSE) != JXL_DEC_SUCCESS) return {};
      if (box_type[0] == 'j' && box_type[1] == 'x' && box_type[2] == 'l' && box_type[3] == 'c') {
        uint64_t contents_size = 0;
        if (collecting_codestream ||
            JxlDecoderGetBoxSizeContents(decoder.get(), &contents_size) != JXL_DEC_SUCCESS ||
            contents_size == 0 || contents_size > kMaxJxlTestEncodedBytes) {
          return {};
        }
        expected_size = static_cast<size_t>(contents_size);
        box_contents.resize(expected_size);
        if (JxlDecoderSetBoxBuffer(decoder.get(), box_contents.data(), box_contents.size()) !=
            JXL_DEC_SUCCESS) {
          return {};
        }
        collecting_codestream = true;
      }
    } else if (status == JXL_DEC_BOX_COMPLETE && collecting_codestream) {
      if (JxlDecoderReleaseBoxBuffer(decoder.get()) != 0 || box_contents.size() != expected_size) {
        return {};
      }
      codestream = std::move(box_contents);
      if (JxlSignatureCheck(codestream.data(), codestream.size()) != JXL_SIG_CODESTREAM) return {};
      return codestream;
    } else if (status == JXL_DEC_BOX_NEED_MORE_OUTPUT || status == JXL_DEC_NEED_MORE_INPUT ||
               status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      return {};
    }
  }
}

std::vector<uint8_t> makeGainMapBundle(const std::vector<uint8_t>& map_codestream,
                                       const JxlFixtureOptions& options,
                                       uhdr_gainmap_metadata_frac* metadata_out) {
  uhdr_gainmap_metadata_frac metadata{};
  metadata.baseHdrHeadroomN = 0;
  metadata.baseHdrHeadroomD = 1;
  metadata.alternateHdrHeadroomN = 1;
  metadata.alternateHdrHeadroomD = 1;
  if (options.hdr_base) {
    // This is a valid forward-direction record with HDR headroom at the base and
    // zero alternate headroom. The current decoder must reject the HDR-base subset.
    metadata.baseHdrHeadroomN = 1;
    metadata.alternateHdrHeadroomN = 0;
    metadata.backwardDirection = false;
  }
  metadata.useBaseColorSpace = options.use_base_color_space;
  if (options.rgb_map) {
    metadata.gainMapMinN[0] = -1;
    metadata.gainMapMinD[0] = 2;
    metadata.gainMapMaxN[0] = 1;
    metadata.gainMapGammaN[0] = 2;
    metadata.gainMapGammaD[0] = 1;
    metadata.gainMapMaxN[1] = 2;
    metadata.gainMapGammaN[1] = 3;
    metadata.gainMapMinN[2] = 1;
    metadata.gainMapMinD[2] = 2;
    metadata.gainMapMaxN[2] = 3;
    metadata.gainMapGammaN[2] = 4;
    for (size_t channel = 0; channel < 3; ++channel) {
      metadata.baseOffsetN[channel] = static_cast<int32_t>(channel + 1);
      metadata.baseOffsetD[channel] = 100;
      metadata.alternateOffsetN[channel] = static_cast<int32_t>(channel + 2);
      metadata.alternateOffsetD[channel] = 100;
    }
  }
  if (options.adjacent_16bit_map_signal) {
    for (size_t channel = 0; channel < 3; ++channel) {
      metadata.gainMapGammaN[channel] = 1;
      metadata.gainMapGammaD[channel] = 100;
    }
    metadata.gainMapMaxN[0] = metadata.gainMapMaxN[1] = metadata.gainMapMaxN[2] = 1;
  }

  std::vector<uint8_t> metadata_bytes;
  if (ultrahdr::uhdr_gainmap_metadata_frac::encodeGainmapMetadata(&metadata, metadata_bytes)
          .error_code != UHDR_CODEC_OK) {
    return {};
  }
  if (metadata_out != nullptr) *metadata_out = metadata;

  JxlGainMapBundle bundle{};
  bundle.jhgm_version = 0;
  bundle.gain_map_metadata_size = static_cast<uint16_t>(metadata_bytes.size());
  bundle.gain_map_metadata = metadata_bytes.data();
  bundle.has_color_encoding = options.omit_alternate_encoding ? JXL_FALSE : JXL_TRUE;
  JxlColorEncodingSetToSRGB(&bundle.color_encoding, JXL_FALSE);
  bundle.color_encoding.primaries = options.alternate_primaries;
  bundle.gain_map_size = static_cast<uint32_t>(map_codestream.size());
  bundle.gain_map = map_codestream.data();

  size_t bundle_size = 0;
  if (!JxlGainMapGetBundleSize(&bundle, &bundle_size)) return {};
  std::vector<uint8_t> serialized(bundle_size);
  size_t written = 0;
  if (!JxlGainMapWriteBundle(&bundle, serialized.data(), serialized.size(), &written) ||
      written != serialized.size()) {
    return {};
  }
  return serialized;
}

double inverseTransfer(double encoded, JxlTransferFunction transfer) {
  if (transfer == JXL_TRANSFER_FUNCTION_LINEAR) return encoded;
  if (transfer == JXL_TRANSFER_FUNCTION_709) {
    return encoded < 0.081 ? encoded / 4.5 : std::pow((encoded + 0.099) / 1.099, 1.0 / 0.45);
  }
  return encoded <= 0.04045 ? encoded / 12.92 : std::pow((encoded + 0.055) / 1.055, 2.4);
}

// BT.2100 output encoding, with the same 203 nit SDR reference white.
double expectedHdrCode(double linear, uhdr_color_transfer_t transfer) {
  if (transfer == UHDR_CT_HLG) {
    const double scene = std::pow(linear * 203.0 / 1000.0, 1.0 / 1.2);
    return scene <= 1.0 / 12.0 ? std::sqrt(3.0 * scene)
                               : 0.17883277 * std::log(12.0 * scene - 0.28466892) + 0.55991073;
  }
  const double power = std::pow(linear * 203.0 / 10000.0, 2610.0 / 16384.0);
  return std::pow((3424.0 / 4096.0 + 2413.0 / 128.0 * power) /
                      (1.0 + 2392.0 / 128.0 * power),
                  2523.0 / 32.0);
}

std::array<double, 3> srgbToLinear(const std::array<double, 3>& encoded) {
  return {inverseTransfer(encoded[0], JXL_TRANSFER_FUNCTION_SRGB),
          inverseTransfer(encoded[1], JXL_TRANSFER_FUNCTION_SRGB),
          inverseTransfer(encoded[2], JXL_TRANSFER_FUNCTION_SRGB)};
}

// Derived from the published D65 sRGB and Display P3 primary chromaticities.
std::array<double, 3> linearSrgbToDisplayP3(const std::array<double, 3>& rgb) {
  return {0.82259287 * rgb[0] + 0.17753395 * rgb[1], 0.03319951 * rgb[0] + 0.96678350 * rgb[1],
          0.01708535 * rgb[0] + 0.07239572 * rgb[1] + 0.91030148 * rgb[2]};
}

std::vector<uint8_t> makeLargeRgbMapSamples() {
  constexpr size_t kSampleCount =
      static_cast<size_t>(kLargeRgbMapDimension) * kLargeRgbMapDimension * 3;
  std::vector<uint8_t> samples(kSampleCount);
  uint32_t state = 0x6d2b79f5;
  for (uint8_t& sample : samples) {
    state = state * 1664525u + 1013904223u;
    sample = static_cast<uint8_t>(state >> 24);
  }
  return samples;
}

std::vector<uint8_t> makeJxlGainMapFixture(const JxlFixtureOptions& options,
                                           uhdr_gainmap_metadata_frac* metadata_out) {
  const uint32_t width = options.image_width;
  const uint32_t height = options.image_height;
  const std::vector<uint8_t> base_pattern = {72, 96,  128, 0,   112, 96,  80,  64,
                                             80, 128, 96,  192, 144, 128, 112, 255};
  std::vector<uint8_t> base_pixels;
  if (width == 2 && height == 2) {
    base_pixels = base_pattern;
  } else {
    base_pixels.reserve(static_cast<size_t>(width) * height * 4);
    for (uint32_t y = 0; y < height; ++y) {
      for (uint32_t x = 0; x < width; ++x) {
        base_pixels.push_back(static_cast<uint8_t>(72 + (x * 11 + y * 7) % 140));
        base_pixels.push_back(static_cast<uint8_t>(96 + (x * 5 + y * 13) % 120));
        base_pixels.push_back(static_cast<uint8_t>(128 + (x * 3 + y * 9) % 100));
        base_pixels.push_back(static_cast<uint8_t>((x * 29 + y * 31) % 256));
      }
    }
  }
  std::vector<uint16_t> base_pixels_16;
  if (options.sixteen_bit_base) {
    base_pixels_16.reserve(base_pixels.size());
    for (size_t i = 0; i < base_pixels.size(); ++i) {
      uint8_t sample = base_pixels[i];
      if (options.adjacent_16bit_map_signal && (i % 4) == 0) sample = 137;
      if (options.adjacent_16bit_map_signal && (i % 4) == 1) sample = 120;
      if (options.adjacent_16bit_map_signal && (i % 4) == 2) sample = 100;
      if (options.adjacent_16bit_map_signal && (i % 4) == 3) sample = 255;
      base_pixels_16.push_back(static_cast<uint16_t>(sample) * 257u);
    }
  }
  const std::vector<uint8_t> mono_map = {0, 64, 128, 255};
  const std::vector<uint8_t> rgb_map_pixels = {0, 32, 64, 96, 128, 160, 192, 224, 255, 16, 48, 80};
  const uint32_t map_width =
      options.large_rgb_map ? kLargeRgbMapDimension : (options.constant_1x1_map ? 1 : width);
  const uint32_t map_height =
      options.large_rgb_map ? kLargeRgbMapDimension : (options.constant_1x1_map ? 1 : height);
  const std::vector<uint8_t> constant_map = {128};
  std::vector<uint8_t> map_samples;
  if (options.large_rgb_map) {
    map_samples = makeLargeRgbMapSamples();
  } else if (options.constant_1x1_map) {
    map_samples = options.rgb_map ? std::vector<uint8_t>{128, 128, 128} : constant_map;
  } else if (map_width > 2 || map_height > 2) {
    map_samples.reserve(static_cast<size_t>(map_width) * map_height * (options.rgb_map ? 3 : 1));
    for (uint32_t y = 0; y < map_height; ++y) {
      for (uint32_t x = 0; x < map_width; ++x) {
        map_samples.push_back(static_cast<uint8_t>(13 + (x * 17 + y * 31 + (x * y) % 97) % 223));
        if (options.rgb_map) {
          map_samples.push_back(static_cast<uint8_t>(19 + (x * 29 + y * 7 + (x * y) % 89) % 223));
          map_samples.push_back(static_cast<uint8_t>(23 + (x * 11 + y * 23 + (x * y) % 83) % 223));
        }
      }
    }
  } else {
    map_samples = options.rgb_map ? rgb_map_pixels : mono_map;
  }
  std::vector<uint8_t> map_codestream;
  if (options.adjacent_16bit_map_signal) {
    const std::vector<uint16_t> samples = {65534, 65535, 65534, 65535};
    map_codestream = encodeJxlGainMap(map_width, map_height, 1, samples, 16);
  } else {
    map_codestream = encodeJxlGainMap(map_width, map_height, options.rgb_map ? 3 : 1, map_samples, 8);
  }
  map_codestream = ensureNakedCodestream(std::move(map_codestream));
  if (map_codestream.empty()) return {};
  EXPECT_EQ(JxlSignatureCheck(map_codestream.data(), map_codestream.size()), JXL_SIG_CODESTREAM)
      << "Synthetic JHGM map must be a naked codestream";
  const std::vector<uint8_t> bundle_bytes =
      makeGainMapBundle(map_codestream, options, metadata_out);
  if (bundle_bytes.empty()) return {};

  EncoderPtr encoder(JxlEncoderCreate(nullptr));
  if (!encoder || JxlEncoderUseContainer(encoder.get(), JXL_TRUE) != JXL_ENC_SUCCESS ||
      JxlEncoderUseBoxes(encoder.get()) != JXL_ENC_SUCCESS) {
    return {};
  }

  JxlBasicInfo basic_info;
  JxlEncoderInitBasicInfo(&basic_info);
  basic_info.xsize = width;
  basic_info.ysize = height;
  basic_info.bits_per_sample = options.sixteen_bit_base ? 16 : 8;
  basic_info.uses_original_profile = JXL_TRUE;
  basic_info.num_color_channels = 3;
  basic_info.num_extra_channels = 1;
  basic_info.alpha_bits = 8;
  basic_info.alpha_premultiplied = JXL_FALSE;
  if (JxlEncoderSetBasicInfo(encoder.get(), &basic_info) != JXL_ENC_SUCCESS) return {};
  JxlColorEncoding base_encoding;
  JxlColorEncodingSetToSRGB(&base_encoding, JXL_FALSE);
  base_encoding.transfer_function = options.base_transfer;
  base_encoding.primaries = options.base_primaries;
  if (JxlEncoderSetColorEncoding(encoder.get(), &base_encoding) != JXL_ENC_SUCCESS) return {};

  JxlEncoderFrameSettings* settings = JxlEncoderFrameSettingsCreate(encoder.get(), nullptr);
  if (settings == nullptr || JxlEncoderSetFrameLossless(settings, JXL_TRUE) != JXL_ENC_SUCCESS) {
    return {};
  }
  JxlPixelFormat base_format{};
  base_format.num_channels = 4;
  base_format.data_type = options.sixteen_bit_base ? JXL_TYPE_UINT16 : JXL_TYPE_UINT8;
  base_format.endianness = JXL_NATIVE_ENDIAN;
  const void* base_data = options.sixteen_bit_base ? static_cast<const void*>(base_pixels_16.data())
                                                   : static_cast<const void*>(base_pixels.data());
  const size_t base_size =
      options.sixteen_bit_base ? base_pixels_16.size() * sizeof(uint16_t) : base_pixels.size();
  if (JxlEncoderAddImageFrame(settings, &base_format, base_data, base_size) != JXL_ENC_SUCCESS) {
    return {};
  }
  const JxlBoxType kGainMapBox = {'j', 'h', 'g', 'm'};
  if (JxlEncoderAddBox(encoder.get(), kGainMapBox, bundle_bytes.data(), bundle_bytes.size(),
                       options.compress_gain_map_box ? JXL_TRUE : JXL_FALSE) != JXL_ENC_SUCCESS) {
    return {};
  }
  return finishJxlEncoding(*encoder);
}

struct DecoderDeleter {
  void operator()(uhdr_codec_private_t* decoder) const { uhdr_release_decoder(decoder); }
};

using DecoderPtr = std::unique_ptr<uhdr_codec_private_t, DecoderDeleter>;

uhdr_compressed_image_t asCompressedImage(std::vector<uint8_t>* bytes) {
  uhdr_compressed_image_t image{};
  image.data = bytes->data();
  image.data_sz = bytes->size();
  image.capacity = bytes->size();
  image.cg = UHDR_CG_UNSPECIFIED;
  image.ct = UHDR_CT_UNSPECIFIED;
  image.range = UHDR_CR_UNSPECIFIED;
  return image;
}

uhdr_error_info_t setFixture(uhdr_codec_private_t* decoder, std::vector<uint8_t>& fixture) {
  uhdr_compressed_image_t input = asCompressedImage(&fixture);
  return uhdr_dec_set_image(decoder, &input);
}

size_t makeFinalGainMapBoxUnknownLength(std::vector<uint8_t>& fixture, bool compressed) {
  JxlDecoderPtr decoder(JxlDecoderCreate(nullptr));
  if (!decoder || JxlDecoderSubscribeEvents(decoder.get(), JXL_DEC_BOX) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(decoder.get(), fixture.data(), fixture.size()) != JXL_DEC_SUCCESS) {
    return 0;
  }
  JxlDecoderCloseInput(decoder.get());
  JxlDecoderSkipFrames(decoder.get(), 1);
  while (JxlDecoderProcessInput(decoder.get()) == JXL_DEC_BOX) {
    JxlBoxType output_type{};
    if (JxlDecoderGetBoxType(decoder.get(), output_type, JXL_TRUE) != JXL_DEC_SUCCESS) return 0;
    if (std::memcmp(output_type, "jhgm", 4) != 0) continue;

    JxlBoxType raw_type{};
    uint64_t raw_size = 0;
    uint64_t contents_size = 0;
    if (JxlDecoderGetBoxType(decoder.get(), raw_type, JXL_FALSE) != JXL_DEC_SUCCESS ||
        std::memcmp(raw_type, compressed ? "brob" : "jhgm", 4) != 0 ||
        JxlDecoderGetBoxSizeRaw(decoder.get(), &raw_size) != JXL_DEC_SUCCESS ||
        JxlDecoderGetBoxSizeContents(decoder.get(), &contents_size) != JXL_DEC_SUCCESS) {
      return 0;
    }
    // JXL_DEC_BOX leaves the input positioned at the box header.
    const size_t remaining = JxlDecoderReleaseInput(decoder.get());
    constexpr size_t kBoxHeaderBytes = 8;
    if (remaining > fixture.size() || remaining <= kBoxHeaderBytes || raw_size != remaining ||
        contents_size != remaining - kBoxHeaderBytes) {
      return 0;
    }
    std::fill_n(fixture.data() + (fixture.size() - remaining), 4, 0);
    return static_cast<size_t>(contents_size);
  }
  return 0;
}

std::vector<uint8_t> copyPackedRows(const uhdr_raw_image_t* image, size_t bytes_per_pixel) {
  if (image == nullptr || image->planes[UHDR_PLANE_PACKED] == nullptr || bytes_per_pixel == 0 ||
      image->stride[UHDR_PLANE_PACKED] < image->w) {
    return {};
  }
  const size_t row_bytes = static_cast<size_t>(image->w) * bytes_per_pixel;
  std::vector<uint8_t> result(row_bytes * image->h);
  const auto* source = static_cast<const uint8_t*>(image->planes[UHDR_PLANE_PACKED]);
  const size_t source_stride =
      static_cast<size_t>(image->stride[UHDR_PLANE_PACKED]) * bytes_per_pixel;
  for (size_t row = 0; row < image->h; ++row) {
    std::memcpy(result.data() + row * row_bytes, source + row * source_stride, row_bytes);
  }
  return result;
}

size_t firstDifferentByte(const std::vector<uint8_t>& lhs, const std::vector<uint8_t>& rhs) {
  if (lhs.size() != rhs.size()) return (std::min)(lhs.size(), rhs.size());
  const auto mismatch = std::mismatch(lhs.begin(), lhs.end(), rhs.begin());
  return mismatch.first == lhs.end() ? std::numeric_limits<size_t>::max()
                                     : static_cast<size_t>(mismatch.first - lhs.begin());
}

TEST(JxlGainMapApiTest, ProbesAndDecodesSyntheticMonoAndRgbBundles) {
  JxlFixtureOptions test_cases[3];
  test_cases[1].rgb_map = true;
  test_cases[1].use_base_color_space = false;
  test_cases[1].alternate_primaries = JXL_PRIMARIES_P3;
  test_cases[2].sixteen_bit_base = true;
  for (const JxlFixtureOptions& options : test_cases) {
    const bool rgb_map = options.rgb_map;
    uhdr_gainmap_metadata_frac expected_metadata{};
    std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, &expected_metadata);
    ASSERT_FALSE(fixture.empty());
    EXPECT_EQ(JxlSignatureCheck(fixture.data(), fixture.size()), JXL_SIG_CONTAINER);
    EXPECT_EQ(uhdr_is_supported_gainmap_image(fixture.data(), fixture.size()), 1);

    uhdr_compressed_image_t input = asCompressedImage(&fixture);
    DecoderPtr decoder(uhdr_create_decoder());
    ASSERT_NE(decoder, nullptr);
    ASSERT_EQ(
        uhdr_dec_set_out_img_format(decoder.get(), UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
        UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_set_out_color_transfer(decoder.get(), UHDR_CT_LINEAR).error_code,
              UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), 2.0f).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_probe(decoder.get()).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_dec_get_image_width(decoder.get()), 2);
    EXPECT_EQ(uhdr_dec_get_image_height(decoder.get()), 2);
    EXPECT_EQ(uhdr_dec_get_gainmap_width(decoder.get()), 2);
    EXPECT_EQ(uhdr_dec_get_gainmap_height(decoder.get()), 2);
    EXPECT_EQ(uhdr_dec_get_base_image(decoder.get()), nullptr);

    uhdr_mem_block_t* compressed_map = uhdr_dec_get_gainmap_image(decoder.get());
    ASSERT_NE(compressed_map, nullptr);
    ASSERT_NE(compressed_map->data, nullptr);
    EXPECT_EQ(JxlSignatureCheck(static_cast<const uint8_t*>(compressed_map->data),
                                compressed_map->data_sz),
              JXL_SIG_CODESTREAM);
    const uhdr_gainmap_metadata_t* probed_metadata = uhdr_dec_get_gainmap_metadata(decoder.get());
    ASSERT_NE(probed_metadata, nullptr);
    EXPECT_EQ(probed_metadata->use_base_cg, expected_metadata.useBaseColorSpace ? 1 : 0);
    EXPECT_NEAR(
        probed_metadata->gamma[0],
        static_cast<float>(expected_metadata.gainMapGammaN[0]) / expected_metadata.gainMapGammaD[0],
        0.001f);
    if (rgb_map) {
      EXPECT_NE(probed_metadata->max_content_boost[0], probed_metadata->max_content_boost[1]);
      EXPECT_NE(probed_metadata->offset_sdr[0], probed_metadata->offset_sdr[2]);
    }

    ASSERT_EQ(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);

    uhdr_raw_image_t* output = uhdr_get_decoded_image(decoder.get());
    ASSERT_NE(output, nullptr);
    EXPECT_EQ(output->fmt, UHDR_IMG_FMT_64bppRGBAHalfFloat);
    EXPECT_EQ(output->cg, options.alternate_primaries == JXL_PRIMARIES_P3 ? UHDR_CG_DISPLAY_P3
                                                                          : UHDR_CG_BT_709);
    EXPECT_EQ(output->w, 2u);
    EXPECT_EQ(output->h, 2u);
    const auto* rgba = static_cast<const uint16_t*>(output->planes[UHDR_PLANE_PACKED]);
    ASSERT_NE(rgba, nullptr);
    const float expected_alpha[] = {0.0f, 64.0f / 255.0f, 192.0f / 255.0f, 1.0f};
    for (size_t pixel = 0; pixel < 4; ++pixel) {
      EXPECT_NEAR(ultrahdr::halfToFloat(rgba[pixel * 4 + 3]), expected_alpha[pixel], 0.001f);
      EXPECT_TRUE(std::isfinite(ultrahdr::halfToFloat(rgba[pixel * 4])));
    }
    const double encoded_red = 72.0 / 255.0;
    const double expected_red =
        encoded_red <= 0.04045 ? encoded_red / 12.92 : std::pow((encoded_red + 0.055) / 1.055, 2.4);
    // At the first pixel the monochrome map is zero and its minimum log gain is zero.
    // This checks the base sRGB-to-linear result for both 8- and 16-bit JXL primaries.
    if (!rgb_map) {
      EXPECT_NEAR(ultrahdr::halfToFloat(rgba[0]), expected_red, 0.001f);
    }

    uhdr_raw_image_t* map_output = uhdr_get_decoded_gainmap_image(decoder.get());
    ASSERT_NE(map_output, nullptr);
    EXPECT_EQ(map_output->fmt, UHDR_IMG_FMT_64bppRGBAHalfFloat);
    EXPECT_EQ(map_output->w, 2u);
    EXPECT_EQ(map_output->h, 2u);
    const auto* map_rgba = static_cast<const uint16_t*>(map_output->planes[UHDR_PLANE_PACKED]);
    ASSERT_NE(map_rgba, nullptr);
    const uint8_t mono_values[] = {0, 64, 128, 255};
    const uint8_t rgb_values[] = {0, 32, 64, 96, 128, 160, 192, 224, 255, 16, 48, 80};
    for (size_t pixel = 0; pixel < 4; ++pixel) {
      if (!rgb_map) {
        EXPECT_NEAR(ultrahdr::halfToFloat(map_rgba[pixel * 4]), mono_values[pixel] / 255.0f,
                    0.002f);
        EXPECT_NEAR(ultrahdr::halfToFloat(map_rgba[pixel * 4 + 1]), mono_values[pixel] / 255.0f,
                    0.002f);
        EXPECT_NEAR(ultrahdr::halfToFloat(map_rgba[pixel * 4 + 2]), mono_values[pixel] / 255.0f,
                    0.002f);
      } else {
        for (size_t channel = 0; channel < 3; ++channel) {
          EXPECT_NEAR(ultrahdr::halfToFloat(map_rgba[pixel * 4 + channel]),
                      rgb_values[pixel * 3 + channel] / 255.0f, 0.002f);
        }
      }
    }
  }
}

TEST(JxlGainMapApiTest, SupportsD65PrimariesAndSrgbBt709LinearBaseTransfers) {
  const JxlPrimaries primaries[] = {JXL_PRIMARIES_SRGB, JXL_PRIMARIES_P3, JXL_PRIMARIES_2100};
  const uhdr_color_gamut_t expected_gamuts[] = {UHDR_CG_BT_709, UHDR_CG_DISPLAY_P3,
                                                UHDR_CG_BT_2100};
  const JxlTransferFunction transfers[] = {JXL_TRANSFER_FUNCTION_SRGB, JXL_TRANSFER_FUNCTION_709,
                                           JXL_TRANSFER_FUNCTION_LINEAR};
  const double encoded_red = 72.0 / 255.0;
  for (size_t gamut = 0; gamut < 3; ++gamut) {
    for (JxlTransferFunction transfer : transfers) {
      JxlFixtureOptions options;
      options.base_primaries = primaries[gamut];
      options.alternate_primaries = primaries[gamut];
      options.base_transfer = transfer;
      uhdr_gainmap_metadata_frac metadata{};
      std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, &metadata);
      ASSERT_FALSE(fixture.empty());

      uhdr_compressed_image_t input = asCompressedImage(&fixture);
      DecoderPtr decoder(uhdr_create_decoder());
      ASSERT_NE(decoder, nullptr);
      ASSERT_EQ(
          uhdr_dec_set_out_img_format(decoder.get(), UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
          UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_dec_set_out_color_transfer(decoder.get(), UHDR_CT_LINEAR).error_code,
                UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), 1.0f).error_code, UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);

      uhdr_raw_image_t* output = uhdr_get_decoded_image(decoder.get());
      ASSERT_NE(output, nullptr);
      EXPECT_EQ(output->cg, expected_gamuts[gamut]);
      const auto* rgba = static_cast<const uint16_t*>(output->planes[UHDR_PLANE_PACKED]);
      ASSERT_NE(rgba, nullptr);
      EXPECT_NEAR(ultrahdr::halfToFloat(rgba[0]), inverseTransfer(encoded_red, transfer), 0.001f);
    }
  }
}

TEST(JxlGainMapApiTest, AppliesGainAtZeroIntermediateAndFullHeadroomAcrossOutputPairs) {
  JxlFixtureOptions options;
  uhdr_gainmap_metadata_frac metadata{};
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, &metadata);
  ASSERT_FALSE(fixture.empty());
  const uhdr_img_fmt_t formats[] = {UHDR_IMG_FMT_32bppRGBA8888, UHDR_IMG_FMT_64bppRGBAHalfFloat,
                                    UHDR_IMG_FMT_32bppRGBA1010102, UHDR_IMG_FMT_32bppRGBA1010102};
  const uhdr_color_transfer_t transfers[] = {UHDR_CT_SRGB, UHDR_CT_LINEAR, UHDR_CT_HLG, UHDR_CT_PQ};
  const float boosts[] = {1.0f, 1.5f, 2.0f};
  for (size_t pair = 0; pair < 4; ++pair) {
    for (float boost : boosts) {
      uhdr_compressed_image_t input = asCompressedImage(&fixture);
      DecoderPtr decoder(uhdr_create_decoder());
      ASSERT_NE(decoder, nullptr);
      ASSERT_EQ(uhdr_dec_set_out_img_format(decoder.get(), formats[pair]).error_code,
                UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_dec_set_out_color_transfer(decoder.get(), transfers[pair]).error_code,
                UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), boost).error_code, UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);

      uhdr_raw_image_t* output = uhdr_get_decoded_image(decoder.get());
      ASSERT_NE(output, nullptr);
      EXPECT_EQ(output->fmt, formats[pair]);
      EXPECT_EQ(output->ct, transfers[pair]);
      EXPECT_EQ(output->w, 2u);
      EXPECT_EQ(output->h, 2u);
      if (formats[pair] == UHDR_IMG_FMT_64bppRGBAHalfFloat) {
        const auto* rgba = static_cast<const uint16_t*>(output->planes[UHDR_PLANE_PACKED]);
        ASSERT_NE(rgba, nullptr);
        const double base = inverseTransfer(112.0 / 255.0, JXL_TRANSFER_FUNCTION_SRGB);
        const double expected = base * std::exp2((64.0 / 255.0) * std::log2(boost));
        EXPECT_NEAR(ultrahdr::halfToFloat(rgba[4]), expected, 0.001f);
        EXPECT_FLOAT_EQ(ultrahdr::halfToFloat(rgba[3]), 0.0f);
        EXPECT_NEAR(ultrahdr::halfToFloat(rgba[7]), 64.0 / 255.0, 0.001f);
        EXPECT_FLOAT_EQ(ultrahdr::halfToFloat(rgba[15]), 1.0f);
      } else if (formats[pair] == UHDR_IMG_FMT_32bppRGBA8888) {
        const auto* rgba = static_cast<const uint8_t*>(output->planes[UHDR_PLANE_PACKED]);
        ASSERT_NE(rgba, nullptr);
        EXPECT_EQ(rgba[4], 112);
        EXPECT_EQ(rgba[3], 0);
        EXPECT_EQ(rgba[15], 255);
      } else {
        const auto* rgba = static_cast<const uint32_t*>(output->planes[UHDR_PLANE_PACKED]);
        ASSERT_NE(rgba, nullptr);
        EXPECT_EQ(rgba[0] >> 30, 0u);
        EXPECT_EQ(rgba[3] >> 30, 3u);
        const uint8_t base[] = {112, 96, 80};
        const double gain = std::exp2((64.0 / 255.0) * std::log2(boost));
        for (size_t channel = 0; channel < 3; ++channel) {
          const double linear = inverseTransfer(base[channel] / 255.0, JXL_TRANSFER_FUNCTION_SRGB) *
                                gain;
          const int expected = static_cast<int>(
              std::round(expectedHdrCode(linear, transfers[pair]) * 1023.0));
          const uint32_t actual = (rgba[1] >> (channel * 10)) & 1023u;
          EXPECT_NEAR(static_cast<int>(actual), expected, 2);
        }
      }
    }
  }
}

TEST(JxlGainMapApiTest, AppliesRgbGainInTheSignaledColorSpace) {
  for (bool use_base_color_space : {true, false}) {
    JxlFixtureOptions options;
    options.rgb_map = true;
    options.use_base_color_space = use_base_color_space;
    options.alternate_primaries = JXL_PRIMARIES_P3;
    uhdr_gainmap_metadata_frac metadata{};
    std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, &metadata);
    ASSERT_FALSE(fixture.empty());

    std::array<double, 3> base = srgbToLinear({72.0 / 255.0, 96.0 / 255.0, 128.0 / 255.0});
    std::array<double, 3> gain_base = use_base_color_space ? base : linearSrgbToDisplayP3(base);
    constexpr double min_log_gain[] = {-0.5, 0.0, 0.5};
    constexpr double max_log_gain[] = {1.0, 2.0, 3.0};
    constexpr double gamma[] = {2.0, 3.0, 4.0};
    constexpr double base_offset[] = {0.01, 0.02, 0.03};
    constexpr double alternate_offset[] = {0.02, 0.03, 0.04};
    constexpr double map_sample[] = {0.0, 32.0 / 255.0, 64.0 / 255.0};
    const std::array<double, 3> expected_base = linearSrgbToDisplayP3(base);
    std::array<uint16_t, 3> zero_weight_output{};
    for (float boost : {1.0f, 1.001f, 2.0f}) {
      uhdr_compressed_image_t input = asCompressedImage(&fixture);
      DecoderPtr decoder(uhdr_create_decoder());
      ASSERT_NE(decoder, nullptr);
      ASSERT_EQ(
          uhdr_dec_set_out_img_format(decoder.get(), UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
          UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_dec_set_out_color_transfer(decoder.get(), UHDR_CT_LINEAR).error_code,
                UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), boost).error_code, UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);

      uhdr_raw_image_t* output = uhdr_get_decoded_image(decoder.get());
      ASSERT_NE(output, nullptr);
      EXPECT_EQ(output->cg, UHDR_CG_DISPLAY_P3);
      const auto* rgba = static_cast<const uint16_t*>(output->planes[UHDR_PLANE_PACKED]);
      ASSERT_NE(rgba, nullptr);
      if (boost == 1.0f) {
        // Independent libavif reconstruction uses a base-image bypass at exactly zero weight,
        // preserving the base despite unequal offsets. This is not an ISO conformance claim.
        for (size_t channel = 0; channel < 3; ++channel) {
          zero_weight_output[channel] = rgba[channel];
          EXPECT_NEAR(ultrahdr::halfToFloat(rgba[channel]), expected_base[channel], 0.002f);
        }
      } else {
        const double weight = std::log2(boost);
        std::array<double, 3> expected{};
        for (size_t channel = 0; channel < 3; ++channel) {
          const double map_value = std::pow(map_sample[channel], 1.0 / gamma[channel]);
          const double log_gain =
              min_log_gain[channel] + (max_log_gain[channel] - min_log_gain[channel]) * map_value;
          expected[channel] =
              (gain_base[channel] + base_offset[channel]) * std::exp2(log_gain * weight) -
              alternate_offset[channel];
        }
        if (use_base_color_space) expected = linearSrgbToDisplayP3(expected);
        for (size_t channel = 0; channel < 3; ++channel) {
          EXPECT_NEAR(ultrahdr::halfToFloat(rgba[channel]), expected[channel], 0.002f);
        }
        if (boost < 1.1f) EXPECT_NE(rgba[0], zero_weight_output[0]);
      }
    }
  }
}

TEST(JxlGainMapApiTest, AdjacentSixteenBitMapCodesCanChangeLinearReconstruction) {
  JxlFixtureOptions options;
  options.sixteen_bit_base = true;
  options.adjacent_16bit_map_signal = true;
  uhdr_gainmap_metadata_frac metadata{};
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, &metadata);
  ASSERT_FALSE(fixture.empty());
  uhdr_compressed_image_t input = asCompressedImage(&fixture);
  DecoderPtr decoder(uhdr_create_decoder());
  ASSERT_NE(decoder, nullptr);
  ASSERT_EQ(uhdr_dec_set_out_img_format(decoder.get(), UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_color_transfer(decoder.get(), UHDR_CT_LINEAR).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), 2.0f).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
  const uhdr_error_info_t decode_status = uhdr_decode(decoder.get());
  ASSERT_EQ(decode_status.error_code, UHDR_CODEC_OK) << decode_status.detail;
  uhdr_raw_image_t* output = uhdr_get_decoded_image(decoder.get());
  ASSERT_NE(output, nullptr);
  const auto* rgba = static_cast<const uint16_t*>(output->planes[UHDR_PLANE_PACKED]);
  ASSERT_NE(rgba, nullptr);

  const double base_linear = inverseTransfer(137.0 / 255.0, JXL_TRANSFER_FUNCTION_SRGB);
  const double map_low = std::pow(65534.0 / 65535.0, 100.0);
  const double expected_low = base_linear * std::exp2(map_low);
  const double expected_high = base_linear * 2.0;
  const float decoded_low = ultrahdr::halfToFloat(rgba[0]);
  const float decoded_high = ultrahdr::halfToFloat(rgba[4]);
  EXPECT_NE(rgba[0], rgba[4]);
  EXPECT_NEAR(decoded_low, expected_low, 0.001f);
  EXPECT_NEAR(decoded_high, expected_high, 0.001f);
}

TEST(JxlGainMapApiTest, ConstantDownsampledMapUsesEdgeClampingWithUnitGamma) {
  JxlFixtureOptions options;
  options.constant_1x1_map = true;
  uhdr_gainmap_metadata_frac metadata{};
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, &metadata);
  ASSERT_FALSE(fixture.empty());
  uhdr_compressed_image_t input = asCompressedImage(&fixture);
  DecoderPtr decoder(uhdr_create_decoder());
  ASSERT_NE(decoder, nullptr);
  ASSERT_EQ(uhdr_dec_set_out_img_format(decoder.get(), UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_color_transfer(decoder.get(), UHDR_CT_LINEAR).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), 2.0f).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_probe(decoder.get()).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_get_gainmap_width(decoder.get()), 1);
  EXPECT_EQ(uhdr_dec_get_gainmap_height(decoder.get()), 1);
  ASSERT_EQ(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);
  uhdr_raw_image_t* output = uhdr_get_decoded_image(decoder.get());
  ASSERT_NE(output, nullptr);
  const auto* rgba = static_cast<const uint16_t*>(output->planes[UHDR_PLANE_PACKED]);
  ASSERT_NE(rgba, nullptr);
  const double gain = std::exp2(128.0 / 255.0);
  const uint8_t base_red[] = {72, 112, 80, 144};
  for (size_t pixel = 0; pixel < 4; ++pixel) {
    const double base = inverseTransfer(base_red[pixel] / 255.0, JXL_TRANSFER_FUNCTION_SRGB);
    EXPECT_NEAR(ultrahdr::halfToFloat(rgba[pixel * 4]), base * gain, 0.002f);
  }
  // This is a local constant-map edge test, not a claim about a normative resampling contract.
}

TEST(JxlGainMapApiTest, UnsupportedProfilesHdrBaseAndResetDoNotLeakProbeState) {
  for (bool hdr_base : {false, true}) {
    JxlFixtureOptions options;
    options.hdr_base = hdr_base;
    if (!hdr_base) options.base_transfer = JXL_TRANSFER_FUNCTION_PQ;
    uhdr_gainmap_metadata_frac metadata{};
    std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, &metadata);
    ASSERT_FALSE(fixture.empty());
    uhdr_compressed_image_t input = asCompressedImage(&fixture);
    DecoderPtr decoder(uhdr_create_decoder());
    ASSERT_NE(decoder, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_dec_probe(decoder.get()).error_code, UHDR_CODEC_UNSUPPORTED_FEATURE)
        << "expected unsupported status for " << (hdr_base ? "HDR-base metadata" : "PQ base");
    EXPECT_EQ(uhdr_dec_get_gainmap_metadata(decoder.get()), nullptr);
  }

  uhdr_gainmap_metadata_frac metadata{};
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(JxlFixtureOptions{}, &metadata);
  ASSERT_FALSE(fixture.empty());
  uhdr_compressed_image_t input = asCompressedImage(&fixture);
  DecoderPtr decoder(uhdr_create_decoder());
  ASSERT_NE(decoder, nullptr);
  ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_probe(decoder.get()).error_code, UHDR_CODEC_OK);
  ASSERT_NE(uhdr_dec_get_gainmap_image(decoder.get()), nullptr);
  uhdr_reset_decoder(decoder.get());
  EXPECT_EQ(uhdr_dec_get_gainmap_image(decoder.get()), nullptr);
  EXPECT_EQ(uhdr_dec_get_gainmap_metadata(decoder.get()), nullptr);
  EXPECT_EQ(uhdr_dec_get_image_width(decoder.get()), -1);
  ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_probe(decoder.get()).error_code, UHDR_CODEC_OK);
  EXPECT_NE(uhdr_dec_get_gainmap_image(decoder.get()), nullptr);
}

TEST(JxlGainMapApiTest, RotationKeepsDecodedImageAndMapInTheSameOrientation) {
  JxlFixtureOptions options;
  uhdr_gainmap_metadata_frac metadata{};
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, &metadata);
  ASSERT_FALSE(fixture.empty());
  uhdr_compressed_image_t input = asCompressedImage(&fixture);
  DecoderPtr decoder(uhdr_create_decoder());
  ASSERT_NE(decoder, nullptr);
  ASSERT_EQ(uhdr_dec_set_out_img_format(decoder.get(), UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_color_transfer(decoder.get(), UHDR_CT_LINEAR).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), 2.0f).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_add_effect_rotate(decoder.get(), 90).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);

  uhdr_raw_image_t* output = uhdr_get_decoded_image(decoder.get());
  uhdr_raw_image_t* map_output = uhdr_get_decoded_gainmap_image(decoder.get());
  ASSERT_NE(output, nullptr);
  ASSERT_NE(map_output, nullptr);
  EXPECT_EQ(output->w, 2u);
  EXPECT_EQ(output->h, 2u);
  EXPECT_EQ(map_output->w, 2u);
  EXPECT_EQ(map_output->h, 2u);
  const auto* rgba = static_cast<const uint16_t*>(output->planes[UHDR_PLANE_PACKED]);
  const auto* map_rgba = static_cast<const uint16_t*>(map_output->planes[UHDR_PLANE_PACKED]);
  ASSERT_NE(rgba, nullptr);
  ASSERT_NE(map_rgba, nullptr);

  const double base_linear = inverseTransfer(80.0 / 255.0, JXL_TRANSFER_FUNCTION_SRGB);
  const double expected_red = base_linear * std::exp2(128.0 / 255.0);
  EXPECT_NEAR(ultrahdr::halfToFloat(rgba[0]), expected_red, 0.002f);
  const float rotated_alpha[] = {192.0f / 255.0f, 0.0f, 1.0f, 64.0f / 255.0f};
  const uint8_t rotated_map[] = {128, 0, 255, 64};
  for (size_t pixel = 0; pixel < 4; ++pixel) {
    const size_t row = pixel / 2;
    const size_t column = pixel % 2;
    const size_t output_pixel = row * output->stride[UHDR_PLANE_PACKED] + column;
    const size_t map_pixel = row * map_output->stride[UHDR_PLANE_PACKED] + column;
    EXPECT_NEAR(ultrahdr::halfToFloat(rgba[output_pixel * 4 + 3]), rotated_alpha[pixel], 0.001f);
    EXPECT_NEAR(ultrahdr::halfToFloat(map_rgba[map_pixel * 4]), rotated_map[pixel] / 255.0f,
                0.002f);
  }
}

TEST(JxlGainMapApiTest, RejectsTruncatedBundleWithoutPublishingProbeState) {
  uhdr_gainmap_metadata_frac metadata{};
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(JxlFixtureOptions{}, &metadata);
  ASSERT_GT(fixture.size(), 16u);
  fixture.resize(fixture.size() - 1);
  uhdr_compressed_image_t input = asCompressedImage(&fixture);
  DecoderPtr decoder(uhdr_create_decoder());
  ASSERT_NE(decoder, nullptr);
  ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
  EXPECT_NE(uhdr_dec_probe(decoder.get()).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_get_gainmap_metadata(decoder.get()), nullptr);
  EXPECT_EQ(uhdr_is_supported_gainmap_image(fixture.data(), fixture.size()), 0);
}

TEST(JxlGainMapApiTest, AcceptsFinalGainMapBoxWithUnknownLength) {
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(JxlFixtureOptions{}, nullptr);
  ASSERT_FALSE(fixture.empty());
  ASSERT_GT(makeFinalGainMapBoxUnknownLength(fixture, false), 0u);

  DecoderPtr decoder(uhdr_create_decoder());
  ASSERT_NE(decoder, nullptr);
  ASSERT_EQ(setFixture(decoder.get(), fixture).error_code, UHDR_CODEC_OK);
  const uhdr_error_info_t probe_status = uhdr_dec_probe(decoder.get());
  ASSERT_EQ(probe_status.error_code, UHDR_CODEC_OK) << probe_status.detail;
  const uhdr_error_info_t decode_status = uhdr_decode(decoder.get());
  EXPECT_EQ(decode_status.error_code, UHDR_CODEC_OK) << decode_status.detail;
}

TEST(JxlGainMapApiTest, ProbesAndDecodesCompressedBrobGainMapBox) {
  JxlFixtureOptions options;
  options.compress_gain_map_box = true;
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, nullptr);
  ASSERT_FALSE(fixture.empty());

  for (bool unknown_length : {false, true}) {
    SCOPED_TRACE(::testing::Message() << "unknown_length=" << unknown_length);
    if (unknown_length) ASSERT_GT(makeFinalGainMapBoxUnknownLength(fixture, true), 0u);
    DecoderPtr decoder(uhdr_create_decoder());
    ASSERT_NE(decoder, nullptr);
    ASSERT_EQ(setFixture(decoder.get(), fixture).error_code, UHDR_CODEC_OK);
    const uhdr_error_info_t probe_status = uhdr_dec_probe(decoder.get());
    ASSERT_EQ(probe_status.error_code, UHDR_CODEC_OK) << probe_status.detail;
    const uhdr_error_info_t decode_status = uhdr_decode(decoder.get());
    EXPECT_EQ(decode_status.error_code, UHDR_CODEC_OK) << decode_status.detail;
  }
}

TEST(JxlGainMapApiTest, RejectsTruncatedUnknownLengthCompressedBrobGainMapBox) {
  JxlFixtureOptions options;
  options.compress_gain_map_box = true;
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, nullptr);
  ASSERT_FALSE(fixture.empty());
  ASSERT_GT(makeFinalGainMapBoxUnknownLength(fixture, true), 0u);
  fixture.pop_back();

  DecoderPtr decoder(uhdr_create_decoder());
  ASSERT_NE(decoder, nullptr);
  ASSERT_EQ(setFixture(decoder.get(), fixture).error_code, UHDR_CODEC_OK);
  EXPECT_NE(uhdr_dec_probe(decoder.get()).error_code, UHDR_CODEC_OK);

  uhdr_reset_decoder(decoder.get());
  ASSERT_EQ(setFixture(decoder.get(), fixture).error_code, UHDR_CODEC_OK);
  EXPECT_NE(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);
}

TEST(JxlGainMapApiTest, DecodesAllChunksOfUnknownLengthGainMapBox) {
  JxlFixtureOptions options;
  options.rgb_map = true;
  options.large_rgb_map = true;
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, nullptr);
  ASSERT_FALSE(fixture.empty());
  const size_t contents_size = makeFinalGainMapBoxUnknownLength(fixture, false);
  ASSERT_GT(contents_size, kJxlTestBoxChunkBytes);

  DecoderPtr decoder(uhdr_create_decoder());
  ASSERT_NE(decoder, nullptr);
  ASSERT_EQ(setFixture(decoder.get(), fixture).error_code, UHDR_CODEC_OK);
  const uhdr_error_info_t decode_status = uhdr_decode(decoder.get());
  ASSERT_EQ(decode_status.error_code, UHDR_CODEC_OK) << decode_status.detail;

  const uhdr_raw_image_t* map = uhdr_get_decoded_gainmap_image(decoder.get());
  ASSERT_NE(map, nullptr);
  ASSERT_EQ(map->fmt, UHDR_IMG_FMT_64bppRGBAHalfFloat);
  ASSERT_EQ(map->w, kLargeRgbMapDimension);
  ASSERT_EQ(map->h, kLargeRgbMapDimension);
  ASSERT_GE(map->stride[UHDR_PLANE_PACKED], map->w);
  const auto* rgba = static_cast<const uint16_t*>(map->planes[UHDR_PLANE_PACKED]);
  ASSERT_NE(rgba, nullptr);
  const std::vector<uint8_t> expected_samples = makeLargeRgbMapSamples();
  size_t sample = 0;
  for (size_t y = 0; y < map->h; ++y) {
    const uint16_t* row = rgba + y * map->stride[UHDR_PLANE_PACKED] * 4;
    for (size_t x = 0; x < map->w; ++x) {
      for (size_t channel = 0; channel < 3; ++channel) {
        const float expected = expected_samples[sample++] / 255.0f;
        const float decoded = ultrahdr::halfToFloat(row[x * 4 + channel]);
        if (std::abs(decoded - expected) < 0.5f / 255.0f) continue;
        FAIL() << "map sample x=" << x << " y=" << y << " channel=" << channel
               << " expected=" << expected << " decoded=" << decoded;
      }
    }
  }

  fixture.resize(fixture.size() - (contents_size - kJxlTestBoxChunkBytes));
  uhdr_reset_decoder(decoder.get());
  ASSERT_EQ(setFixture(decoder.get(), fixture).error_code, UHDR_CODEC_OK);
  EXPECT_NE(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);
}

TEST(JxlGainMapApiTest, MissingAlternateEncodingInheritsP3PrimaryGamut) {
  JxlFixtureOptions options;
  options.omit_alternate_encoding = true;
  options.base_primaries = JXL_PRIMARIES_P3;
  for (bool use_base_color_space : {false, true}) {
    SCOPED_TRACE(::testing::Message() << "use_base_color_space=" << use_base_color_space);
    options.use_base_color_space = use_base_color_space;
    std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, nullptr);
    ASSERT_FALSE(fixture.empty());
    DecoderPtr decoder(uhdr_create_decoder());
    ASSERT_NE(decoder, nullptr);
    ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), 2.0f).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(setFixture(decoder.get(), fixture).error_code, UHDR_CODEC_OK);
    const uhdr_error_info_t probe_status = uhdr_dec_probe(decoder.get());
    ASSERT_EQ(probe_status.error_code, UHDR_CODEC_OK) << probe_status.detail;
    const uhdr_gainmap_metadata_t* metadata = uhdr_dec_get_gainmap_metadata(decoder.get());
    ASSERT_NE(metadata, nullptr);
    EXPECT_EQ(metadata->use_base_cg, use_base_color_space);
    const uhdr_error_info_t decode_status = uhdr_decode(decoder.get());
    ASSERT_EQ(decode_status.error_code, UHDR_CODEC_OK) << decode_status.detail;

    const uhdr_raw_image_t* output = uhdr_get_decoded_image(decoder.get());
    ASSERT_NE(output, nullptr);
    EXPECT_EQ(output->cg, UHDR_CG_DISPLAY_P3);
    ASSERT_EQ(output->fmt, UHDR_IMG_FMT_64bppRGBAHalfFloat);
    const auto* rgba = static_cast<const uint16_t*>(output->planes[UHDR_PLANE_PACKED]);
    ASSERT_NE(rgba, nullptr);
    const auto base = srgbToLinear({112.0 / 255.0, 96.0 / 255.0, 80.0 / 255.0});
    const double gain = std::exp2(64.0 / 255.0);
    for (size_t channel = 0; channel < base.size(); ++channel) {
      EXPECT_NEAR(ultrahdr::halfToFloat(rgba[4 + channel]), base[channel] * gain, 0.001f);
    }
  }
}

TEST(JxlGainMapApiTest, ResizePreservesAllBaseAndMapQuadrants) {
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(JxlFixtureOptions{}, nullptr);
  ASSERT_FALSE(fixture.empty());
  uhdr_compressed_image_t input = asCompressedImage(&fixture);
  DecoderPtr decoder(uhdr_create_decoder());
  ASSERT_NE(decoder, nullptr);
  ASSERT_EQ(uhdr_dec_set_out_img_format(decoder.get(), UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_color_transfer(decoder.get(), UHDR_CT_LINEAR).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), 2.0f).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_add_effect_resize(decoder.get(), 4, 4).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);

  const uhdr_raw_image_t* output = uhdr_get_decoded_image(decoder.get());
  const uhdr_raw_image_t* map = uhdr_get_decoded_gainmap_image(decoder.get());
  ASSERT_NE(output, nullptr);
  ASSERT_NE(map, nullptr);
  ASSERT_EQ(output->w, 4u);
  ASSERT_EQ(output->h, 4u);
  ASSERT_EQ(map->w, 4u);
  ASSERT_EQ(map->h, 4u);
  const auto* rgba = static_cast<const uint16_t*>(output->planes[UHDR_PLANE_PACKED]);
  const auto* map_rgba = static_cast<const uint16_t*>(map->planes[UHDR_PLANE_PACKED]);
  ASSERT_NE(rgba, nullptr);
  ASSERT_NE(map_rgba, nullptr);
  const uint8_t alpha[] = {0, 64, 192, 255};
  const uint8_t gain[] = {0, 64, 128, 255};
  for (unsigned y : {0u, 3u}) {
    for (unsigned x : {0u, 3u}) {
      const unsigned quadrant = (y == 0 ? 0 : 2) + (x == 0 ? 0 : 1);
      const size_t pixel = (static_cast<size_t>(y) * output->stride[UHDR_PLANE_PACKED] + x) * 4;
      const size_t map_pixel = (static_cast<size_t>(y) * map->stride[UHDR_PLANE_PACKED] + x) * 4;
      EXPECT_NEAR(ultrahdr::halfToFloat(rgba[pixel + 3]), alpha[quadrant] / 255.0f, 0.001f)
          << "x=" << x << " y=" << y;
      EXPECT_NEAR(ultrahdr::halfToFloat(map_rgba[map_pixel]), gain[quadrant] / 255.0f, 0.002f)
          << "x=" << x << " y=" << y;
    }
  }
}

TEST(JxlGainMapApiTest, LargeOddImageDecodeIsStableAfterDecoderReset) {
  JxlFixtureOptions options;
  options.image_width = 1025;
  options.image_height = 513;
  std::vector<uint8_t> fixture = makeJxlGainMapFixture(options, nullptr);
  ASSERT_FALSE(fixture.empty());
  uhdr_compressed_image_t input = asCompressedImage(&fixture);
  DecoderPtr decoder(uhdr_create_decoder());
  ASSERT_NE(decoder, nullptr);

  ASSERT_EQ(uhdr_dec_set_out_img_format(decoder.get(), UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_color_transfer(decoder.get(), UHDR_CT_LINEAR).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), 2.0f).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);

  uhdr_raw_image_t* decoded = uhdr_get_decoded_image(decoder.get());
  uhdr_raw_image_t* decoded_map = uhdr_get_decoded_gainmap_image(decoder.get());
  ASSERT_NE(decoded, nullptr);
  ASSERT_NE(decoded_map, nullptr);
  EXPECT_EQ(decoded->w, options.image_width);
  EXPECT_EQ(decoded->h, options.image_height);
  EXPECT_EQ(decoded_map->w, options.image_width);
  EXPECT_EQ(decoded_map->h, options.image_height);
  const auto* decoded_rgba = static_cast<const uint16_t*>(decoded->planes[UHDR_PLANE_PACKED]);
  const auto* decoded_map_rgba =
      static_cast<const uint16_t*>(decoded_map->planes[UHDR_PLANE_PACKED]);
  ASSERT_NE(decoded_rgba, nullptr);
  ASSERT_NE(decoded_map_rgba, nullptr);
  const uint32_t boundary_rows[] = {0, 15, 16, 511, 512};
  const uint32_t boundary_columns[] = {0, options.image_width - 1};
  for (uint32_t y : boundary_rows) {
    for (uint32_t x : boundary_columns) {
      const uint8_t map_code = static_cast<uint8_t>(13 + (x * 17 + y * 31 + (x * y) % 97) % 223);
      const size_t output_pixel = static_cast<size_t>(y) * decoded->stride[UHDR_PLANE_PACKED] + x;
      const size_t map_pixel = static_cast<size_t>(y) * decoded_map->stride[UHDR_PLANE_PACKED] + x;
      const uint8_t base_codes[] = {static_cast<uint8_t>(72 + (x * 11 + y * 7) % 140),
                                    static_cast<uint8_t>(96 + (x * 5 + y * 13) % 120),
                                    static_cast<uint8_t>(128 + (x * 3 + y * 9) % 100)};
      for (size_t channel = 0; channel < 3; ++channel) {
        const double base_linear =
            inverseTransfer(base_codes[channel] / 255.0, JXL_TRANSFER_FUNCTION_SRGB);
        const double expected = base_linear * std::exp2(map_code / 255.0);
        EXPECT_NEAR(ultrahdr::halfToFloat(decoded_rgba[output_pixel * 4 + channel]), expected,
                    0.004f)
            << "primary x=" << x << " y=" << y << " channel=" << channel;
        EXPECT_NEAR(ultrahdr::halfToFloat(decoded_map_rgba[map_pixel * 4 + channel]),
                    map_code / 255.0f, 0.002f)
            << "inspection map x=" << x << " y=" << y << " channel=" << channel;
      }
      const uint8_t alpha_code = static_cast<uint8_t>((x * 29 + y * 31) % 256);
      EXPECT_NEAR(ultrahdr::halfToFloat(decoded_rgba[output_pixel * 4 + 3]), alpha_code / 255.0f,
                  0.001f)
          << "alpha x=" << x << " y=" << y;
    }
  }
  const std::vector<uint8_t> first_primary = copyPackedRows(decoded, 8);
  const std::vector<uint8_t> first_map = copyPackedRows(decoded_map, 8);
  const size_t expected_image_bytes =
      static_cast<size_t>(options.image_width) * options.image_height * 8;
  ASSERT_EQ(first_primary.size(), expected_image_bytes);
  ASSERT_EQ(first_map.size(), expected_image_bytes);

  uhdr_reset_decoder(decoder.get());
  ASSERT_EQ(uhdr_dec_set_out_img_format(decoder.get(), UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_color_transfer(decoder.get(), UHDR_CT_LINEAR).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_max_display_boost(decoder.get(), 2.0f).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_decode(decoder.get()).error_code, UHDR_CODEC_OK);

  EXPECT_EQ(
      firstDifferentByte(copyPackedRows(uhdr_get_decoded_image(decoder.get()), 8), first_primary),
      std::numeric_limits<size_t>::max())
      << "primary output changed after decoder reset";
  EXPECT_EQ(firstDifferentByte(copyPackedRows(uhdr_get_decoded_gainmap_image(decoder.get()), 8),
                               first_map),
            std::numeric_limits<size_t>::max())
      << "inspection map changed after decoder reset";
}

}  // namespace

#else

TEST(JxlGainMapApiTest, RecognizedSignatureReturnsUnsupportedWhenFeatureIsDisabled) {
  const uint8_t signature[] = {0xff, 0x0a};
  uhdr_compressed_image_t input{};
  input.data = const_cast<uint8_t*>(signature);
  input.data_sz = sizeof(signature);
  input.capacity = sizeof(signature);
  input.cg = UHDR_CG_UNSPECIFIED;
  input.ct = UHDR_CT_UNSPECIFIED;
  input.range = UHDR_CR_UNSPECIFIED;
  std::unique_ptr<uhdr_codec_private_t, void (*)(uhdr_codec_private_t*)> decoder(
      uhdr_create_decoder(), uhdr_release_decoder);
  ASSERT_NE(decoder, nullptr);
  ASSERT_EQ(uhdr_dec_set_image(decoder.get(), &input).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_probe(decoder.get()).error_code, UHDR_CODEC_UNSUPPORTED_FEATURE);
}

#endif  // UHDR_ENABLE_JXL
