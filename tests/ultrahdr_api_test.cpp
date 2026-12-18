#if defined(__has_include)
#if __has_include("testing/base/public/gunit.h")
#include "testing/base/public/gunit.h"
#else
#include <gtest/gtest.h>
#endif
#else
#include <gtest/gtest.h>
#endif
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "ultrahdr_api.h"
#include "ultrahdr/agtm.h"
#include "ultrahdr/icc.h"
#include "ultrahdr/ultrahdrcommon.h"
#include "ultrahdr/jpegr.h"
#include "ultrahdr/gainmapmath.h"
#include "ultrahdr/gainmapmetadata.h"
#include "ultrahdr/heifultrahdr.h"
#include "ultrahdr/avifultrahdr.h"
#if defined(UHDR_ENABLE_HEIF)
#include "libheif/heif.h"
#endif

namespace ultrahdr {

static const char* kYCbCrP010FileName = "raw_p010_image.p010";
static const char* kYCbCr420FileName = "raw_yuv420_image.yuv420";
static const char* kSdrJpgFileName = "jpeg_image.jpg";
#if defined(UHDR_ENABLE_HEIF)
static const char* kHevcGainmapFileName = "gainmap_hevc_16x16.heic";
#endif
static const size_t kImageWidth = 1280;
static const size_t kImageHeight = 720;

static bool loadFile(const char* filename, std::vector<uint8_t>& buffer) {
  std::vector<std::string> candidates = {
      filename,
      std::string("third_party/libultrahdr/tests/data/") + filename,
      std::string("tests/data/") + filename,
      std::string("./data/") + filename,
      std::string("data/") + filename,
      std::string("../tests/data/") + filename,
  };
  for (const auto& path : candidates) {
    std::ifstream stream(path, std::ios::binary);
    if (stream.is_open()) {
      stream.seekg(0, std::ios::end);
      size_t size = stream.tellg();
      stream.seekg(0, std::ios::beg);
      buffer.resize(size);
      stream.read(reinterpret_cast<char*>(buffer.data()), size);
      if (stream.good()) return true;
    }
  }
  return false;
}

static bool readMpfU16ForTest(const std::vector<uint8_t>& data, size_t offset, bool big_endian,
                              uint16_t* value) {
  if (offset > data.size() || data.size() - offset < 2) return false;
  *value = big_endian ? static_cast<uint16_t>((data[offset] << 8) | data[offset + 1])
                      : static_cast<uint16_t>(data[offset] | (data[offset + 1] << 8));
  return true;
}

static bool readMpfU32ForTest(const std::vector<uint8_t>& data, size_t offset, bool big_endian,
                              uint32_t* value) {
  if (offset > data.size() || data.size() - offset < 4) return false;
  if (big_endian) {
    *value = (static_cast<uint32_t>(data[offset]) << 24) |
             (static_cast<uint32_t>(data[offset + 1]) << 16) |
             (static_cast<uint32_t>(data[offset + 2]) << 8) | data[offset + 3];
  } else {
    *value = data[offset] | (static_cast<uint32_t>(data[offset + 1]) << 8) |
             (static_cast<uint32_t>(data[offset + 2]) << 16) |
             (static_cast<uint32_t>(data[offset + 3]) << 24);
  }
  return true;
}

static void writeMpfU16ForTest(std::vector<uint8_t>& data, size_t offset, bool big_endian,
                               uint16_t value) {
  data[offset] = static_cast<uint8_t>(value >> (big_endian ? 8 : 0));
  data[offset + 1] = static_cast<uint8_t>(value >> (big_endian ? 0 : 8));
}

static void writeMpfU32ForTest(std::vector<uint8_t>& data, size_t offset, bool big_endian,
                               uint32_t value) {
  for (int i = 0; i < 4; ++i) {
    const int shift = big_endian ? 24 - 8 * i : 8 * i;
    data[offset + i] = static_cast<uint8_t>(value >> shift);
  }
}

struct MpfEntryLocations {
  bool big_endian;
  size_t signature;
  size_t ifd;
  size_t number_of_images_tag;
  size_t mp_entry_tag;
  size_t mp_entry_value;
  size_t version_id;
  size_t version_type;
  size_t version_count;
  size_t version_value;
  size_t count;
  size_t primary_attributes;
  size_t primary_offset;
  size_t secondary_attributes;
  size_t secondary_offset;
};

static bool findMpfEntryLocations(const std::vector<uint8_t>& data, MpfEntryLocations* locations) {
  const uint8_t signature[] = {'M', 'P', 'F', 0};
  const auto found =
      std::search(data.begin(), data.end(), std::begin(signature), std::end(signature));
  if (found == data.end()) return false;
  const size_t signature_offset = static_cast<size_t>(found - data.begin());
  const size_t tiff = signature_offset + sizeof signature;
  if (tiff > data.size() || data.size() - tiff < 8) return false;
  const bool big_endian = data[tiff] == 'M' && data[tiff + 1] == 'M';
  if (!big_endian && !(data[tiff] == 'I' && data[tiff + 1] == 'I')) return false;

  uint32_t ifd_relative_offset = 0;
  if (!readMpfU32ForTest(data, tiff + 4, big_endian, &ifd_relative_offset) ||
      ifd_relative_offset > data.size() - tiff) {
    return false;
  }
  const size_t ifd = tiff + ifd_relative_offset;
  uint16_t tag_count = 0;
  if (!readMpfU16ForTest(data, ifd, big_endian, &tag_count)) return false;
  bool found_version = false;
  bool found_number_of_images = false;
  bool found_entries = false;
  locations->big_endian = big_endian;
  locations->signature = signature_offset;
  locations->ifd = ifd;
  for (uint16_t i = 0; i < tag_count; ++i) {
    const size_t tag = ifd + 2 + 12 * i;
    uint16_t id = 0;
    uint32_t entries_offset = 0;
    if (!readMpfU16ForTest(data, tag, big_endian, &id) ||
        !readMpfU32ForTest(data, tag + 8, big_endian, &entries_offset)) {
      return false;
    }
    if (id == 0xb000) {
      locations->version_id = tag;
      locations->version_type = tag + 2;
      locations->version_count = tag + 4;
      locations->version_value = tag + 8;
      found_version = true;
      continue;
    }
    if (id == 0xb001) {
      locations->number_of_images_tag = tag;
      found_number_of_images = true;
      continue;
    }
    if (id != 0xb002) continue;
    if (entries_offset > data.size() - tiff || data.size() - (tiff + entries_offset) < 32) {
      return false;
    }
    const size_t entries = tiff + entries_offset;
    locations->count = tag + 4;
    locations->mp_entry_tag = tag;
    locations->mp_entry_value = tag + 8;
    locations->primary_attributes = entries;
    locations->primary_offset = entries + 8;
    locations->secondary_attributes = entries + 16;
    locations->secondary_offset = entries + 24;
    found_entries = true;
  }
  return found_version && found_number_of_images && found_entries;
}

static bool insertDuplicateMpfTag(std::vector<uint8_t>& data, uint16_t tag_id) {
  MpfEntryLocations locations;
  if (!findMpfEntryLocations(data, &locations) || locations.signature < 2) return false;

  uint16_t tag_count = 0;
  uint16_t app2_length = 0;
  uint32_t entries_offset = 0;
  uint32_t secondary_offset = 0;
  if (!readMpfU16ForTest(data, locations.ifd, locations.big_endian, &tag_count) ||
      !readMpfU16ForTest(data, locations.signature - 2, true, &app2_length) ||
      !readMpfU32ForTest(data, locations.mp_entry_value, locations.big_endian, &entries_offset) ||
      !readMpfU32ForTest(data, locations.secondary_offset, locations.big_endian,
                         &secondary_offset)) {
    return false;
  }
  const size_t source_tag =
      tag_id == 0xb001 ? locations.number_of_images_tag : locations.mp_entry_tag;
  const size_t insertion = locations.ifd + 2 + static_cast<size_t>(tag_count) * 12;
  if (source_tag > data.size() || data.size() - source_tag < 12 || insertion > data.size() ||
      app2_length > UINT16_MAX - 12) {
    return false;
  }

  const std::vector<uint8_t> duplicate(data.begin() + source_tag, data.begin() + source_tag + 12);
  data.insert(data.begin() + insertion, duplicate.begin(), duplicate.end());
  writeMpfU16ForTest(data, locations.ifd, locations.big_endian, tag_count + 1);
  writeMpfU16ForTest(data, locations.signature - 2, true, app2_length + 12);
  writeMpfU32ForTest(data, locations.mp_entry_value, locations.big_endian, entries_offset + 12);
  if (tag_id == 0xb002) {
    writeMpfU32ForTest(data, insertion + 8, locations.big_endian, entries_offset + 12);
  }
  writeMpfU32ForTest(data, locations.secondary_offset + 12, locations.big_endian,
                     secondary_offset + 12);
  return true;
}

#if defined(UHDR_ENABLE_HEIF)
static void expectSupportedHeifGainmap(const void* data, size_t size, bool decoder_available) {
#if defined(UHDR_HAS_HEIF_ITEM_API)
  EXPECT_EQ(uhdr_is_supported_gainmap_image(data, size), decoder_available ? 1 : 0);
#else
  // The legacy HEIF gain-map APIs keep encode/decode coverage available, but routing requires
  // the optional item-inspection API. The documented fallback is an unsupported routing result.
  EXPECT_EQ(uhdr_is_supported_gainmap_image(data, size), 0);
  (void)decoder_available;
#endif
}

static heif_error writeHeifToVector([[maybe_unused]] heif_context* context, const void* data,
                                    size_t size, void* userdata) {
  auto* output = static_cast<std::vector<uint8_t>*>(userdata);
  const uint8_t* bytes = static_cast<const uint8_t*>(data);
  output->insert(output->end(), bytes, bytes + size);
  return {heif_error_Ok, heif_suberror_Unspecified, nullptr};
}

static bool encodeOrdinaryAvif(std::vector<uint8_t>& output) {
  constexpr int width = 16;
  constexpr int height = 16;
  heif_context* context = heif_context_alloc();
  heif_image* image = nullptr;
  heif_encoder* encoder = nullptr;
  heif_image_handle* handle = nullptr;
  bool success = false;
  if (context == nullptr) return false;

  if (heif_image_create(width, height, heif_colorspace_YCbCr, heif_chroma_420, &image).code !=
          heif_error_Ok ||
      heif_image_add_plane(image, heif_channel_Y, width, height, 8).code != heif_error_Ok ||
      heif_image_add_plane(image, heif_channel_Cb, width / 2, height / 2, 8).code !=
          heif_error_Ok ||
      heif_image_add_plane(image, heif_channel_Cr, width / 2, height / 2, 8).code !=
          heif_error_Ok) {
    goto cleanup;
  }
  for (const heif_channel channel : {heif_channel_Y, heif_channel_Cb, heif_channel_Cr}) {
    int stride = 0;
    uint8_t* plane = heif_image_get_plane(image, channel, &stride);
    const int plane_height = channel == heif_channel_Y ? height : height / 2;
    if (plane == nullptr || stride <= 0) goto cleanup;
    std::fill(plane, plane + stride * plane_height, 128);
  }
  if (heif_context_get_encoder_for_format(context, heif_compression_AV1, &encoder).code !=
          heif_error_Ok ||
      heif_context_encode_image(context, image, encoder, nullptr, &handle).code != heif_error_Ok) {
    goto cleanup;
  }
  {
    heif_writer writer{1, writeHeifToVector};
    success = heif_context_write(context, &writer, &output).code == heif_error_Ok;
  }

cleanup:
  if (handle != nullptr) heif_image_handle_release(handle);
  if (encoder != nullptr) heif_encoder_release(encoder);
  if (image != nullptr) heif_image_release(image);
  heif_context_free(context);
  return success;
}

using HeifContextPtr = std::unique_ptr<heif_context, decltype(&heif_context_free)>;
using HeifEncoderPtr = std::unique_ptr<heif_encoder, decltype(&heif_encoder_release)>;
using HeifImagePtr = std::unique_ptr<heif_image, decltype(&heif_image_release)>;
using HeifHandlePtr =
    std::unique_ptr<heif_image_handle, decltype(&heif_image_handle_release)>;
using HeifOptionsPtr =
    std::unique_ptr<heif_encoding_options, decltype(&heif_encoding_options_free)>;
using HeifProfilePtr =
    std::unique_ptr<heif_color_profile_nclx, decltype(&heif_nclx_color_profile_free)>;

static bool fillHeifPlane(heif_image* image, heif_channel channel, int width, int height,
                          uint8_t value) {
  int stride = 0;
  uint8_t* plane = heif_image_get_plane(image, channel, &stride);
  if (plane == nullptr || stride < width) return false;
  for (int y = 0; y < height; ++y) {
    std::fill(plane + y * stride, plane + y * stride + width, value);
  }
  return true;
}

static HeifProfilePtr makeNclxProfile(uint16_t primaries, uint16_t transfer, uint16_t matrix) {
  HeifProfilePtr profile(heif_nclx_color_profile_alloc(), heif_nclx_color_profile_free);
  if (profile == nullptr ||
      heif_nclx_color_profile_set_color_primaries(profile.get(), primaries).code !=
          heif_error_Ok ||
      heif_nclx_color_profile_set_transfer_characteristics(profile.get(), transfer).code !=
          heif_error_Ok ||
      heif_nclx_color_profile_set_matrix_coefficients(profile.get(), matrix).code !=
          heif_error_Ok) {
    return HeifProfilePtr(nullptr, heif_nclx_color_profile_free);
  }
  profile->full_range_flag = 1;
  return profile;
}

static bool encodeGainmapSideAlphaAvif(std::vector<uint8_t>& output) {
  constexpr int base_width = 64;
  constexpr int base_height = 64;
  constexpr int gainmap_width = 32;
  constexpr int gainmap_height = 32;

  HeifContextPtr context(heif_context_alloc(), heif_context_free);
  if (context == nullptr) return false;

  heif_image* base_raw = nullptr;
  if (heif_image_create(base_width, base_height, heif_colorspace_YCbCr, heif_chroma_420,
                        &base_raw)
              .code != heif_error_Ok) {
    return false;
  }
  HeifImagePtr base(base_raw, heif_image_release);
  if (heif_image_add_plane(base.get(), heif_channel_Y, base_width, base_height, 8).code !=
          heif_error_Ok ||
      heif_image_add_plane(base.get(), heif_channel_Cb, base_width / 2, base_height / 2, 8)
              .code != heif_error_Ok ||
      heif_image_add_plane(base.get(), heif_channel_Cr, base_width / 2, base_height / 2, 8)
              .code != heif_error_Ok ||
      !fillHeifPlane(base.get(), heif_channel_Y, base_width, base_height, 128) ||
      !fillHeifPlane(base.get(), heif_channel_Cb, base_width / 2, base_height / 2, 128) ||
      !fillHeifPlane(base.get(), heif_channel_Cr, base_width / 2, base_height / 2, 128)) {
    return false;
  }

  heif_image* gainmap_raw = nullptr;
  if (heif_image_create(gainmap_width, gainmap_height, heif_colorspace_monochrome,
                        heif_chroma_monochrome, &gainmap_raw)
              .code != heif_error_Ok) {
    return false;
  }
  HeifImagePtr gainmap(gainmap_raw, heif_image_release);
  if (heif_image_add_plane(gainmap.get(), heif_channel_Y, gainmap_width, gainmap_height, 8)
              .code != heif_error_Ok ||
      heif_image_add_plane(gainmap.get(), heif_channel_Alpha, gainmap_width, gainmap_height, 8)
              .code != heif_error_Ok ||
      !fillHeifPlane(gainmap.get(), heif_channel_Y, gainmap_width, gainmap_height, 96) ||
      !fillHeifPlane(gainmap.get(), heif_channel_Alpha, gainmap_width, gainmap_height, 128)) {
    return false;
  }
  heif_image_set_premultiplied_alpha(gainmap.get(), 0);

  HeifProfilePtr base_profile =
      makeNclxProfile(heif_color_primaries_ITU_R_BT_709_5,
                      heif_transfer_characteristic_ITU_R_BT_709_5,
                      heif_matrix_coefficients_ITU_R_BT_709_5);
  HeifProfilePtr gainmap_profile =
      makeNclxProfile(heif_color_primaries_unspecified, heif_transfer_characteristic_unspecified,
                      heif_matrix_coefficients_ITU_R_BT_601_6);
  HeifProfilePtr derived_profile =
      makeNclxProfile(heif_color_primaries_ITU_R_BT_2020_2_and_2100_0,
                      heif_transfer_characteristic_ITU_R_BT_2100_0_HLG,
                      heif_matrix_coefficients_ITU_R_BT_2020_2_non_constant_luminance);
  if (base_profile == nullptr || gainmap_profile == nullptr || derived_profile == nullptr ||
      heif_image_set_nclx_color_profile(base.get(), base_profile.get()).code != heif_error_Ok ||
      heif_image_set_nclx_color_profile(gainmap.get(), gainmap_profile.get()).code !=
          heif_error_Ok) {
    return false;
  }

  heif_encoder* encoder_raw = nullptr;
  if (heif_context_get_encoder_for_format(context.get(), heif_compression_AV1, &encoder_raw)
              .code != heif_error_Ok) {
    return false;
  }
  HeifEncoderPtr encoder(encoder_raw, heif_encoder_release);
  if (heif_encoder_set_lossy_quality(encoder.get(), 100).code != heif_error_Ok) return false;

  HeifOptionsPtr options(heif_encoding_options_alloc(), heif_encoding_options_free);
  if (options == nullptr) return false;
  options->save_alpha_channel = 1;
  options->output_nclx_profile = base_profile.get();

  heif_image_handle* base_handle_raw = nullptr;
  if (heif_context_encode_image(context.get(), base.get(), encoder.get(), options.get(),
                                &base_handle_raw)
              .code != heif_error_Ok) {
    return false;
  }
  HeifHandlePtr base_handle(base_handle_raw, heif_image_handle_release);

  uhdr_gainmap_metadata_frac metadata;
  metadata.alternateHdrHeadroomN = 2;
  std::vector<uint8_t> iso_metadata;
  if (uhdr_gainmap_metadata_frac::encodeGainmapMetadata(&metadata, iso_metadata).error_code !=
      UHDR_CODEC_OK) {
    return false;
  }

  options->output_nclx_profile = gainmap_profile.get();
  if (heif_encoder_set_lossy_quality(encoder.get(), 100).code != heif_error_Ok) return false;
  heif_image_handle* gainmap_handle_raw = nullptr;
  if (heif_context_encode_gain_map_image(
          context.get(), base_handle.get(), encoder.get(), gainmap.get(), options.get(),
          iso_metadata.data(), static_cast<int>(iso_metadata.size()), derived_profile.get(),
          &gainmap_handle_raw)
          .code != heif_error_Ok) {
    return false;
  }
  HeifHandlePtr gainmap_handle(gainmap_handle_raw, heif_image_handle_release);

  heif_writer writer{1, writeHeifToVector};
  return heif_context_write(context.get(), &writer, &output).code == heif_error_Ok &&
         !output.empty();
}

static void expectGainMapsEqual(const uhdr_raw_image_t* expected,
                                const uhdr_raw_image_t* actual) {
  ASSERT_NE(expected, nullptr);
  ASSERT_NE(actual, nullptr);
  ASSERT_EQ(actual->fmt, expected->fmt);
  ASSERT_EQ(actual->w, expected->w);
  ASSERT_EQ(actual->h, expected->h);

  const size_t bytes_per_pixel =
      expected->fmt == UHDR_IMG_FMT_8bppYCbCr400 ? 1 : 4;
  const size_t row_bytes = expected->w * bytes_per_pixel;
  const auto* expected_data = static_cast<const uint8_t*>(expected->planes[UHDR_PLANE_PACKED]);
  const auto* actual_data = static_cast<const uint8_t*>(actual->planes[UHDR_PLANE_PACKED]);
  for (unsigned row = 0; row < expected->h; ++row) {
    ASSERT_EQ(0, memcmp(expected_data + row * expected->stride[UHDR_PLANE_PACKED] * bytes_per_pixel,
                        actual_data + row * actual->stride[UHDR_PLANE_PACKED] * bytes_per_pixel,
                        row_bytes))
        << "gain map differs at row " << row;
  }
}
#endif

class UltraHdrApiTest : public ::testing::Test {
 protected:
  void SetUp() override {
    ASSERT_TRUE(loadFile(kYCbCrP010FileName, mP010Data));
    ASSERT_TRUE(loadFile(kYCbCr420FileName, mYuv420Data));
    ASSERT_TRUE(loadFile(kSdrJpgFileName, mSdrJpgData));

    // Setup HDR raw image descriptor (P010, HLG, BT2100)
    mHdrRaw.fmt = UHDR_IMG_FMT_24bppYCbCrP010;
    mHdrRaw.cg = UHDR_CG_BT_2100;
    mHdrRaw.ct = UHDR_CT_HLG;
    mHdrRaw.range = UHDR_CR_FULL_RANGE;
    mHdrRaw.w = kImageWidth;
    mHdrRaw.h = kImageHeight;
    mHdrRaw.planes[UHDR_PLANE_Y] = mP010Data.data();
    mHdrRaw.planes[UHDR_PLANE_UV] = mP010Data.data() + kImageWidth * kImageHeight * 2;
    mHdrRaw.stride[UHDR_PLANE_Y] = kImageWidth;
    mHdrRaw.stride[UHDR_PLANE_UV] = kImageWidth;

    // Setup SDR raw image descriptor (YUV420, sRGB, BT709)
    mSdrRaw.fmt = UHDR_IMG_FMT_12bppYCbCr420;
    mSdrRaw.cg = UHDR_CG_BT_709;
    mSdrRaw.ct = UHDR_CT_SRGB;
    mSdrRaw.range = UHDR_CR_FULL_RANGE;
    mSdrRaw.w = kImageWidth;
    mSdrRaw.h = kImageHeight;
    mSdrRaw.planes[UHDR_PLANE_Y] = mYuv420Data.data();
    mSdrRaw.planes[UHDR_PLANE_U] = mYuv420Data.data() + kImageWidth * kImageHeight;
    mSdrRaw.planes[UHDR_PLANE_V] = mYuv420Data.data() + kImageWidth * kImageHeight * 5 / 4;
    mSdrRaw.stride[UHDR_PLANE_Y] = kImageWidth;
    mSdrRaw.stride[UHDR_PLANE_U] = kImageWidth / 2;
    mSdrRaw.stride[UHDR_PLANE_V] = kImageWidth / 2;

    // Setup SDR compressed image descriptor (JPEG)
    mSdrCompressed.data = mSdrJpgData.data();
    mSdrCompressed.data_sz = mSdrJpgData.size();
    mSdrCompressed.capacity = mSdrJpgData.size();
    mSdrCompressed.cg = UHDR_CG_BT_709;
    mSdrCompressed.ct = UHDR_CT_SRGB;
    mSdrCompressed.range = UHDR_CR_FULL_RANGE;
  }

  std::vector<uint8_t> mP010Data;
  std::vector<uint8_t> mYuv420Data;
  std::vector<uint8_t> mSdrJpgData;
  uhdr_raw_image_t mHdrRaw{};
  uhdr_raw_image_t mSdrRaw{};
  uhdr_compressed_image_t mSdrCompressed{};
};

#if defined(UHDR_ENABLE_HEIF)
static heif_transfer_characteristics getPrimaryImageTransfer(
    const uhdr_compressed_image_t* image) {
  heif_transfer_characteristics transfer = heif_transfer_characteristic_unspecified;
  heif_context* context = heif_context_alloc();
  if (context == nullptr) {
    ADD_FAILURE() << "failed to allocate libheif context";
    return transfer;
  }

  heif_image_handle* primary_handle = nullptr;
  heif_color_profile_nclx* nclx = nullptr;
  heif_error error =
      heif_context_read_from_memory_without_copy(context, image->data, image->data_sz, nullptr);
  if (error.code != heif_error_Ok) {
    ADD_FAILURE() << "failed to parse encoded image";
    goto CleanUp;
  }
  error = heif_context_get_primary_image_handle(context, &primary_handle);
  if (error.code != heif_error_Ok) {
    ADD_FAILURE() << "failed to get primary image";
    goto CleanUp;
  }
  error = heif_image_handle_get_nclx_color_profile(primary_handle, &nclx);
  if (error.code != heif_error_Ok) {
    ADD_FAILURE() << "failed to get primary image nclx profile";
    goto CleanUp;
  }
  transfer = nclx->transfer_characteristics;

CleanUp:
  if (nclx != nullptr) heif_nclx_color_profile_free(nclx);
  if (primary_handle != nullptr) heif_image_handle_release(primary_handle);
  heif_context_free(context);
  return transfer;
}
#endif

TEST_F(UltraHdrApiTest, RoutingProbeRejectsInvalidInputAndOrdinaryJpeg) {
  EXPECT_EQ(uhdr_is_supported_gainmap_image(nullptr, 1), 0);
  EXPECT_EQ(uhdr_is_supported_gainmap_image(mSdrJpgData.data(), 0), 0);
  EXPECT_EQ(is_uhdr_image(mSdrJpgData.data(), static_cast<int>(mSdrJpgData.size())), 0);
  EXPECT_EQ(uhdr_is_supported_gainmap_image(mSdrJpgData.data(), mSdrJpgData.size()), 0);

  const uint8_t truncated_jpeg[] = {0xff, 0xd8, 0xff};
  EXPECT_EQ(uhdr_is_supported_gainmap_image(truncated_jpeg, sizeof truncated_jpeg), 0);
}

TEST_F(UltraHdrApiTest, InvalidCompressedImageIntentDoesNotMutateEncoder) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);
  auto* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  ASSERT_NE(handle, nullptr);

  uhdr_error_info_t status = uhdr_enc_set_compressed_image(
      enc, &mSdrCompressed, static_cast<uhdr_img_label_t>(999));

  EXPECT_EQ(UHDR_CODEC_INVALID_PARAM, status.error_code) << status.detail;
  EXPECT_TRUE(handle->m_compressed_images.empty());
  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, InvalidTargetBrightnessDoesNotMutateEncoder) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);
  auto* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  ASSERT_NE(handle, nullptr);

  ASSERT_EQ(UHDR_CODEC_OK, uhdr_enc_set_target_display_peak_brightness(enc, 1000.0f).error_code);
  ASSERT_FLOAT_EQ(1000.0f, handle->m_target_disp_max_brightness);

  uhdr_error_info_t status = uhdr_enc_set_target_display_peak_brightness(
      enc, std::numeric_limits<float>::quiet_NaN());

  EXPECT_EQ(UHDR_CODEC_INVALID_PARAM, status.error_code) << status.detail;
  EXPECT_FLOAT_EQ(1000.0f, handle->m_target_disp_max_brightness);
  uhdr_release_encoder(enc);
}

// A valid min/max content boost range that does not overlap the computed gains must still produce
// metadata with min <= max, so that the encoded stream can be probed by the library itself.
TEST(UltraHdrContentBoostTest, NonOverlappingBoostRangeKeepsComputedRange) {
  constexpr unsigned width = 16;
  constexpr unsigned height = 16;
  // Bright HDR intent against a dimmer SDR intent: every gain is well above log2(1.5).
  std::vector<uint32_t> hdr_pixels(static_cast<size_t>(width) * height,
                                   900u | (900u << 10) | (900u << 20) | (3u << 30));
  std::vector<uint8_t> sdr_pixels(static_cast<size_t>(width) * height * 4, 200);
  for (size_t i = 3; i < sdr_pixels.size(); i += 4) sdr_pixels[i] = 255;

  // Encodes the images, checks that the stream is accepted by the library's own decoder and
  // returns its gain map metadata.
  auto encode_and_probe = [&](bool multichannel, bool set_range, float min_boost, float max_boost,
                              uhdr_gainmap_metadata_t* out) {
    uhdr_raw_image_t hdr{};
    hdr.fmt = UHDR_IMG_FMT_32bppRGBA1010102;
    hdr.cg = UHDR_CG_BT_2100;
    hdr.ct = UHDR_CT_PQ;
    hdr.range = UHDR_CR_FULL_RANGE;
    hdr.w = width;
    hdr.h = height;
    hdr.planes[UHDR_PLANE_PACKED] = hdr_pixels.data();
    hdr.stride[UHDR_PLANE_PACKED] = width;

    uhdr_raw_image_t sdr{};
    sdr.fmt = UHDR_IMG_FMT_32bppRGBA8888;
    sdr.cg = UHDR_CG_BT_709;
    sdr.ct = UHDR_CT_SRGB;
    sdr.range = UHDR_CR_FULL_RANGE;
    sdr.w = width;
    sdr.h = height;
    sdr.planes[UHDR_PLANE_PACKED] = sdr_pixels.data();
    sdr.stride[UHDR_PLANE_PACKED] = width;

    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(UHDR_CODEC_OK, uhdr_enc_set_raw_image(enc, &hdr, UHDR_HDR_IMG).error_code);
    ASSERT_EQ(UHDR_CODEC_OK, uhdr_enc_set_raw_image(enc, &sdr, UHDR_SDR_IMG).error_code);
    ASSERT_EQ(UHDR_CODEC_OK,
              uhdr_enc_set_using_multi_channel_gainmap(enc, multichannel).error_code);
    if (set_range) {
      ASSERT_EQ(UHDR_CODEC_OK,
                uhdr_enc_set_min_max_content_boost(enc, min_boost, max_boost).error_code);
    }
    uhdr_error_info_t status = uhdr_encode(enc);
    ASSERT_EQ(UHDR_CODEC_OK, status.error_code) << status.detail;
    uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
    ASSERT_NE(output, nullptr);

    EXPECT_EQ(1, uhdr_is_supported_gainmap_image(output->data, output->data_sz));
    uhdr_codec_private_t* dec = uhdr_create_decoder();
    ASSERT_NE(dec, nullptr);
    ASSERT_EQ(UHDR_CODEC_OK, uhdr_dec_set_image(dec, output).error_code);
    status = uhdr_dec_probe(dec);
    EXPECT_EQ(UHDR_CODEC_OK, status.error_code) << status.detail;
    if (status.error_code == UHDR_CODEC_OK) {
      uhdr_gainmap_metadata_t* metadata = uhdr_dec_get_gainmap_metadata(dec);
      ASSERT_NE(metadata, nullptr);
      *out = *metadata;
    }
    uhdr_release_decoder(dec);
    uhdr_release_encoder(enc);
  };

  const struct {
    float min_boost;
    float max_boost;
    bool overlaps_computed_range;
  } ranges[] = {{1.0f, 1.5f, false}, {0.5f, 1.0f, false}, {1.0f, 32.0f, true}};

  for (bool multichannel : {false, true}) {
    uhdr_gainmap_metadata_t reference{};
    ASSERT_NO_FATAL_FAILURE(encode_and_probe(multichannel, false, 0.0f, 0.0f, &reference));
    for (const auto& range : ranges) {
      SCOPED_TRACE(testing::Message() << "boost [" << range.min_boost << ", " << range.max_boost
                                      << "], multichannel " << multichannel);
      uhdr_gainmap_metadata_t metadata{};
      ASSERT_NO_FATAL_FAILURE(
          encode_and_probe(multichannel, true, range.min_boost, range.max_boost, &metadata));
      for (int i = 0; i < 3; i++) {
        EXPECT_LE(metadata.min_content_boost[i], metadata.max_content_boost[i]);
        if (!range.overlaps_computed_range) {
          // A recommendation that does not overlap the computed range is ignored.
          EXPECT_FLOAT_EQ(reference.min_content_boost[i], metadata.min_content_boost[i]);
          EXPECT_FLOAT_EQ(reference.max_content_boost[i], metadata.max_content_boost[i]);
        }
      }
    }
  }
}

// ============================================================================
// JPEG Tests (API-0 through API-4)
// ============================================================================

TEST_F(UltraHdrApiTest, JpegEncodeApi0AndDecode) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);

  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_JPG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_quality(enc, 90, UHDR_BASE_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_quality(enc, 90, UHDR_GAIN_MAP_IMG).error_code, UHDR_CODEC_OK);

  ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
  uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
  ASSERT_NE(output, nullptr);
  ASSERT_GT(output->data_sz, 0u);
  EXPECT_EQ(is_uhdr_image(output->data, static_cast<int>(output->data_sz)), 1);
  EXPECT_EQ(uhdr_is_supported_gainmap_image(output->data, output->data_sz), 1);

  std::vector<uint8_t> broken_association(static_cast<uint8_t*>(output->data),
                                          static_cast<uint8_t*>(output->data) + output->data_sz);
  MpfEntryLocations locations;
  ASSERT_TRUE(findMpfEntryLocations(broken_association, &locations));
  uint32_t secondary_offset = 0;
  ASSERT_TRUE(readMpfU32ForTest(broken_association, locations.secondary_offset,
                                locations.big_endian, &secondary_offset));
  writeMpfU32ForTest(broken_association, locations.secondary_offset, locations.big_endian,
                     secondary_offset + 1);
  // is_uhdr_image() retains its historical decoder-probe behavior. The stricter MPF association
  // check belongs to the new routing predicate.
  EXPECT_EQ(is_uhdr_image(broken_association.data(), static_cast<int>(broken_association.size())),
            1);
  EXPECT_EQ(uhdr_is_supported_gainmap_image(broken_association.data(), broken_association.size()),
            0);

  std::vector<uint8_t> malformed_table(static_cast<uint8_t*>(output->data),
                                       static_cast<uint8_t*>(output->data) + output->data_sz);
  ASSERT_TRUE(findMpfEntryLocations(malformed_table, &locations));
  writeMpfU32ForTest(malformed_table, locations.count, locations.big_endian, 0xffffffffu);
  EXPECT_EQ(is_uhdr_image(malformed_table.data(), static_cast<int>(malformed_table.size())), 1);
  EXPECT_EQ(uhdr_is_supported_gainmap_image(malformed_table.data(), malformed_table.size()), 0);

  std::vector<uint8_t> displaced_signature(static_cast<uint8_t*>(output->data),
                                           static_cast<uint8_t*>(output->data) + output->data_sz);
  ASSERT_TRUE(findMpfEntryLocations(displaced_signature, &locations));
  ASSERT_GE(locations.signature, 2u);
  uint16_t app2_length = 0;
  ASSERT_TRUE(readMpfU16ForTest(displaced_signature, locations.signature - 2, true, &app2_length));
  displaced_signature[locations.signature + 3] = 'x';
  const size_t displaced_mpf_offset = locations.signature + 4;
  displaced_signature.insert(displaced_signature.begin() + displaced_mpf_offset, 4, uint8_t{0});
  displaced_signature[displaced_mpf_offset] = 'M';
  displaced_signature[displaced_mpf_offset + 1] = 'P';
  displaced_signature[displaced_mpf_offset + 2] = 'F';
  writeMpfU16ForTest(displaced_signature, locations.signature - 2, true, app2_length + 4);
  EXPECT_EQ(is_uhdr_image(displaced_signature.data(), static_cast<int>(displaced_signature.size())),
            1);
  EXPECT_EQ(
      uhdr_is_supported_gainmap_image(displaced_signature.data(), displaced_signature.size()), 0);

  for (const uint16_t duplicate_tag : {uint16_t{0xb001}, uint16_t{0xb002}}) {
    std::vector<uint8_t> duplicate_mandatory_tag(
        static_cast<uint8_t*>(output->data),
        static_cast<uint8_t*>(output->data) + output->data_sz);
    ASSERT_TRUE(insertDuplicateMpfTag(duplicate_mandatory_tag, duplicate_tag));
    EXPECT_EQ(is_uhdr_image(duplicate_mandatory_tag.data(),
                            static_cast<int>(duplicate_mandatory_tag.size())),
              1);
    EXPECT_EQ(uhdr_is_supported_gainmap_image(duplicate_mandatory_tag.data(),
                                              duplicate_mandatory_tag.size()),
              0);
  }

  ASSERT_TRUE(findMpfEntryLocations(malformed_table, &locations));
  struct VersionMutation {
    size_t offset;
    bool is_u16;
  };
  for (const VersionMutation mutation : {
           VersionMutation{locations.version_id, true},
           VersionMutation{locations.version_type, true},
           VersionMutation{locations.version_count, false},
           VersionMutation{locations.version_value, false},
       }) {
    std::vector<uint8_t> malformed_version(static_cast<uint8_t*>(output->data),
                                           static_cast<uint8_t*>(output->data) + output->data_sz);
    if (mutation.is_u16) {
      writeMpfU16ForTest(malformed_version, mutation.offset, locations.big_endian, 0);
    } else {
      writeMpfU32ForTest(malformed_version, mutation.offset, locations.big_endian, 0);
    }
    EXPECT_EQ(is_uhdr_image(malformed_version.data(), static_cast<int>(malformed_version.size())),
              1);
    EXPECT_EQ(uhdr_is_supported_gainmap_image(malformed_version.data(), malformed_version.size()),
              0);
  }

  for (const size_t invalid_field :
       {locations.primary_attributes, locations.primary_offset, locations.secondary_attributes}) {
    std::vector<uint8_t> malformed_entry(static_cast<uint8_t*>(output->data),
                                         static_cast<uint8_t*>(output->data) + output->data_sz);
    ASSERT_TRUE(findMpfEntryLocations(malformed_entry, &locations));
    writeMpfU32ForTest(malformed_entry, invalid_field, locations.big_endian, 1);
    EXPECT_EQ(is_uhdr_image(malformed_entry.data(), static_cast<int>(malformed_entry.size())), 1);
    EXPECT_EQ(uhdr_is_supported_gainmap_image(malformed_entry.data(), malformed_entry.size()), 0);
  }

  // Decode stream
  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  EXPECT_EQ(uhdr_dec_set_image(dec, output).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_set_out_color_transfer(dec, UHDR_CT_HLG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_32bppRGBA1010102).error_code, UHDR_CODEC_OK);

  EXPECT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_get_image_width(dec), static_cast<int>(kImageWidth));
  EXPECT_EQ(uhdr_dec_get_image_height(dec), static_cast<int>(kImageHeight));
  uhdr_mem_block_t* base_image = uhdr_dec_get_base_image(dec);
  ASSERT_NE(base_image, nullptr);
  EXPECT_NE(base_image->data, nullptr);
  EXPECT_GT(base_image->data_sz, 0u);
  uhdr_mem_block_t* gainmap_image = uhdr_dec_get_gainmap_image(dec);
  ASSERT_NE(gainmap_image, nullptr);
  EXPECT_NE(gainmap_image->data, nullptr);
  EXPECT_GT(gainmap_image->data_sz, 0u);

  ASSERT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);
  uhdr_raw_image_t* decoded = uhdr_get_decoded_image(dec);
  ASSERT_NE(decoded, nullptr);
  EXPECT_EQ(decoded->w, kImageWidth);
  EXPECT_EQ(decoded->h, kImageHeight);

  uhdr_release_decoder(dec);
  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, JpegEncodeApi1AndDecode) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);

  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_JPG).error_code, UHDR_CODEC_OK);

  ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
  uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
  ASSERT_NE(output, nullptr);
  ASSERT_GT(output->data_sz, 0u);

  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  EXPECT_EQ(uhdr_dec_set_image(dec, output).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);

  uhdr_release_decoder(dec);
  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, JpegEncodeApi2AndDecode) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);

  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_compressed_image(enc, &mSdrCompressed, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_JPG).error_code, UHDR_CODEC_OK);

  ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
  uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
  ASSERT_NE(output, nullptr);

  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  EXPECT_EQ(uhdr_dec_set_image(dec, output).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);

  uhdr_release_decoder(dec);
  uhdr_release_encoder(enc);
}

// ============================================================================
// HEIF / HEIC Tests (API-0, API-1, and Unsupported APIs)
// ============================================================================

#if defined(UHDR_ENABLE_HEIF)
static bool setBackwardDirectionFlag(const uhdr_compressed_image_t* image,
                                     std::vector<uint8_t>& modified_image) {
  std::unique_ptr<heif_context, decltype(&heif_context_free)> context(heif_context_alloc(),
                                                                      heif_context_free);
  if (context == nullptr) return false;
  heif_error error = heif_context_read_from_memory_without_copy(context.get(), image->data,
                                                                image->data_sz, nullptr);
  if (error.code != heif_error_Ok) return false;

  heif_image_handle* raw_base_handle = nullptr;
  error = heif_context_get_primary_image_handle(context.get(), &raw_base_handle);
  std::unique_ptr<heif_image_handle, decltype(&heif_image_handle_release)> base_handle(
      raw_base_handle, heif_image_handle_release);
  if (error.code != heif_error_Ok || base_handle == nullptr) return false;

  const size_t metadata_size = heif_image_handle_get_gain_map_metadata_size(base_handle.get());
  if (metadata_size <= 4) return false;
  std::vector<uint8_t> metadata(metadata_size);
  error = heif_image_handle_get_gain_map_metadata(base_handle.get(), metadata.data());
  if (error.code != heif_error_Ok) return false;

  modified_image.assign(static_cast<const uint8_t*>(image->data),
                        static_cast<const uint8_t*>(image->data) + image->data_sz);
  auto metadata_pos =
      std::search(modified_image.begin(), modified_image.end(), metadata.begin(), metadata.end());
  if (metadata_pos == modified_image.end()) return false;
  if (std::search(metadata_pos + metadata.size(), modified_image.end(), metadata.begin(),
                  metadata.end()) != modified_image.end()) {
    return false;
  }

  // ISO 21496-1 metadata stores its flags after two 16-bit version fields.
  // Set backwardDirection, which this decoder explicitly does not support.
  metadata_pos[4] |= 4;
  return true;
}

TEST_F(UltraHdrApiTest, RoutingProbeReflectsHevcDecoderAvailability) {
  std::vector<uint8_t> hevc_gainmap;
  ASSERT_TRUE(loadFile(kHevcGainmapFileName, hevc_gainmap));

  EXPECT_EQ(is_uhdr_image(hevc_gainmap.data(), static_cast<int>(hevc_gainmap.size())), 1);
  const bool have_hevc_decoder = heif_have_decoder_for_format(heif_compression_HEVC);
  expectSupportedHeifGainmap(hevc_gainmap.data(), hevc_gainmap.size(), have_hevc_decoder);

  if (have_hevc_decoder) {
    uhdr_compressed_image_t input{};
    input.data = hevc_gainmap.data();
    input.data_sz = hevc_gainmap.size();
    input.capacity = hevc_gainmap.size();
    input.cg = UHDR_CG_UNSPECIFIED;
    input.ct = UHDR_CT_UNSPECIFIED;
    input.range = UHDR_CR_UNSPECIFIED;
    uhdr_codec_private_t* decoder = uhdr_create_decoder();
    ASSERT_NE(decoder, nullptr);
    EXPECT_EQ(uhdr_dec_set_image(decoder, &input).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_dec_set_out_color_transfer(decoder, UHDR_CT_HLG).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_dec_set_out_img_format(decoder, UHDR_IMG_FMT_32bppRGBA1010102).error_code,
              UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_dec_probe(decoder).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_decode(decoder).error_code, UHDR_CODEC_OK);
    uhdr_release_decoder(decoder);
  }
}

TEST_F(UltraHdrApiTest, RoutingProbeRejectsOrdinaryAvifButLegacyPredicateRemainsCompatible) {
  if (!heif_have_encoder_for_format(heif_compression_AV1)) {
    GTEST_SKIP() << "AV1 encoder plugin not available in environment";
  }
  std::vector<uint8_t> ordinary_avif;
  ASSERT_TRUE(encodeOrdinaryAvif(ordinary_avif));
  ASSERT_FALSE(ordinary_avif.empty());

  // The historical decoder-probe implementation returns 1 for a parseable HEIF/AVIF container
  // even when it has no gain map. Keep that compatibility behavior explicit here.
  EXPECT_EQ(is_uhdr_image(ordinary_avif.data(), static_cast<int>(ordinary_avif.size())), 1);
  expectSupportedHeifGainmap(ordinary_avif.data(), ordinary_avif.size(), false);
}

TEST(UltraHdrRoutingTest, GainmapSideAlphaIsSupported) {
  if (!heif_have_encoder_for_format(heif_compression_AV1)) {
    GTEST_SKIP() << "AV1 encoder plugin not available in environment";
  }

  std::vector<uint8_t> encoded;
  ASSERT_TRUE(encodeGainmapSideAlphaAvif(encoded));

  HeifContextPtr context(heif_context_alloc(), heif_context_free);
  ASSERT_NE(context, nullptr);
  ASSERT_EQ(heif_context_read_from_memory_without_copy(context.get(), encoded.data(),
                                                       encoded.size(), nullptr)
                .code,
            heif_error_Ok);

  heif_image_handle* primary_raw = nullptr;
  ASSERT_EQ(heif_context_get_primary_image_handle(context.get(), &primary_raw).code,
            heif_error_Ok);
  HeifHandlePtr primary(primary_raw, heif_image_handle_release);
  ASSERT_NE(primary, nullptr);

  heif_image_handle* gainmap_raw = nullptr;
  ASSERT_EQ(heif_image_handle_get_gain_map_image_handle(primary.get(), &gainmap_raw).code,
            heif_error_Ok);
  HeifHandlePtr gainmap(gainmap_raw, heif_image_handle_release);
  ASSERT_NE(gainmap, nullptr);

  EXPECT_EQ(heif_image_handle_has_alpha_channel(primary.get()), 0);
  EXPECT_EQ(heif_image_handle_has_alpha_channel(gainmap.get()), 1);
  EXPECT_EQ(heif_image_handle_is_premultiplied_alpha(gainmap.get()), 0);
  expectSupportedHeifGainmap(encoded.data(), encoded.size(),
                             heif_have_decoder_for_format(heif_compression_AV1));
}

namespace {

constexpr size_t kAlphaTestWidth = 64;
constexpr size_t kAlphaTestHeight = 64;

struct AlphaTestImages {
  std::vector<uint32_t> hdr1010102;
  std::vector<uint16_t> hdrHalfFloat;
  std::vector<uint32_t> sdr8888;
  uhdr_raw_image_t hdr1010102Desc{};
  uhdr_raw_image_t hdrHalfFloatDesc{};
  uhdr_raw_image_t sdr8888Desc{};

  AlphaTestImages()
      : hdr1010102(kAlphaTestWidth * kAlphaTestHeight),
        hdrHalfFloat(kAlphaTestWidth * kAlphaTestHeight * 4),
        sdr8888(kAlphaTestWidth * kAlphaTestHeight) {
    for (size_t y = 0; y < kAlphaTestHeight; ++y) {
      for (size_t x = 0; x < kAlphaTestWidth; ++x) {
        const size_t pixel = y * kAlphaTestWidth + x;
        const uint32_t alpha2 = static_cast<uint32_t>(x / (kAlphaTestWidth / 4));
        const uint32_t alpha8 = alpha2 * 85u;
        hdr1010102[pixel] = 700u | (500u << 10) | (300u << 20) | (alpha2 << 30);
        hdrHalfFloat[pixel * 4] = floatToHalf(2.0f);
        hdrHalfFloat[pixel * 4 + 1] = floatToHalf(1.5f);
        hdrHalfFloat[pixel * 4 + 2] = floatToHalf(1.0f);
        hdrHalfFloat[pixel * 4 + 3] = floatToHalf(alpha2 / 3.0f);
        sdr8888[pixel] = 120u | (80u << 8) | (40u << 16) | (alpha8 << 24);
      }
    }

    hdr1010102Desc.fmt = UHDR_IMG_FMT_32bppRGBA1010102;
    hdr1010102Desc.cg = UHDR_CG_BT_2100;
    hdr1010102Desc.ct = UHDR_CT_HLG;
    hdr1010102Desc.range = UHDR_CR_FULL_RANGE;
    hdr1010102Desc.w = kAlphaTestWidth;
    hdr1010102Desc.h = kAlphaTestHeight;
    hdr1010102Desc.planes[UHDR_PLANE_PACKED] = hdr1010102.data();
    hdr1010102Desc.stride[UHDR_PLANE_PACKED] = kAlphaTestWidth;

    hdrHalfFloatDesc.fmt = UHDR_IMG_FMT_64bppRGBAHalfFloat;
    hdrHalfFloatDesc.cg = UHDR_CG_BT_2100;
    hdrHalfFloatDesc.ct = UHDR_CT_LINEAR;
    hdrHalfFloatDesc.range = UHDR_CR_FULL_RANGE;
    hdrHalfFloatDesc.w = kAlphaTestWidth;
    hdrHalfFloatDesc.h = kAlphaTestHeight;
    hdrHalfFloatDesc.planes[UHDR_PLANE_PACKED] = hdrHalfFloat.data();
    hdrHalfFloatDesc.stride[UHDR_PLANE_PACKED] = kAlphaTestWidth;

    sdr8888Desc.fmt = UHDR_IMG_FMT_32bppRGBA8888;
    sdr8888Desc.cg = UHDR_CG_BT_709;
    sdr8888Desc.ct = UHDR_CT_SRGB;
    sdr8888Desc.range = UHDR_CR_FULL_RANGE;
    sdr8888Desc.w = kAlphaTestWidth;
    sdr8888Desc.h = kAlphaTestHeight;
    sdr8888Desc.planes[UHDR_PLANE_PACKED] = sdr8888.data();
    sdr8888Desc.stride[UHDR_PLANE_PACKED] = kAlphaTestWidth;
  }

  void makeHdr1010102AlphaOpaque() {
    for (uint32_t& pixel : hdr1010102) pixel |= 3u << 30;
  }
};

uhdr_error_info_t encodeRawAlphaImage(uhdr_codec_t codec, uhdr_raw_image_t* hdr,
                                      uhdr_raw_image_t* sdr, std::vector<uint8_t>* encoded) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  if (enc == nullptr) {
    uhdr_error_info_t status{};
    status.error_code = UHDR_CODEC_MEM_ERROR;
    return status;
  }

  uhdr_error_info_t status = uhdr_enc_set_raw_image(enc, hdr, UHDR_HDR_IMG);
  if (status.error_code == UHDR_CODEC_OK && sdr != nullptr) {
    status = uhdr_enc_set_raw_image(enc, sdr, UHDR_SDR_IMG);
  }
  if (status.error_code == UHDR_CODEC_OK) status = uhdr_enc_set_output_format(enc, codec);
  if (status.error_code == UHDR_CODEC_OK) status = uhdr_enc_set_quality(enc, 100, UHDR_BASE_IMG);
  if (status.error_code == UHDR_CODEC_OK) status = uhdr_encode(enc);
  if (status.error_code == UHDR_CODEC_OK) {
    uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
    if (output == nullptr || output->data_sz == 0) {
      status.error_code = UHDR_CODEC_ERROR;
    } else {
      const uint8_t* data = static_cast<const uint8_t*>(output->data);
      encoded->assign(data, data + output->data_sz);
    }
  }
  uhdr_release_encoder(enc);
  return status;
}

::testing::AssertionResult containerHasStraightAlpha(const std::vector<uint8_t>& encoded) {
  heif_context* context = heif_context_alloc();
  if (context == nullptr) return ::testing::AssertionFailure() << "libheif allocation failed";

  heif_error error =
      heif_context_read_from_memory_without_copy(context, encoded.data(), encoded.size(), nullptr);
  if (error.code != heif_error_Ok) {
    const std::string detail = error.message != nullptr ? error.message : "no detail";
    heif_context_free(context);
    return ::testing::AssertionFailure() << "libheif read failed: " << detail;
  }

  heif_image_handle* primary = nullptr;
  error = heif_context_get_primary_image_handle(context, &primary);
  if (error.code != heif_error_Ok || primary == nullptr) {
    const std::string detail = error.message != nullptr ? error.message : "no detail";
    heif_context_free(context);
    return ::testing::AssertionFailure() << "primary image lookup failed: " << detail;
  }

  const bool has_alpha = heif_image_handle_has_alpha_channel(primary);
  const bool is_premultiplied = heif_image_handle_is_premultiplied_alpha(primary);
  heif_image_handle_release(primary);
  heif_context_free(context);
  if (!has_alpha) return ::testing::AssertionFailure() << "base image has no alpha channel";
  if (is_premultiplied) {
    return ::testing::AssertionFailure() << "base image alpha is marked premultiplied";
  }
  return ::testing::AssertionSuccess();
}

::testing::AssertionResult decodedAlphaMatches(const std::vector<uint8_t>& encoded) {
  const ::testing::AssertionResult container_result = containerHasStraightAlpha(encoded);
  if (!container_result) return container_result;

  uhdr_compressed_image_t input{};
  input.data = const_cast<uint8_t*>(encoded.data());
  input.data_sz = encoded.size();
  input.capacity = encoded.size();

  uhdr_codec_private_t* dec = uhdr_create_decoder();
  if (dec == nullptr) return ::testing::AssertionFailure() << "decoder allocation failed";
  uhdr_error_info_t status = uhdr_dec_set_image(dec, &input);
  if (status.error_code == UHDR_CODEC_OK) {
    status = uhdr_dec_set_out_color_transfer(dec, UHDR_CT_SRGB);
  }
  if (status.error_code == UHDR_CODEC_OK) {
    status = uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_32bppRGBA8888);
  }
  if (status.error_code == UHDR_CODEC_OK) status = uhdr_dec_probe(dec);
  if (status.error_code == UHDR_CODEC_OK) status = uhdr_decode(dec);
  if (status.error_code != UHDR_CODEC_OK) {
    const std::string detail = status.has_detail ? status.detail : "no detail";
    uhdr_release_decoder(dec);
    return ::testing::AssertionFailure() << "decode failed: " << detail;
  }

  uhdr_raw_image_t* decoded = uhdr_get_decoded_image(dec);
  if (decoded == nullptr || decoded->fmt != UHDR_IMG_FMT_32bppRGBA8888 ||
      decoded->w != kAlphaTestWidth || decoded->h != kAlphaTestHeight) {
    uhdr_release_decoder(dec);
    return ::testing::AssertionFailure() << "unexpected decoded image descriptor";
  }

  const auto* pixels = static_cast<const uint32_t*>(decoded->planes[UHDR_PLANE_PACKED]);
  const size_t stride = decoded->stride[UHDR_PLANE_PACKED];
  for (size_t y = 0; y < kAlphaTestHeight; ++y) {
    for (size_t x = 0; x < kAlphaTestWidth; ++x) {
      const int alpha = pixels[y * stride + x] >> 24;
      const int expected = static_cast<int>(x / (kAlphaTestWidth / 4)) * 85;
      if (std::abs(alpha - expected) > 16) {
        uhdr_release_decoder(dec);
        return ::testing::AssertionFailure() << "unexpected alpha " << alpha << ", expected "
                                             << expected << " at (" << x << ", " << y << ")";
      }
    }
  }
  uhdr_release_decoder(dec);
  return ::testing::AssertionSuccess();
}

void expectRawAlphaPreserved(uhdr_codec_t codec, uhdr_raw_image_t* hdr,
                             uhdr_raw_image_t* sdr = nullptr) {
  std::vector<uint8_t> encoded;
  const uhdr_error_info_t status = encodeRawAlphaImage(codec, hdr, sdr, &encoded);
  ASSERT_EQ(status.error_code, UHDR_CODEC_OK) << (status.has_detail ? status.detail : "no detail");
  EXPECT_TRUE(decodedAlphaMatches(encoded));
}

bool encoderUnavailable(const uhdr_error_info_t& status) {
  return status.error_code != UHDR_CODEC_OK && status.has_detail &&
         (strstr(status.detail, "Unsupported file-type") != nullptr ||
          strstr(status.detail, "No encoder") != nullptr);
}

}  // namespace

using AvifApi0NullDestResult = decltype(std::declval<AvifUltraHdr&>().encodeAvifUltraHdr(
    std::declval<uhdr_raw_image_t*>(), nullptr, 85, nullptr));
using AvifApi1NullDestResult = decltype(std::declval<AvifUltraHdr&>().encodeAvifUltraHdr(
    std::declval<uhdr_raw_image_t*>(), std::declval<uhdr_raw_image_t*>(), nullptr, 85, nullptr));
using HeicApi0NullDestResult = decltype(std::declval<HeifUltraHdr&>().encodeHeicUltraHdr(
    std::declval<uhdr_raw_image_t*>(), nullptr, 85, nullptr));
using HeicApi1NullDestResult = decltype(std::declval<HeifUltraHdr&>().encodeHeicUltraHdr(
    std::declval<uhdr_raw_image_t*>(), std::declval<uhdr_raw_image_t*>(), nullptr, 85, nullptr));

static_assert(std::is_same_v<AvifApi0NullDestResult, uhdr_error_info_t>);
static_assert(std::is_same_v<AvifApi1NullDestResult, uhdr_error_info_t>);
static_assert(std::is_same_v<HeicApi0NullDestResult, uhdr_error_info_t>);
static_assert(std::is_same_v<HeicApi1NullDestResult, uhdr_error_info_t>);

template <typename EncodeFn>
static void expectNullDataDestinationRejected(EncodeFn encode) {
  uhdr_compressed_image_t dest{};
  dest.capacity = 32;
  dest.data_sz = 9;

  uhdr_error_info_t status = encode(&dest);
  EXPECT_EQ(status.error_code, UHDR_CODEC_INVALID_PARAM);
  EXPECT_EQ(status.has_detail, 1);
  EXPECT_STREQ(status.detail, "output destination is null");
  EXPECT_EQ(dest.data, nullptr);
  EXPECT_EQ(dest.capacity, 32u);
  EXPECT_EQ(dest.data_sz, 9u);
}

TEST(UltraHdrOutputValidationTest, HeicApi0RejectsNullDataDestination) {
  HeifUltraHdr codec;
  expectNullDataDestinationRejected([&codec](uhdr_compressed_image_t* dest) {
    return codec.encodeHeicUltraHdr(nullptr, dest, 85, nullptr);
  });
}

TEST(UltraHdrOutputValidationTest, HeicApi1RejectsNullDataDestination) {
  HeifUltraHdr codec;
  expectNullDataDestinationRejected([&codec](uhdr_compressed_image_t* dest) {
    return codec.encodeHeicUltraHdr(nullptr, nullptr, dest, 85, nullptr);
  });
}

TEST(UltraHdrOutputValidationTest, AvifApi0RejectsNullDataDestination) {
  AvifUltraHdr codec;
  expectNullDataDestinationRejected([&codec](uhdr_compressed_image_t* dest) {
    return codec.encodeAvifUltraHdr(nullptr, dest, 85, nullptr);
  });
}

TEST(UltraHdrOutputValidationTest, AvifApi1RejectsNullDataDestination) {
  AvifUltraHdr codec;
  expectNullDataDestinationRejected([&codec](uhdr_compressed_image_t* dest) {
    return codec.encodeAvifUltraHdr(nullptr, nullptr, dest, 85, nullptr);
  });
}

static void expectLargeExifEncodeSucceeds(uhdr_codec_t codec) {
  constexpr size_t kWidth = 64;
  constexpr size_t kHeight = 64;
  constexpr size_t kOldMinimumOutputCapacity = 64u * 1024u;
  constexpr size_t kExifSize = 80u * 1024u;

  std::vector<uint16_t> p010(kWidth * kHeight * 3 / 2, 512u << 6);
  uhdr_raw_image_t hdr{};
  hdr.fmt = UHDR_IMG_FMT_24bppYCbCrP010;
  hdr.cg = UHDR_CG_BT_2100;
  hdr.ct = UHDR_CT_HLG;
  hdr.range = UHDR_CR_FULL_RANGE;
  hdr.w = kWidth;
  hdr.h = kHeight;
  hdr.planes[UHDR_PLANE_Y] = p010.data();
  hdr.planes[UHDR_PLANE_UV] = p010.data() + kWidth * kHeight;
  hdr.stride[UHDR_PLANE_Y] = kWidth;
  hdr.stride[UHDR_PLANE_UV] = kWidth;

  // Little-endian TIFF with one large UserComment entry. This makes the encoded output larger
  // than the former 64 KiB minimum allocation without relying on encoder-specific image entropy.
  std::vector<uint8_t> exif(kExifSize, 0x5a);
  const uint8_t tiff_header[] = {
      'I',  'I',  0x2a, 0x00, 0x08, 0x00, 0x00, 0x00,  // TIFF header
      0x01, 0x00,                                      // one IFD entry
      0x86, 0x92,                                      // UserComment
      0x07, 0x00,                                      // undefined data
      0xe6, 0x3f, 0x01, 0x00,                          // 81,894 bytes
      0x1a, 0x00, 0x00, 0x00,                          // data offset
      0x00, 0x00, 0x00, 0x00                           // no next IFD
  };
  memcpy(exif.data(), tiff_header, sizeof tiff_header);
  uhdr_mem_block_t exif_block{exif.data(), exif.size(), exif.size()};

  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);
  ASSERT_EQ(uhdr_enc_set_raw_image(enc, &hdr, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_output_format(enc, codec).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_exif_data(enc, &exif_block).error_code, UHDR_CODEC_OK);

  uhdr_error_info_t status = uhdr_encode(enc);
  if (status.error_code != UHDR_CODEC_OK && status.has_detail &&
      (strstr(status.detail, "Unsupported file-type") != nullptr ||
       strstr(status.detail, "No encoder") != nullptr)) {
    std::string detail = status.detail;
    uhdr_release_encoder(enc);
    GTEST_SKIP() << "encoder plugin not available in environment: " << detail;
  }
  ASSERT_EQ(status.error_code, UHDR_CODEC_OK) << (status.has_detail ? status.detail : "");

  uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
  ASSERT_NE(output, nullptr);
  EXPECT_GT(output->data_sz, kOldMinimumOutputCapacity);
  EXPECT_EQ(output->capacity, output->data_sz);

  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  ASSERT_EQ(uhdr_dec_set_image(dec, output).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);

  uhdr_release_decoder(dec);
  uhdr_release_encoder(enc);
}

template <typename EncodeFn>
static void expectOwnedOutputResetsAcrossReuse(const uhdr_raw_image_t& hdr, EncodeFn encode) {
  uhdr_owned_buffer_t output;
  auto* seed = static_cast<uint8_t*>(malloc(1));
  ASSERT_NE(seed, nullptr);
  output.reset(seed, 1);

  uhdr_raw_image_t valid_hdr = hdr;
  uhdr_error_info_t status = encode(&valid_hdr, &output);
  if (status.error_code != UHDR_CODEC_OK && status.has_detail &&
      (strstr(status.detail, "Unsupported file-type") != nullptr ||
       strstr(status.detail, "No encoder") != nullptr)) {
    GTEST_SKIP() << "encoder plugin not available in environment: " << status.detail;
  }
  ASSERT_EQ(status.error_code, UHDR_CODEC_OK) << (status.has_detail ? status.detail : "");
  ASSERT_NE(output.data(), nullptr);
  ASSERT_GT(output.size(), 0u);

  uhdr_raw_image_t invalid_hdr = hdr;
  invalid_hdr.fmt = UHDR_IMG_FMT_UNSPECIFIED;
  status = encode(&invalid_hdr, &output);
  EXPECT_EQ(status.error_code, UHDR_CODEC_INVALID_PARAM);
  EXPECT_EQ(output.data(), nullptr);
  EXPECT_EQ(output.size(), 0u);
}

template <typename EncodeFn>
static void expectFixedDestinationCopies(EncodeFn encode, const char* unavailable_encoder) {
  std::vector<uint8_t> backing_store(6 * kImageWidth * kImageHeight, 0xa5);
  uhdr_compressed_image_t dest{};
  dest.data = backing_store.data();
  dest.capacity = backing_store.size();

  uhdr_error_info_t status = encode(&dest);
  if (status.error_code != UHDR_CODEC_OK && status.has_detail &&
      (strstr(status.detail, "Unsupported file-type") != nullptr ||
       strstr(status.detail, "No encoder") != nullptr)) {
    GTEST_SKIP() << unavailable_encoder << ": " << status.detail;
  }

  ASSERT_EQ(status.error_code, UHDR_CODEC_OK) << (status.has_detail ? status.detail : "");
  ASSERT_GT(dest.data_sz, 0u);
  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  EXPECT_EQ(uhdr_dec_set_image(dec, &dest).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  uhdr_release_decoder(dec);
}

TEST_F(UltraHdrApiTest, HeicEncodeApi0AndDecode) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);

  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_HEIF).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_quality(enc, 85, UHDR_BASE_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_quality(enc, 85, UHDR_GAIN_MAP_IMG).error_code, UHDR_CODEC_OK);

  uhdr_error_info_t enc_status = uhdr_encode(enc);
  if (enc_status.error_code != UHDR_CODEC_OK) {
    if (enc_status.has_detail &&
        (strstr(enc_status.detail, "Unsupported file-type") != nullptr ||
         strstr(enc_status.detail, "No encoder") != nullptr)) {
      std::string detail_msg = enc_status.detail;
      uhdr_release_encoder(enc);
      GTEST_SKIP() << "HEVC encoder plugin not available in environment: " << detail_msg;
      return;
    }
  }
  ASSERT_EQ(enc_status.error_code, UHDR_CODEC_OK);
  uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
  ASSERT_NE(output, nullptr);
  ASSERT_GT(output->data_sz, 0u);
  EXPECT_EQ(output->capacity, output->data_sz);

  EXPECT_EQ(is_uhdr_image(output->data, static_cast<int>(output->data_sz)), 1);
  expectSupportedHeifGainmap(output->data, output->data_sz,
                             heif_have_decoder_for_format(heif_compression_HEVC));

  // Decode HEIC stream
  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  EXPECT_EQ(uhdr_dec_set_image(dec, output).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_set_out_color_transfer(dec, UHDR_CT_HLG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_32bppRGBA1010102).error_code, UHDR_CODEC_OK);

  EXPECT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_get_image_width(dec), static_cast<int>(kImageWidth));
  EXPECT_EQ(uhdr_dec_get_image_height(dec), static_cast<int>(kImageHeight));
  EXPECT_EQ(uhdr_dec_get_base_image(dec), nullptr);
  EXPECT_EQ(uhdr_dec_get_gainmap_image(dec), nullptr);

  uhdr_gainmap_metadata_t* metadata = uhdr_dec_get_gainmap_metadata(dec);
  EXPECT_NE(metadata, nullptr);

  uhdr_error_info_t dec_status = uhdr_decode(dec);
  if (dec_status.error_code != UHDR_CODEC_OK) {
    std::cout << "HeicEncodeApi0 decode error: " << (dec_status.has_detail ? dec_status.detail : "no detail") << std::endl;
  }
  ASSERT_EQ(dec_status.error_code, UHDR_CODEC_OK);
  uhdr_raw_image_t* decoded = uhdr_get_decoded_image(dec);
  ASSERT_NE(decoded, nullptr);
  EXPECT_EQ(decoded->w, kImageWidth);
  EXPECT_EQ(decoded->h, kImageHeight);
  uhdr_raw_image_t* hdr_gainmap = uhdr_get_decoded_gainmap_image(dec);
  ASSERT_NE(hdr_gainmap, nullptr);

  uhdr_codec_private_t* sdr_dec = uhdr_create_decoder();
  ASSERT_NE(sdr_dec, nullptr);
  EXPECT_EQ(uhdr_dec_set_image(sdr_dec, output).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_set_out_color_transfer(sdr_dec, UHDR_CT_SRGB).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_set_out_img_format(sdr_dec, UHDR_IMG_FMT_32bppRGBA8888).error_code,
            UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_probe(sdr_dec).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_decode(sdr_dec).error_code, UHDR_CODEC_OK);
  expectGainMapsEqual(hdr_gainmap, uhdr_get_decoded_gainmap_image(sdr_dec));

  uhdr_release_decoder(sdr_dec);
  uhdr_release_decoder(dec);
  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, HeicEncodeApi1AndDecode) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);

  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_HEIF).error_code, UHDR_CODEC_OK);

  uhdr_error_info_t enc_status = uhdr_encode(enc);
  if (enc_status.error_code != UHDR_CODEC_OK) {
    if (enc_status.has_detail &&
        (strstr(enc_status.detail, "Unsupported file-type") != nullptr ||
         strstr(enc_status.detail, "No encoder") != nullptr)) {
      std::string detail_msg = enc_status.detail;
      uhdr_release_encoder(enc);
      GTEST_SKIP() << "HEVC encoder plugin not available in environment: " << detail_msg;
      return;
    }
  }
  ASSERT_EQ(enc_status.error_code, UHDR_CODEC_OK);
  uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
  ASSERT_NE(output, nullptr);
  ASSERT_GT(output->data_sz, 0u);
  EXPECT_EQ(getPrimaryImageTransfer(output), heif_transfer_characteristic_IEC_61966_2_1);
  EXPECT_EQ(is_uhdr_image(output->data, static_cast<int>(output->data_sz)), 1);
  expectSupportedHeifGainmap(output->data, output->data_sz,
                             heif_have_decoder_for_format(heif_compression_HEVC));
  EXPECT_EQ(output->capacity, output->data_sz);

  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  EXPECT_EQ(uhdr_dec_set_image(dec, output).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);

  uhdr_release_decoder(dec);
  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, HeicEncodeSupportsOutputLargerThanSizeEstimate) {
  expectLargeExifEncodeSucceeds(UHDR_CODEC_HEIF);
}

TEST_F(UltraHdrApiTest, HeicFixedDestinationCopiesOutput) {
  HeifUltraHdr codec;
  expectFixedDestinationCopies(
      [&codec, this](uhdr_compressed_image_t* dest) {
        return codec.encodeHeicUltraHdr(&mHdrRaw, dest, 85, nullptr);
      },
      "HEVC encoder plugin not available in environment");
}

TEST_F(UltraHdrApiTest, HeicApi1FixedDestinationCopiesOutput) {
  HeifUltraHdr codec;
  expectFixedDestinationCopies(
      [&codec, this](uhdr_compressed_image_t* dest) {
        return codec.encodeHeicUltraHdr(&mHdrRaw, &mSdrRaw, dest, 85, nullptr);
      },
      "HEVC encoder plugin not available in environment");
}

TEST_F(UltraHdrApiTest, HeicOwnedOutputResetsAcrossReuse) {
  HeifUltraHdr codec;
  expectOwnedOutputResetsAcrossReuse(
      mHdrRaw, [&codec](uhdr_raw_image_t* hdr, uhdr_owned_buffer_t* output) {
        return codec.encodeHeicUltraHdrToOwnedBuffer(hdr, output, 85, nullptr);
      });
}

TEST_F(UltraHdrApiTest, HeicEncodeRejectsUndersizedDestination) {
  std::vector<uint8_t> backing_store(6 * kImageWidth * kImageHeight, 0xa5);
  const std::vector<uint8_t> original = backing_store;
  uhdr_compressed_image_t dest{};
  dest.data = backing_store.data();
  dest.capacity = 1;
  dest.data_sz = 7;

  HeifUltraHdr codec;
  uhdr_error_info_t status = codec.encodeHeicUltraHdr(&mHdrRaw, &dest, 85, nullptr);
  if (status.error_code != UHDR_CODEC_OK && status.has_detail &&
      (strstr(status.detail, "Unsupported file-type") != nullptr ||
       strstr(status.detail, "No encoder") != nullptr)) {
    GTEST_SKIP() << "HEVC encoder plugin not available in environment: " << status.detail;
  }

  EXPECT_EQ(status.error_code, UHDR_CODEC_MEM_ERROR);
  EXPECT_EQ(dest.capacity, 1u);
  EXPECT_EQ(dest.data_sz, 7u);
  EXPECT_EQ(backing_store, original);
  EXPECT_NE(strstr(status.detail,
                   "destination buffer is too small, capacity is 1, required size is "),
            nullptr);
}

TEST_F(UltraHdrApiTest, HeicCompressedIntentsUnsupported) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);

  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_compressed_image(enc, &mSdrCompressed, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_HEIF).error_code, UHDR_CODEC_OK);

  uhdr_error_info_t err = uhdr_encode(enc);
  EXPECT_EQ(err.error_code, UHDR_CODEC_UNSUPPORTED_FEATURE);

  uhdr_release_encoder(enc);
}

// ============================================================================
// AVIF Tests (API-0, API-1, and Unsupported APIs)
// ============================================================================

TEST_F(UltraHdrApiTest, AvifEncodeApi0AndDecode) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);

  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_AVIF).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_quality(enc, 85, UHDR_BASE_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_quality(enc, 85, UHDR_GAIN_MAP_IMG).error_code, UHDR_CODEC_OK);

  uhdr_error_info_t enc_status = uhdr_encode(enc);
  if (enc_status.error_code != UHDR_CODEC_OK) {
    if (enc_status.has_detail &&
        (strstr(enc_status.detail, "Unsupported file-type") != nullptr ||
         strstr(enc_status.detail, "No encoder") != nullptr)) {
      std::string detail_msg = enc_status.detail;
      uhdr_release_encoder(enc);
      GTEST_SKIP() << "AV1 encoder plugin not available in environment: " << detail_msg;
      return;
    }
  }
  ASSERT_EQ(enc_status.error_code, UHDR_CODEC_OK);
  uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
  ASSERT_NE(output, nullptr);
  ASSERT_GT(output->data_sz, 0u);
  EXPECT_EQ(output->capacity, output->data_sz);

  EXPECT_EQ(is_uhdr_image(output->data, static_cast<int>(output->data_sz)), 1);
  expectSupportedHeifGainmap(output->data, output->data_sz,
                             heif_have_decoder_for_format(heif_compression_AV1));

  // Decode AVIF stream
  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  EXPECT_EQ(uhdr_dec_set_image(dec, output).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_set_out_color_transfer(dec, UHDR_CT_LINEAR).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code, UHDR_CODEC_OK);

  EXPECT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_get_image_width(dec), static_cast<int>(kImageWidth));
  EXPECT_EQ(uhdr_dec_get_image_height(dec), static_cast<int>(kImageHeight));
  EXPECT_EQ(uhdr_dec_get_base_image(dec), nullptr);
  EXPECT_EQ(uhdr_dec_get_gainmap_image(dec), nullptr);

  uhdr_error_info_t dec_status = uhdr_decode(dec);
  if (dec_status.error_code != UHDR_CODEC_OK) {
    std::cout << "AvifEncodeApi0 decode error: " << (dec_status.has_detail ? dec_status.detail : "no detail") << std::endl;
  }
  ASSERT_EQ(dec_status.error_code, UHDR_CODEC_OK);
  uhdr_raw_image_t* decoded = uhdr_get_decoded_image(dec);
  ASSERT_NE(decoded, nullptr);
  EXPECT_EQ(decoded->w, kImageWidth);
  EXPECT_EQ(decoded->h, kImageHeight);
  uhdr_raw_image_t* hdr_gainmap = uhdr_get_decoded_gainmap_image(dec);
  ASSERT_NE(hdr_gainmap, nullptr);

  uhdr_codec_private_t* sdr_dec = uhdr_create_decoder();
  ASSERT_NE(sdr_dec, nullptr);
  EXPECT_EQ(uhdr_dec_set_image(sdr_dec, output).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_set_out_color_transfer(sdr_dec, UHDR_CT_SRGB).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_set_out_img_format(sdr_dec, UHDR_IMG_FMT_32bppRGBA8888).error_code,
            UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_probe(sdr_dec).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_decode(sdr_dec).error_code, UHDR_CODEC_OK);
  expectGainMapsEqual(hdr_gainmap, uhdr_get_decoded_gainmap_image(sdr_dec));

  uhdr_release_decoder(sdr_dec);
  uhdr_release_decoder(dec);
  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, AvifEncodeApi1AndDecode) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);

  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_AVIF).error_code, UHDR_CODEC_OK);

  uhdr_error_info_t enc_status = uhdr_encode(enc);
  if (enc_status.error_code != UHDR_CODEC_OK) {
    if (enc_status.has_detail &&
        (strstr(enc_status.detail, "Unsupported file-type") != nullptr ||
         strstr(enc_status.detail, "No encoder") != nullptr)) {
      uhdr_release_encoder(enc);
      GTEST_SKIP() << "AV1 encoder plugin not available in environment: " << enc_status.detail;
      return;
    }
  }
  ASSERT_EQ(enc_status.error_code, UHDR_CODEC_OK);
  uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
  ASSERT_NE(output, nullptr);
  ASSERT_GT(output->data_sz, 0u);
  EXPECT_EQ(getPrimaryImageTransfer(output), heif_transfer_characteristic_IEC_61966_2_1);
  EXPECT_EQ(is_uhdr_image(output->data, static_cast<int>(output->data_sz)), 1);
  expectSupportedHeifGainmap(output->data, output->data_sz,
                             heif_have_decoder_for_format(heif_compression_AV1));
  EXPECT_EQ(output->capacity, output->data_sz);

  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  EXPECT_EQ(uhdr_dec_set_image(dec, output).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);

  uhdr_release_decoder(dec);
  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, AvifEncodeSupportsOutputLargerThanSizeEstimate) {
  expectLargeExifEncodeSucceeds(UHDR_CODEC_AVIF);
}

TEST_F(UltraHdrApiTest, AvifFixedDestinationCopiesOutput) {
  AvifUltraHdr codec;
  expectFixedDestinationCopies(
      [&codec, this](uhdr_compressed_image_t* dest) {
        return codec.encodeAvifUltraHdr(&mHdrRaw, dest, 85, nullptr);
      },
      "AV1 encoder plugin not available in environment");
}

TEST_F(UltraHdrApiTest, AvifApi1FixedDestinationCopiesOutput) {
  AvifUltraHdr codec;
  expectFixedDestinationCopies(
      [&codec, this](uhdr_compressed_image_t* dest) {
        return codec.encodeAvifUltraHdr(&mHdrRaw, &mSdrRaw, dest, 85, nullptr);
      },
      "AV1 encoder plugin not available in environment");
}

TEST_F(UltraHdrApiTest, AvifOwnedOutputResetsAcrossReuse) {
  AvifUltraHdr codec;
  expectOwnedOutputResetsAcrossReuse(
      mHdrRaw, [&codec](uhdr_raw_image_t* hdr, uhdr_owned_buffer_t* output) {
        return codec.encodeAvifUltraHdrToOwnedBuffer(hdr, output, 85, nullptr);
      });
}

TEST_F(UltraHdrApiTest, AvifEncodeRejectsUndersizedDestination) {
  std::vector<uint8_t> backing_store(6 * kImageWidth * kImageHeight, 0xa5);
  const std::vector<uint8_t> original = backing_store;
  uhdr_compressed_image_t dest{};
  dest.data = backing_store.data();
  dest.capacity = 1;
  dest.data_sz = 7;

  AvifUltraHdr codec;
  uhdr_error_info_t status = codec.encodeAvifUltraHdr(&mHdrRaw, &dest, 85, nullptr);
  if (status.error_code != UHDR_CODEC_OK && status.has_detail &&
      (strstr(status.detail, "Unsupported file-type") != nullptr ||
       strstr(status.detail, "No encoder") != nullptr)) {
    GTEST_SKIP() << "AV1 encoder plugin not available in environment: " << status.detail;
  }

  EXPECT_EQ(status.error_code, UHDR_CODEC_MEM_ERROR);
  EXPECT_EQ(dest.capacity, 1u);
  EXPECT_EQ(dest.data_sz, 7u);
  EXPECT_EQ(backing_store, original);
  EXPECT_NE(strstr(status.detail,
                   "destination buffer is too small, capacity is 1, required size is "),
            nullptr);
}

TEST_F(UltraHdrApiTest, HeifAndAvifPropagateGainMapMetadataErrors) {
  int tested_formats = 0;
  for (uhdr_codec_t codec : {UHDR_CODEC_AVIF, UHDR_CODEC_HEIF}) {
    SCOPED_TRACE(codec == UHDR_CODEC_AVIF ? "AVIF" : "HEIF");
    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);

    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_output_format(enc, codec).error_code, UHDR_CODEC_OK);
    uhdr_error_info_t enc_status = uhdr_encode(enc);
    if (enc_status.error_code != UHDR_CODEC_OK && enc_status.has_detail &&
        (strstr(enc_status.detail, "Unsupported file-type") != nullptr ||
         strstr(enc_status.detail, "No encoder") != nullptr)) {
      uhdr_release_encoder(enc);
      continue;
    }
    ASSERT_EQ(enc_status.error_code, UHDR_CODEC_OK);
    ++tested_formats;

    uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
    ASSERT_NE(output, nullptr);
    std::vector<uint8_t> invalid_data;
    ASSERT_TRUE(setBackwardDirectionFlag(output, invalid_data));

    uhdr_compressed_image_t invalid_image = *output;
    invalid_image.data = invalid_data.data();
    invalid_image.data_sz = invalid_image.capacity = invalid_data.size();

    uhdr_codec_private_t* dec = uhdr_create_decoder();
    ASSERT_NE(dec, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(dec, &invalid_image).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_UNSUPPORTED_FEATURE);
    uhdr_release_decoder(dec);

    // Exercise each backend error path directly as well. Sanitizer builds verify that these paths
    // release the partially decoded libheif objects before returning the metadata error.
    std::vector<uint8_t> decoded_data(kImageWidth * kImageHeight * 4);
    uhdr_raw_image_t decoded_image{};
    decoded_image.fmt = UHDR_IMG_FMT_32bppRGBA8888;
    decoded_image.cg = UHDR_CG_BT_709;
    decoded_image.ct = UHDR_CT_SRGB;
    decoded_image.range = UHDR_CR_FULL_RANGE;
    decoded_image.w = kImageWidth;
    decoded_image.h = kImageHeight;
    decoded_image.planes[UHDR_PLANE_PACKED] = decoded_data.data();
    decoded_image.stride[UHDR_PLANE_PACKED] = kImageWidth;
    uhdr_gainmap_metadata_t metadata{};
    uhdr_error_info_t decode_status;
    if (codec == UHDR_CODEC_AVIF) {
      AvifUltraHdr avif;
      decode_status = avif.decodeAvifUltraHdr(&invalid_image, &decoded_image, FLT_MAX, UHDR_CT_SRGB,
                                              UHDR_IMG_FMT_32bppRGBA8888, nullptr, &metadata);
    } else {
      HeifUltraHdr heif;
      decode_status = heif.decodeHeicUltraHdr(&invalid_image, &decoded_image, FLT_MAX, UHDR_CT_SRGB,
                                              UHDR_IMG_FMT_32bppRGBA8888, nullptr, &metadata);
    }
    EXPECT_EQ(decode_status.error_code, UHDR_CODEC_UNSUPPORTED_FEATURE);

    uhdr_release_encoder(enc);
  }
  if (tested_formats == 0) GTEST_SKIP() << "AV1 and HEVC encoder plugins are unavailable";
}

// Returns the offset of the payload of the first box of the given type, or 0 if there is none.
static size_t findBoxPayload(const std::vector<uint8_t>& data, const char* type) {
  for (size_t i = 4; i + 4 <= data.size(); i++) {
    if (memcmp(&data[i], type, 4) == 0) return i + 4;
  }
  return 0;
}

static void writeBigEndian32(std::vector<uint8_t>& data, size_t offset, uint32_t value) {
  data[offset] = static_cast<uint8_t>(value >> 24);
  data[offset + 1] = static_cast<uint8_t>(value >> 16);
  data[offset + 2] = static_cast<uint8_t>(value >> 8);
  data[offset + 3] = static_cast<uint8_t>(value);
}

static void expectHeifDecodeFails(std::vector<uint8_t>& data) {
  uhdr_compressed_image_t image{};
  image.data = data.data();
  image.data_sz = data.size();
  image.capacity = data.size();
  image.cg = UHDR_CG_UNSPECIFIED;
  image.ct = UHDR_CT_UNSPECIFIED;
  image.range = UHDR_CR_UNSPECIFIED;
  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  ASSERT_EQ(uhdr_dec_set_image(dec, &image).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_color_transfer(dec, UHDR_CT_HLG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_32bppRGBA1010102).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  EXPECT_NE(uhdr_decode(dec).error_code, UHDR_CODEC_OK);
  uhdr_release_decoder(dec);
}

// Expects the HEIF probe to reject the file, and decoding (which probes first) to fail too.
static void expectHeifProbeFails(std::vector<uint8_t>& data, const char* detail) {
  uhdr_compressed_image_t image{};
  image.data = data.data();
  image.data_sz = data.size();
  image.capacity = data.size();
  image.cg = UHDR_CG_UNSPECIFIED;
  image.ct = UHDR_CT_UNSPECIFIED;
  image.range = UHDR_CR_UNSPECIFIED;
  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  ASSERT_EQ(uhdr_dec_set_image(dec, &image).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_color_transfer(dec, UHDR_CT_HLG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_32bppRGBA1010102).error_code,
            UHDR_CODEC_OK);
  uhdr_error_info_t status = uhdr_dec_probe(dec);
  EXPECT_NE(status.error_code, UHDR_CODEC_OK);
  EXPECT_NE(strstr(status.detail, detail), nullptr) << status.detail;
  EXPECT_NE(uhdr_decode(dec).error_code, UHDR_CODEC_OK);
  uhdr_release_decoder(dec);
}

// The image size reported by libheif comes from the 'ispe' and 'clap' properties, which need not
// match the coded image. Decoding must fail instead of copying the declared size out of the
// smaller decoded image.
TEST_F(UltraHdrApiTest, HeifRejectsImageSizeLargerThanDecodedImage) {
  if (!heif_have_decoder_for_format(heif_compression_HEVC)) {
    GTEST_SKIP() << "HEVC decoder plugin not available in environment";
  }
  std::vector<uint8_t> valid_data;
  ASSERT_TRUE(loadFile(kHevcGainmapFileName, valid_data));
  // The fixture codes 64x64 images ('ispe') cropped to 16x16 by a 'clap' property.
  const size_t ispe = findBoxPayload(valid_data, "ispe");
  const size_t clap = findBoxPayload(valid_data, "clap");
  ASSERT_NE(ispe, 0u);
  ASSERT_NE(clap, 0u);
  ASSERT_LE(ispe + 12, valid_data.size());
  ASSERT_LE(clap + 16, valid_data.size());

  {
    SCOPED_TRACE("ispe larger than the coded image");
    std::vector<uint8_t> data = valid_data;
    memcpy(&data[clap - 4], "free", 4);
    writeBigEndian32(data, ispe + 4, 128);
    writeBigEndian32(data, ispe + 8, 128);
    expectHeifDecodeFails(data);
  }
  {
    SCOPED_TRACE("clap larger than the coded image");
    std::vector<uint8_t> data = valid_data;
    writeBigEndian32(data, clap, 128);
    writeBigEndian32(data, clap + 8, 128);
    expectHeifDecodeFails(data);
  }
}

// Removes the association of the given 1-based property index from an item in the 'ipma' box.
static bool dropItemProperty(std::vector<uint8_t>& data, uint16_t item_id, uint8_t property) {
  const size_t ipma = findBoxPayload(data, "ipma");
  if (ipma == 0 || ipma + 8 > data.size() || data[ipma] != 0 || (data[ipma + 3] & 1) != 0) {
    return false;
  }
  const uint32_t entries = (data[ipma + 4] << 24) | (data[ipma + 5] << 16) |
                           (data[ipma + 6] << 8) | data[ipma + 7];
  size_t pos = ipma + 8;
  for (uint32_t i = 0; i < entries && pos + 3 <= data.size(); i++) {
    const uint16_t id = (data[pos] << 8) | data[pos + 1];
    const size_t count = data[pos + 2];
    pos += 3;
    if (pos + count > data.size()) return false;
    for (size_t j = 0; id == item_id && j < count; j++) {
      if ((data[pos + j] & 0x7f) == property) {
        data[pos + j] = 0;
        return true;
      }
    }
    pos += count;
  }
  return false;
}

// The image size is read from the container. An image item without an 'ispe' property has no size
// and one with a huge 'ispe' cannot be decoded; both must be rejected instead of being allocated,
// copied or sampled with that size.
TEST_F(UltraHdrApiTest, HeifRejectsUnsupportedImageSizes) {
  if (!heif_have_decoder_for_format(heif_compression_HEVC)) {
    GTEST_SKIP() << "HEVC decoder plugin not available in environment";
  }
  std::vector<uint8_t> valid_data;
  ASSERT_TRUE(loadFile(kHevcGainmapFileName, valid_data));
  const size_t ispe = findBoxPayload(valid_data, "ispe");
  ASSERT_NE(ispe, 0u);
  ASSERT_LE(ispe + 12, valid_data.size());

  {
    SCOPED_TRACE("gain map without 'ispe'");
    std::vector<uint8_t> data = valid_data;
    // In the fixture, item 3 is the gain map; property 4 is its 'ispe' and property 5 its 'clap'.
    ASSERT_TRUE(dropItemProperty(data, 3, 4));
    ASSERT_TRUE(dropItemProperty(data, 3, 5));
    expectHeifProbeFails(data, "unsupported gain map image dimensions 0x0");
  }
  // One dimension just above the configured maximum, the other kept at the fixture's 64, so that
  // libheif's own image size limits are not hit first.
  const uint64_t heif_max_pixels = heif_get_global_security_limits()->max_image_size_pixels;
  const struct {
    const char* name;
    uint64_t width, height;
  } oversized[] = {
      {"'ispe' wider than the maximum supported width", uint64_t(ultrahdr::kMaxWidth) + 1, 64},
      {"'ispe' taller than the maximum supported height", 64, uint64_t(ultrahdr::kMaxHeight) + 1},
  };
  for (const auto& size : oversized) {
    SCOPED_TRACE(size.name);
    if (size.width > uint64_t(std::numeric_limits<int>::max()) ||
        size.height > uint64_t(std::numeric_limits<int>::max()) ||
        (heif_max_pixels != 0 && size.width * size.height > heif_max_pixels)) {
      GTEST_SKIP() << "maximum supported dimensions are beyond libheif's image size limits";
    }
    std::vector<uint8_t> data = valid_data;
    ASSERT_TRUE(dropItemProperty(data, 1, 5));
    ASSERT_TRUE(dropItemProperty(data, 3, 5));
    writeBigEndian32(data, ispe + 4, static_cast<uint32_t>(size.width));
    writeBigEndian32(data, ispe + 8, static_cast<uint32_t>(size.height));
    const std::string detail = "unsupported primary image dimensions " +
                               std::to_string(size.width) + "x" + std::to_string(size.height);
    expectHeifProbeFails(data, detail.c_str());
  }
}

class OddMultichannelGainMapCodecTest : public ::testing::TestWithParam<uhdr_codec_t> {};

TEST_P(OddMultichannelGainMapCodecTest, PreservesOddGainMapEdges) {
  constexpr unsigned width = 36;
  constexpr unsigned height = 36;
  constexpr unsigned gainmap_scale_factor = 4;
  constexpr unsigned gainmap_width = width / gainmap_scale_factor;
  constexpr unsigned gainmap_height = height / gainmap_scale_factor;
  constexpr unsigned edge_sample_x = (gainmap_width - 1) * gainmap_scale_factor;
  constexpr unsigned edge_sample_y = (gainmap_height - 1) * gainmap_scale_factor;
  std::vector<uint32_t> hdr_pixels(static_cast<size_t>(width) * height,
                                   700u | (700u << 10) | (700u << 20) | (3u << 30));
  hdr_pixels[static_cast<size_t>(edge_sample_y) * width + edge_sample_x] =
      1000u | (300u << 10) | (100u << 20) | (3u << 30);
  uhdr_raw_image_t hdr{};
  hdr.fmt = UHDR_IMG_FMT_32bppRGBA1010102;
  hdr.cg = UHDR_CG_BT_2100;
  hdr.ct = UHDR_CT_HLG;
  hdr.range = UHDR_CR_FULL_RANGE;
  hdr.w = width;
  hdr.h = height;
  hdr.planes[UHDR_PLANE_PACKED] = hdr_pixels.data();
  hdr.stride[UHDR_PLANE_PACKED] = width;

  std::vector<uint8_t> sdr_pixels(static_cast<size_t>(width) * height * 4, 128);
  for (size_t i = 3; i < sdr_pixels.size(); i += 4) sdr_pixels[i] = 255;
  uhdr_raw_image_t sdr{};
  sdr.fmt = UHDR_IMG_FMT_32bppRGBA8888;
  sdr.cg = UHDR_CG_BT_2100;
  sdr.ct = UHDR_CT_SRGB;
  sdr.range = UHDR_CR_FULL_RANGE;
  sdr.w = width;
  sdr.h = height;
  sdr.planes[UHDR_PLANE_PACKED] = sdr_pixels.data();
  sdr.stride[UHDR_PLANE_PACKED] = width;

  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);
  ASSERT_EQ(uhdr_enc_set_raw_image(enc, &hdr, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_raw_image(enc, &sdr, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_output_format(enc, GetParam()).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_using_multi_channel_gainmap(enc, 1).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_gainmap_scale_factor(enc, gainmap_scale_factor).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_quality(enc, 100, UHDR_GAIN_MAP_IMG).error_code, UHDR_CODEC_OK);

  uhdr_error_info_t enc_status = uhdr_encode(enc);
  if (enc_status.error_code != UHDR_CODEC_OK && enc_status.has_detail &&
      (strstr(enc_status.detail, "Unsupported file-type") != nullptr ||
       strstr(enc_status.detail, "No encoder") != nullptr)) {
    const std::string detail = enc_status.detail;
    uhdr_release_encoder(enc);
    GTEST_SKIP() << "encoder plugin not available in environment: " << detail;
  }
  ASSERT_EQ(enc_status.error_code, UHDR_CODEC_OK)
      << (enc_status.has_detail ? enc_status.detail : "");
  uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
  ASSERT_NE(output, nullptr);

  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  ASSERT_EQ(uhdr_dec_set_image(dec, output).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_dec_get_gainmap_width(dec), static_cast<int>(gainmap_width));
  EXPECT_EQ(uhdr_dec_get_gainmap_height(dec), static_cast<int>(gainmap_height));
  ASSERT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);

  heif_context* heif_ctx = heif_context_alloc();
  ASSERT_NE(heif_ctx, nullptr);
  ASSERT_EQ(
      heif_context_read_from_memory_without_copy(heif_ctx, output->data, output->data_sz, nullptr)
          .code,
      heif_error_Ok);
  heif_image_handle* base_handle = nullptr;
  ASSERT_EQ(heif_context_get_primary_image_handle(heif_ctx, &base_handle).code, heif_error_Ok);
  heif_image_handle* gainmap_handle = nullptr;
  ASSERT_EQ(heif_image_handle_get_gain_map_image_handle(base_handle, &gainmap_handle).code,
            heif_error_Ok);
  EXPECT_EQ(heif_image_handle_get_width(gainmap_handle), static_cast<int>(gainmap_width));
  EXPECT_EQ(heif_image_handle_get_height(gainmap_handle), static_cast<int>(gainmap_height));
  heif_image* decoded_gainmap = nullptr;
  ASSERT_EQ(heif_decode_image(gainmap_handle, &decoded_gainmap, heif_colorspace_RGB,
                              heif_chroma_interleaved_RGBA, nullptr)
                .code,
            heif_error_Ok);
  int gainmap_stride = 0;
  const uint8_t* gainmap_pixels =
      heif_image_get_plane_readonly(decoded_gainmap, heif_channel_interleaved, &gainmap_stride);
  ASSERT_NE(gainmap_pixels, nullptr);
  const size_t edge_offset =
      static_cast<size_t>(gainmap_height - 1) * gainmap_stride + (gainmap_width - 1) * 4;
  // The final source sample has much more red gain than green or blue. This verifies that the
  // partial lower-right 4:2:0 block carries its own chroma instead of retaining default values or
  // borrowing the previous complete pair.
  EXPECT_GT(gainmap_pixels[edge_offset], gainmap_pixels[edge_offset + 1] + 20);
  EXPECT_GT(gainmap_pixels[edge_offset], gainmap_pixels[edge_offset + 2] + 20);

  heif_image_release(decoded_gainmap);
  heif_image_handle_release(gainmap_handle);
  heif_image_handle_release(base_handle);
  heif_context_free(heif_ctx);

  uhdr_release_decoder(dec);
  uhdr_release_encoder(enc);
}

INSTANTIATE_TEST_SUITE_P(AvifAndHeif, OddMultichannelGainMapCodecTest,
                         ::testing::Values(UHDR_CODEC_AVIF, UHDR_CODEC_HEIF));

TEST_F(UltraHdrApiTest, AvifCompressedIntentsUnsupported) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);

  EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_compressed_image(enc, &mSdrCompressed, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_AVIF).error_code, UHDR_CODEC_OK);

  uhdr_error_info_t err = uhdr_encode(enc);
  EXPECT_EQ(err.error_code, UHDR_CODEC_UNSUPPORTED_FEATURE);

  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, AvifPreservesRawAlpha) {
  AlphaTestImages images;
  std::vector<uint8_t> encoded;
  uhdr_error_info_t status =
      encodeRawAlphaImage(UHDR_CODEC_AVIF, &images.hdr1010102Desc, nullptr, &encoded);
  if (encoderUnavailable(status)) {
    GTEST_SKIP() << "AV1 encoder plugin not available in environment: " << status.detail;
  }
  ASSERT_EQ(status.error_code, UHDR_CODEC_OK) << (status.has_detail ? status.detail : "no detail");
  // This fixture has straight alpha on the primary AVIF item. Its gain-map item is ordinary
  // monochrome and is not alpha-bearing. When item inspection is available, the routing assertion
  // covers the primary-alpha form; the helper below also performs a real SDR decode to RGBA.
  EXPECT_EQ(is_uhdr_image(encoded.data(), static_cast<int>(encoded.size())), 1);
  expectSupportedHeifGainmap(encoded.data(), encoded.size(),
                             heif_have_decoder_for_format(heif_compression_AV1));
  EXPECT_TRUE(decodedAlphaMatches(encoded));
  expectRawAlphaPreserved(UHDR_CODEC_AVIF, &images.hdrHalfFloatDesc);
  images.makeHdr1010102AlphaOpaque();
  expectRawAlphaPreserved(UHDR_CODEC_AVIF, &images.hdr1010102Desc, &images.sdr8888Desc);
}

TEST_F(UltraHdrApiTest, HeifPreservesRawAlpha) {
  AlphaTestImages images;
  std::vector<uint8_t> encoded;
  uhdr_error_info_t status =
      encodeRawAlphaImage(UHDR_CODEC_HEIF, &images.hdr1010102Desc, nullptr, &encoded);
  if (encoderUnavailable(status)) {
    GTEST_SKIP() << "HEVC encoder plugin not available in environment: " << status.detail;
  }
  ASSERT_EQ(status.error_code, UHDR_CODEC_OK) << (status.has_detail ? status.detail : "no detail");
  EXPECT_EQ(is_uhdr_image(encoded.data(), static_cast<int>(encoded.size())), 1);
  expectSupportedHeifGainmap(encoded.data(), encoded.size(),
                             heif_have_decoder_for_format(heif_compression_HEVC));
  EXPECT_TRUE(decodedAlphaMatches(encoded));
  expectRawAlphaPreserved(UHDR_CODEC_HEIF, &images.hdrHalfFloatDesc);
  images.makeHdr1010102AlphaOpaque();
  expectRawAlphaPreserved(UHDR_CODEC_HEIF, &images.hdr1010102Desc, &images.sdr8888Desc);
}

TEST_F(UltraHdrApiTest, HagcUnsupportedForHeifAndAvif) {
  const uhdr_codec_t codecs[] = {UHDR_CODEC_HEIF, UHDR_CODEC_AVIF};
  for (uhdr_codec_t codec : codecs) {
    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    EXPECT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_enc_set_output_format(enc, codec).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_UNSUPPORTED_FEATURE);
    uhdr_release_encoder(enc);
  }
}
#else
TEST_F(UltraHdrApiTest, HeicCodecUnsupportedWhenDisabled) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_HEIF).error_code, UHDR_CODEC_UNSUPPORTED_FEATURE);
  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, AvifCodecUnsupportedWhenDisabled) {
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);
  EXPECT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_AVIF).error_code, UHDR_CODEC_UNSUPPORTED_FEATURE);
  uhdr_release_encoder(enc);
}
#endif

TEST_F(UltraHdrApiTest, ContentBoostFloorWithNonUnitGammaClampsBelowMinGain) {
  constexpr unsigned width = 16;
  constexpr unsigned height = 16;

  // SDR mid-gray (~43.8 nits). Top half of HDR is dimmer (~8.2 nits, below 1.5x boost floor) and
  // bottom half of HDR is brighter (~187.5 nits, ~4.28x boost, overlapping [1.5, 8.0]).
  std::vector<uint8_t> sdr_pixels(static_cast<size_t>(width) * height * 4, 128);
  for (size_t i = 3; i < sdr_pixels.size(); i += 4) sdr_pixels[i] = 255;

  const uint32_t low_hdr_pel = 300u | (300u << 10) | (300u << 20) | (3u << 30);
  const uint32_t high_hdr_pel = 580u | (580u << 10) | (580u << 20) | (3u << 30);
  std::vector<uint32_t> hdr_pixels(static_cast<size_t>(width) * height, low_hdr_pel);
  for (size_t y = height / 2; y < height; ++y) {
    for (size_t x = 0; x < width; ++x) {
      hdr_pixels[y * width + x] = high_hdr_pel;
    }
  }

  uhdr_raw_image_t hdr{};
  hdr.fmt = UHDR_IMG_FMT_32bppRGBA1010102;
  hdr.cg = UHDR_CG_BT_2100;
  hdr.ct = UHDR_CT_PQ;
  hdr.range = UHDR_CR_FULL_RANGE;
  hdr.w = width;
  hdr.h = height;
  hdr.planes[UHDR_PLANE_PACKED] = hdr_pixels.data();
  hdr.stride[UHDR_PLANE_PACKED] = width;

  uhdr_raw_image_t sdr{};
  sdr.fmt = UHDR_IMG_FMT_32bppRGBA8888;
  sdr.cg = UHDR_CG_BT_709;
  sdr.ct = UHDR_CT_SRGB;
  sdr.range = UHDR_CR_FULL_RANGE;
  sdr.w = width;
  sdr.h = height;
  sdr.planes[UHDR_PLANE_PACKED] = sdr_pixels.data();
  sdr.stride[UHDR_PLANE_PACKED] = width;

  for (bool multichannel : {false, true}) {
    for (float gamma : {0.5f, 2.0f}) {
      SCOPED_TRACE(testing::Message() << "multichannel=" << multichannel << ", gamma=" << gamma);

      uhdr_codec_private_t* enc = uhdr_create_encoder();
      ASSERT_NE(enc, nullptr);
      ASSERT_EQ(UHDR_CODEC_OK, uhdr_enc_set_raw_image(enc, &hdr, UHDR_HDR_IMG).error_code);
      ASSERT_EQ(UHDR_CODEC_OK, uhdr_enc_set_raw_image(enc, &sdr, UHDR_SDR_IMG).error_code);
      ASSERT_EQ(UHDR_CODEC_OK,
                uhdr_enc_set_using_multi_channel_gainmap(enc, multichannel).error_code);
      ASSERT_EQ(UHDR_CODEC_OK, uhdr_enc_set_gainmap_scale_factor(enc, 1).error_code);
      ASSERT_EQ(UHDR_CODEC_OK, uhdr_enc_set_quality(enc, 100, UHDR_GAIN_MAP_IMG).error_code);
      ASSERT_EQ(UHDR_CODEC_OK, uhdr_enc_set_min_max_content_boost(enc, 1.5f, 8.0f).error_code);
      ASSERT_EQ(UHDR_CODEC_OK, uhdr_enc_set_gainmap_gamma(enc, gamma).error_code);

      uhdr_error_info_t status = uhdr_encode(enc);
      ASSERT_EQ(UHDR_CODEC_OK, status.error_code) << status.detail;
      uhdr_compressed_image_t* output = uhdr_get_encoded_stream(enc);
      ASSERT_NE(output, nullptr);

      uhdr_codec_private_t* dec = uhdr_create_decoder();
      ASSERT_NE(dec, nullptr);
      ASSERT_EQ(UHDR_CODEC_OK, uhdr_dec_set_image(dec, output).error_code);
      ASSERT_EQ(UHDR_CODEC_OK,
                uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code);
      ASSERT_EQ(UHDR_CODEC_OK, uhdr_dec_set_out_color_transfer(dec, UHDR_CT_LINEAR).error_code);
      ASSERT_EQ(UHDR_CODEC_OK, uhdr_dec_probe(dec).error_code);
      ASSERT_EQ(UHDR_CODEC_OK, uhdr_decode(dec).error_code);

      uhdr_raw_image_t* gm = uhdr_get_decoded_gainmap_image(dec);
      ASSERT_NE(gm, nullptr);
      const size_t bpp = (gm->fmt == UHDR_IMG_FMT_8bppYCbCr400) ? 1u : 3u;
      const auto* gm_bytes = static_cast<const uint8_t*>(gm->planes[UHDR_PLANE_PACKED]);
      const uint8_t top_sample = gm_bytes[2 * gm->stride[UHDR_PLANE_PACKED] * bpp + 2 * bpp];
      const uint8_t bottom_sample = gm_bytes[13 * gm->stride[UHDR_PLANE_PACKED] * bpp + 2 * bpp];
      EXPECT_LE(top_sample, 2u);
      EXPECT_GE(bottom_sample, 250u);

      uhdr_release_decoder(dec);
      uhdr_release_encoder(enc);
    }
  }
}

TEST_F(UltraHdrApiTest, OwnedBufferAndCompressedImageExtTransferAndCopy) {
  constexpr size_t kSize = 8;
  auto* raw = static_cast<uint8_t*>(std::malloc(kSize));
  ASSERT_NE(raw, nullptr);
  for (size_t i = 0; i < kSize; ++i) {
    raw[i] = static_cast<uint8_t>(0x10 + i);
  }

  uhdr_owned_buffer_t owned;
  owned.reset(raw, kSize);
  ASSERT_EQ(owned.data(), raw);
  ASSERT_EQ(owned.size(), kSize);

  EXPECT_EQ(copyOwnedBufferToCompressedImage(owned, nullptr).error_code,
            UHDR_CODEC_INVALID_PARAM);

  uhdr_compressed_image_t null_dest{};
  EXPECT_EQ(copyOwnedBufferToCompressedImage(owned, &null_dest).error_code,
            UHDR_CODEC_INVALID_PARAM);

  std::vector<uint8_t> small_buf(kSize - 1, 0);
  uhdr_compressed_image_t small_dest{};
  small_dest.data = small_buf.data();
  small_dest.capacity = small_buf.size();
  EXPECT_EQ(copyOwnedBufferToCompressedImage(owned, &small_dest).error_code,
            UHDR_CODEC_MEM_ERROR);
  EXPECT_EQ(small_dest.data_sz, 0u);

  std::vector<uint8_t> ok_buf(kSize, 0);
  uhdr_compressed_image_t ok_dest{};
  ok_dest.data = ok_buf.data();
  ok_dest.capacity = ok_buf.size();
  EXPECT_EQ(copyOwnedBufferToCompressedImage(owned, &ok_dest).error_code,
            UHDR_CODEC_OK);
  EXPECT_EQ(ok_dest.data_sz, kSize);
  EXPECT_EQ(std::memcmp(ok_buf.data(), raw, kSize), 0);

  uhdr_compressed_image_ext_t ext(UHDR_CG_BT_709, UHDR_CT_SRGB,
                                  UHDR_CR_FULL_RANGE, std::move(owned));
  EXPECT_EQ(ext.data, raw);
  EXPECT_EQ(ext.capacity, kSize);
  EXPECT_EQ(ext.data_sz, kSize);
  EXPECT_EQ(ext.cg, UHDR_CG_BT_709);
  EXPECT_EQ(ext.ct, UHDR_CT_SRGB);
  EXPECT_EQ(ext.range, UHDR_CR_FULL_RANGE);
  EXPECT_EQ(std::memcmp(ext.data, ok_buf.data(), kSize), 0);
}

TEST_F(UltraHdrApiTest, HagcModeValidationAndReset) {
  EXPECT_EQ(uhdr_enc_set_hagc_mode(nullptr, UHDR_HAGC_DISABLED).error_code,
            UHDR_CODEC_INVALID_PARAM);

  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  EXPECT_EQ(uhdr_enc_set_hagc_mode(dec, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code,
            UHDR_CODEC_INVALID_PARAM);
  uhdr_release_decoder(dec);

  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);
  auto* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  ASSERT_NE(handle, nullptr);
  EXPECT_EQ(handle->m_hagc_mode, UHDR_HAGC_DISABLED);

  EXPECT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(handle->m_hagc_mode, UHDR_HAGC_DERIVE_FROM_GAINMAP);

  // Invalid enum values must fail without mutating encoder state.
  EXPECT_EQ(uhdr_enc_set_hagc_mode(enc, static_cast<uhdr_hagc_mode_t>(-1)).error_code,
            UHDR_CODEC_INVALID_PARAM);
  EXPECT_EQ(uhdr_enc_set_hagc_mode(enc, static_cast<uhdr_hagc_mode_t>(2)).error_code,
            UHDR_CODEC_INVALID_PARAM);
  EXPECT_EQ(handle->m_hagc_mode, UHDR_HAGC_DERIVE_FROM_GAINMAP);

  // Once uhdr_encode() has sailed, uhdr_enc_set_hagc_mode() returns UHDR_CODEC_INVALID_OPERATION.
  ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DISABLED).error_code,
            UHDR_CODEC_INVALID_OPERATION);

  // uhdr_reset_encoder() restores default UHDR_HAGC_DISABLED and re-opens configuration.
  uhdr_reset_encoder(enc);
  EXPECT_EQ(handle->m_hagc_mode, UHDR_HAGC_DISABLED);
  EXPECT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);

  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, JpegHagcEndToEndAcrossIntents) {
  auto verifyDecodedHagcAndImage = [](uhdr_compressed_image_t* encoded, bool expect_hagc) {
    ASSERT_NE(encoded, nullptr);
    ASSERT_GT(encoded->data_sz, 0u);
    EXPECT_EQ(is_uhdr_image(encoded->data, static_cast<int>(encoded->data_sz)), 1);
    EXPECT_EQ(uhdr_is_supported_gainmap_image(encoded->data, encoded->data_sz), 1);

    uhdr_codec_private_t* dec = uhdr_create_decoder();
    ASSERT_NE(dec, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(dec, encoded).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);

    uhdr_mem_block_t* icc = uhdr_dec_get_icc(dec);
    ASSERT_NE(icc, nullptr);
    ASSERT_NE(icc->data, nullptr);
    ASSERT_GT(icc->data_sz, 0u);

    std::vector<uint8_t> hagc_bytes;
    if (expect_hagc) {
      ASSERT_TRUE(IccHelper::readIccHagc(icc->data, icc->data_sz, hagc_bytes));
      smpte2094_50::DynamicMetadata parsed;
      ASSERT_EQ(
          smpte2094_50::parseSt2094_50(hagc_bytes.data(), hagc_bytes.size(), parsed).error_code,
          UHDR_CODEC_OK);
      ASSERT_EQ(smpte2094_50::validateDynamicMetadata(parsed).error_code, UHDR_CODEC_OK);
      EXPECT_EQ(parsed.rules.size(), 1u);
    } else {
      EXPECT_FALSE(IccHelper::readIccHagc(icc->data, icc->data_sz, hagc_bytes));
    }

    ASSERT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);
    uhdr_raw_image_t* decoded = uhdr_get_decoded_image(dec);
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(decoded->w, kImageWidth);
    EXPECT_EQ(decoded->h, kImageHeight);

    uhdr_release_decoder(dec);
  };

  // Baseline default vs explicit UHDR_HAGC_DISABLED bit-exactness on API-1.
  std::vector<uint8_t> default_stream;
  {
    uhdr_codec_private_t* enc_def = uhdr_create_encoder();
    uhdr_codec_private_t* enc_dis = uhdr_create_encoder();
    ASSERT_NE(enc_def, nullptr);
    ASSERT_NE(enc_dis, nullptr);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc_def, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc_def, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc_dis, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc_dis, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_mode(enc_dis, UHDR_HAGC_DISABLED).error_code, UHDR_CODEC_OK);

    ASSERT_EQ(uhdr_encode(enc_def).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc_dis).error_code, UHDR_CODEC_OK);
    uhdr_compressed_image_t* out_def = uhdr_get_encoded_stream(enc_def);
    uhdr_compressed_image_t* out_dis = uhdr_get_encoded_stream(enc_dis);
    ASSERT_NE(out_def, nullptr);
    ASSERT_NE(out_dis, nullptr);
    ASSERT_EQ(out_def->data_sz, out_dis->data_sz);
    EXPECT_EQ(std::memcmp(out_def->data, out_dis->data, out_def->data_sz), 0);
    verifyDecodedHagcAndImage(out_def, /*expect_hagc=*/false);

    default_stream.assign(static_cast<const uint8_t*>(out_def->data),
                          static_cast<const uint8_t*>(out_def->data) + out_def->data_sz);
    uhdr_release_encoder(enc_def);
    uhdr_release_encoder(enc_dis);
  }

  // API-0 with HAGC
  {
    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyDecodedHagcAndImage(uhdr_get_encoded_stream(enc), /*expect_hagc=*/true);
    uhdr_release_encoder(enc);
  }

  // API-1 with HAGC
  {
    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyDecodedHagcAndImage(uhdr_get_encoded_stream(enc), /*expect_hagc=*/true);
    uhdr_release_encoder(enc);
  }

  // API-2 with HAGC
  {
    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_compressed_image(enc, &mSdrCompressed, UHDR_SDR_IMG).error_code,
              UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyDecodedHagcAndImage(uhdr_get_encoded_stream(enc), /*expect_hagc=*/true);
    uhdr_release_encoder(enc);
  }

  // API-3 with HAGC
  {
    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_compressed_image(enc, &mSdrCompressed, UHDR_SDR_IMG).error_code,
              UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyDecodedHagcAndImage(uhdr_get_encoded_stream(enc), /*expect_hagc=*/true);
    uhdr_release_encoder(enc);
  }

  // API-4 with HAGC (using base & gain map extracted from default_stream which had no HAGC)
  {
    uhdr_compressed_image_t src{};
    src.data = default_stream.data();
    src.data_sz = default_stream.size();
    src.capacity = default_stream.size();

    uhdr_codec_private_t* probe_dec = uhdr_create_decoder();
    ASSERT_NE(probe_dec, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(probe_dec, &src).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_probe(probe_dec).error_code, UHDR_CODEC_OK);
    uhdr_mem_block_t* base_blk = uhdr_dec_get_base_image(probe_dec);
    uhdr_mem_block_t* gm_blk = uhdr_dec_get_gainmap_image(probe_dec);
    uhdr_gainmap_metadata_t* gm_meta = uhdr_dec_get_gainmap_metadata(probe_dec);
    ASSERT_NE(base_blk, nullptr);
    ASSERT_NE(gm_blk, nullptr);
    ASSERT_NE(gm_meta, nullptr);

    uhdr_compressed_image_t base_img{};
    base_img.data = base_blk->data;
    base_img.data_sz = base_blk->data_sz;
    base_img.capacity = base_blk->capacity;
    base_img.cg = UHDR_CG_BT_709;

    uhdr_compressed_image_t gm_img{};
    gm_img.data = gm_blk->data;
    gm_img.data_sz = gm_blk->data_sz;
    gm_img.capacity = gm_blk->capacity;

    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_compressed_image(enc, &base_img, UHDR_BASE_IMG).error_code,
              UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_gainmap_image(enc, &gm_img, gm_meta).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyDecodedHagcAndImage(uhdr_get_encoded_stream(enc), /*expect_hagc=*/true);

    uhdr_release_encoder(enc);
    uhdr_release_decoder(probe_dec);
  }

  // API-2 and API-3 with HAGC (derived and sideloaded) accept target peak brightness == 203 nits
  // (kSdrWhiteNits -> hdr_capacity_max == hdr_capacity_min == 1.0f), matching API-0 and API-1.
  {
    smpte2094_50::DynamicMetadata sideload_meta{};
    sideload_meta.hdr_reference_white = 203.0f;
    sideload_meta.has_adaptive_tone_map_flag = true;
    sideload_meta.baseline_hdr_headroom_log2 = 0.0f;
    smpte2094_50::ToneMappingRule rule{};
    rule.alternate_hdr_headroom_log2 = 2.0f;
    rule.mix.max = 1.0f;
    rule.use_pchip_slope = false;
    rule.curve = {{0.0f, 0.0f, 0.0f}, {1.0f, 2.0f, 0.0f}};
    sideload_meta.rules = {rule};
    std::vector<uint8_t> sideload_bytes;
    ASSERT_EQ(smpte2094_50::encodeSt2094_50(sideload_meta, sideload_bytes).error_code,
              UHDR_CODEC_OK);
    uhdr_mem_block_t sideload_blk{sideload_bytes.data(), sideload_bytes.size(),
                                  sideload_bytes.size()};

    for (bool api2 : {true, false}) {
      for (bool sideload : {false, true}) {
        uhdr_codec_private_t* enc = uhdr_create_encoder();
        ASSERT_NE(enc, nullptr);
        ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
        if (api2) {
          ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
        }
        ASSERT_EQ(uhdr_enc_set_compressed_image(enc, &mSdrCompressed, UHDR_SDR_IMG).error_code,
                  UHDR_CODEC_OK);
        ASSERT_EQ(uhdr_enc_set_target_display_peak_brightness(enc, 203.0f).error_code,
                  UHDR_CODEC_OK);
        if (sideload) {
          ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &sideload_blk).error_code, UHDR_CODEC_OK);
        } else {
          ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code,
                    UHDR_CODEC_OK);
        }
        ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK)
            << "api2=" << api2 << " sideload=" << sideload;
        uhdr_compressed_image_t* encoded = uhdr_get_encoded_stream(enc);
        ASSERT_NE(encoded, nullptr);
        ASSERT_GT(encoded->data_sz, 0u);
        JpegDecoderHelper dec_helper;
        ASSERT_EQ(dec_helper.parseImage(encoded->data, encoded->data_sz).error_code, UHDR_CODEC_OK);
        ASSERT_GT(dec_helper.getICCSize(), 0u);
        std::vector<uint8_t> extracted_hagc;
        EXPECT_TRUE(IccHelper::readIccHagc(dec_helper.getICCPtr(), dec_helper.getICCSize(),
                                           extracted_hagc));
        EXPECT_FALSE(extracted_hagc.empty());
        if (sideload) {
          EXPECT_EQ(extracted_hagc, sideload_bytes);
        }
        uhdr_release_encoder(enc);
      }
    }
  }
}

namespace {

std::vector<uint8_t> buildSingleImageJpegWithApp2Markers(
    const uint8_t* sdr_jpg, size_t sdr_size,
    const std::vector<std::vector<uint8_t>>& app2_payloads) {
  if (sdr_jpg == nullptr || sdr_size < 4 || sdr_jpg[0] != 0xFF || sdr_jpg[1] != 0xD8) {
    return {};
  }
  std::vector<uint8_t> out = {0xFF, 0xD8};
  for (const auto& payload : app2_payloads) {
    const size_t seg_len = payload.size() + 2;
    const uint8_t hdr[4] = {0xFF, 0xE2, static_cast<uint8_t>((seg_len >> 8) & 0xFF),
                            static_cast<uint8_t>(seg_len & 0xFF)};
    out.insert(out.end(), hdr, hdr + 4);
    out.insert(out.end(), payload.begin(), payload.end());
  }
  // Copy existing segments from sdr_jpg except any existing ICC_PROFILE APP2 segment.
  size_t pos = 2;
  while (pos + 1 < sdr_size) {
    if (sdr_jpg[pos] != 0xFF) return {};
    const size_t m_start = pos;
    while (pos < sdr_size && sdr_jpg[pos] == 0xFF) ++pos;
    if (pos >= sdr_size) return {};
    const uint8_t marker = sdr_jpg[pos++];
    if (marker == 0xDA || marker == 0xD9) {
      out.insert(out.end(), sdr_jpg + m_start, sdr_jpg + sdr_size);
      return out;
    }
    if (marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
      out.insert(out.end(), sdr_jpg + m_start, sdr_jpg + pos);
      continue;
    }
    if (pos + 2 > sdr_size) return {};
    const size_t seg_len = (static_cast<size_t>(sdr_jpg[pos]) << 8) | sdr_jpg[pos + 1];
    if (seg_len < 2 || seg_len > sdr_size - pos) return {};
    const size_t p_len = seg_len - 2;
    const bool is_icc =
        (marker == 0xE2 && p_len >= 12 && std::memcmp(sdr_jpg + pos + 2, "ICC_PROFILE\0", 12) == 0);
    if (!is_icc) {
      out.insert(out.end(), sdr_jpg + m_start, sdr_jpg + pos + seg_len);
    }
    pos += seg_len;
  }
  return out;
}

}  // namespace

TEST_F(UltraHdrApiTest, HagcOnlyJpegProbeDecodeEffectsAndMultiChunkIcc) {
  // 1. Encode Dual JPEG_R with HAGC, extract primary JPEG via uhdr_dec_get_base_image(), and
  //    verify C API probe, getters, decode, display boosts, color transfers, and effects.
  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);
  ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
  uhdr_compressed_image_t* dual_stream = uhdr_get_encoded_stream(enc);
  ASSERT_NE(dual_stream, nullptr);

  uhdr_codec_private_t* split_dec = uhdr_create_decoder();
  ASSERT_NE(split_dec, nullptr);
  ASSERT_EQ(uhdr_dec_set_image(split_dec, dual_stream).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_probe(split_dec).error_code, UHDR_CODEC_OK);
  uhdr_mem_block_t* base_blk = uhdr_dec_get_base_image(split_dec);
  ASSERT_NE(base_blk, nullptr);
  std::vector<uint8_t> hagc_only(static_cast<const uint8_t*>(base_blk->data),
                                 static_cast<const uint8_t*>(base_blk->data) + base_blk->data_sz);
  uhdr_release_decoder(split_dec);
  uhdr_release_encoder(enc);

  EXPECT_EQ(is_uhdr_image(hagc_only.data(), static_cast<int>(hagc_only.size())), 1);
  // HAGC-only JPEG has no spatial gain map, so uhdr_is_supported_gainmap_image() must return 0.
  EXPECT_EQ(uhdr_is_supported_gainmap_image(hagc_only.data(), hagc_only.size()), 0);

  uhdr_compressed_image_t hagc_img{};
  hagc_img.data = hagc_only.data();
  hagc_img.data_sz = hagc_only.size();
  hagc_img.capacity = hagc_only.size();

  for (const auto& [fmt, ct] : std::vector<std::pair<uhdr_img_fmt_t, uhdr_color_transfer_t>>{
           {UHDR_IMG_FMT_32bppRGBA8888, UHDR_CT_SRGB},
           {UHDR_IMG_FMT_64bppRGBAHalfFloat, UHDR_CT_LINEAR},
           {UHDR_IMG_FMT_32bppRGBA1010102, UHDR_CT_HLG},
           {UHDR_IMG_FMT_32bppRGBA1010102, UHDR_CT_PQ}}) {
    uhdr_codec_private_t* dec = uhdr_create_decoder();
    ASSERT_NE(dec, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(dec, &hagc_img).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_set_out_img_format(dec, fmt).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_set_out_color_transfer(dec, ct).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_set_out_max_display_boost(dec, 3.0f).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);

    EXPECT_EQ(uhdr_dec_get_image_width(dec), static_cast<int>(kImageWidth));
    EXPECT_EQ(uhdr_dec_get_image_height(dec), static_cast<int>(kImageHeight));
    EXPECT_EQ(uhdr_dec_get_gainmap_width(dec), 0);
    EXPECT_EQ(uhdr_dec_get_gainmap_height(dec), 0);
    EXPECT_NE(uhdr_dec_get_icc(dec), nullptr);
    EXPECT_NE(uhdr_dec_get_base_image(dec), nullptr);
    EXPECT_EQ(uhdr_dec_get_gainmap_image(dec), nullptr);
    uhdr_gainmap_metadata_t* meta = uhdr_dec_get_gainmap_metadata(dec);
    ASSERT_NE(meta, nullptr);
    EXPECT_GE(meta->hdr_capacity_min, 1.0f);
    EXPECT_GE(meta->hdr_capacity_max, meta->hdr_capacity_min);

    ASSERT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);
    uhdr_raw_image_t* decoded = uhdr_get_decoded_image(dec);
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(decoded->w, kImageWidth);
    EXPECT_EQ(decoded->h, kImageHeight);
    EXPECT_EQ(decoded->fmt, fmt);
    EXPECT_EQ(decoded->ct, ct);
    EXPECT_EQ(uhdr_get_decoded_gainmap_image(dec), nullptr);
    uhdr_release_decoder(dec);
  }

  // 2. Post-decode effects (mirror, rotate, crop, resize) on HAGC-only JPEG must succeed cleanly
  //    without dereferencing or dividing by a null/0x0 spatial gainmap buffer.
  {
    uhdr_codec_private_t* dec = uhdr_create_decoder();
    ASSERT_NE(dec, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(dec, &hagc_img).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
              UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_set_out_color_transfer(dec, UHDR_CT_LINEAR).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_add_effect_mirror(dec, UHDR_MIRROR_HORIZONTAL).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_add_effect_rotate(dec, 90).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_add_effect_crop(dec, 0, 32, 0, 32).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_add_effect_resize(dec, 16, 16).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);
    uhdr_raw_image_t* decoded = uhdr_get_decoded_image(dec);
    ASSERT_NE(decoded, nullptr);
    EXPECT_EQ(decoded->w, 16u);
    EXPECT_EQ(decoded->h, 16u);
    EXPECT_EQ(uhdr_get_decoded_gainmap_image(dec), nullptr);
    uhdr_release_decoder(dec);
  }

  // 3. Multi-chunk APP2 ICC_PROFILE (3 chunks) HAGC-only JPEG probes and decodes identically.
  {
    smpte2094_50::DynamicMetadata hagc{};
    hagc.hdr_reference_white = 203.0f;
    hagc.has_adaptive_tone_map_flag = true;
    hagc.baseline_hdr_headroom_log2 = 0.0f;
    smpte2094_50::ToneMappingRule rule{};
    rule.alternate_hdr_headroom_log2 = 2.0f;
    rule.mix.max = 1.0f;
    rule.use_pchip_slope = true;
    rule.curve = {{0.0f, 0.0f, 0.0f}, {0.5f, 1.0f, 0.0f}, {1.0f, 2.0f, 0.0f}};
    hagc.rules = {rule};
    ASSERT_EQ(smpte2094_50::populateImplicitParameters(hagc).error_code, UHDR_CODEC_OK);
    std::vector<uint8_t> hagc_bytes;
    ASSERT_EQ(smpte2094_50::encodeSt2094_50(hagc, hagc_bytes).error_code, UHDR_CODEC_OK);

    auto icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709, hagc_bytes.data(),
                                          hagc_bytes.size());
    ASSERT_NE(icc, nullptr);
    const uint8_t* raw_prof = static_cast<const uint8_t*>(icc->getData()) + kICCIdentifierSize;
    const size_t raw_len = icc->getLength() - kICCIdentifierSize;
    const size_t s1 = raw_len / 3, s2 = raw_len / 3, s3 = raw_len - s1 - s2;
    auto makeChunk = [](uint8_t seq, uint8_t tot, const uint8_t* p, size_t n) {
      std::vector<uint8_t> c(14 + n);
      std::memcpy(c.data(), "ICC_PROFILE\0", 12);
      c[12] = seq;
      c[13] = tot;
      std::memcpy(c.data() + 14, p, n);
      return c;
    };
    const std::vector<uint8_t> multi_jpg = buildSingleImageJpegWithApp2Markers(
        static_cast<const uint8_t*>(mSdrCompressed.data), mSdrCompressed.data_sz,
        {makeChunk(2, 3, raw_prof + s1, s2), makeChunk(1, 3, raw_prof, s1),
         makeChunk(3, 3, raw_prof + s1 + s2, s3)});
    ASSERT_FALSE(multi_jpg.empty());

    EXPECT_EQ(
        is_uhdr_image(const_cast<uint8_t*>(multi_jpg.data()), static_cast<int>(multi_jpg.size())),
        1);
    EXPECT_EQ(uhdr_is_supported_gainmap_image(multi_jpg.data(), multi_jpg.size()), 0);

    uhdr_compressed_image_t multi_comp{const_cast<uint8_t*>(multi_jpg.data()),
                                       multi_jpg.size(),
                                       multi_jpg.size(),
                                       UHDR_CG_UNSPECIFIED,
                                       UHDR_CT_UNSPECIFIED,
                                       UHDR_CR_UNSPECIFIED};
    uhdr_codec_private_t* dec = uhdr_create_decoder();
    ASSERT_NE(dec, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(dec, &multi_comp).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);
    ASSERT_NE(uhdr_get_decoded_image(dec), nullptr);
    uhdr_release_decoder(dec);
  }
}

TEST_F(UltraHdrApiTest, HagcOnlyJpegRejectsOrdinaryAndMalformedHagcInputs) {
  auto expectRejectedEverywhere = [](const std::vector<uint8_t>& jpg, const char* label) {
    SCOPED_TRACE(label);
    ASSERT_FALSE(jpg.empty());
    EXPECT_EQ(is_uhdr_image(const_cast<uint8_t*>(jpg.data()), static_cast<int>(jpg.size())), 0);
    EXPECT_EQ(uhdr_is_supported_gainmap_image(jpg.data(), jpg.size()), 0);

    uhdr_compressed_image_t comp{const_cast<uint8_t*>(jpg.data()),
                                 jpg.size(),
                                 jpg.size(),
                                 UHDR_CG_UNSPECIFIED,
                                 UHDR_CT_UNSPECIFIED,
                                 UHDR_CR_UNSPECIFIED};
    uhdr_codec_private_t* dec = uhdr_create_decoder();
    ASSERT_NE(dec, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(dec, &comp).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_INVALID_PARAM);
    EXPECT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_INVALID_PARAM);
    uhdr_release_decoder(dec);

    jpegr_info_struct info{};
    EXPECT_EQ(JpegR().getJPEGRInfo(&comp, &info).error_code, UHDR_CODEC_INVALID_PARAM);
    uhdr_raw_image_ext_t out(UHDR_IMG_FMT_64bppRGBAHalfFloat, UHDR_CG_UNSPECIFIED, UHDR_CT_LINEAR,
                             UHDR_CR_UNSPECIFIED, kImageWidth, kImageHeight, 1);
    EXPECT_EQ(
        JpegR()
            .decodeJPEGR(&comp, &out, FLT_MAX, UHDR_CT_LINEAR, UHDR_IMG_FMT_64bppRGBAHalfFloat)
            .error_code,
        UHDR_CODEC_INVALID_PARAM);
  };

  // 1. Ordinary SDR JPEG without 'HAGC'.
  const std::vector<uint8_t> plain_sdr(
      static_cast<const uint8_t*>(mSdrCompressed.data),
      static_cast<const uint8_t*>(mSdrCompressed.data) + mSdrCompressed.data_sz);
  expectRejectedEverywhere(plain_sdr, "ordinary SDR JPEG without HAGC");

  // 2. Single-image JPEG with has_adaptive_tone_map_flag == false.
  {
    smpte2094_50::DynamicMetadata no_atm{};
    no_atm.hdr_reference_white = 203.0f;
    no_atm.has_adaptive_tone_map_flag = false;
    std::vector<uint8_t> annex_c;
    ASSERT_EQ(smpte2094_50::encodeSt2094_50(no_atm, annex_c).error_code, UHDR_CODEC_OK);
    auto icc =
        IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709, annex_c.data(), annex_c.size());
    ASSERT_NE(icc, nullptr);
    std::vector<uint8_t> icc_payload(
        static_cast<const uint8_t*>(icc->getData()),
        static_cast<const uint8_t*>(icc->getData()) + icc->getLength());
    expectRejectedEverywhere(
        buildSingleImageJpegWithApp2Markers(plain_sdr.data(), plain_sdr.size(), {icc_payload}),
        "has_adaptive_tone_map_flag == false");
  }

  // Build valid Annex C payload for mutation tests.
  smpte2094_50::DynamicMetadata valid_meta{};
  valid_meta.hdr_reference_white = 203.0f;
  valid_meta.has_adaptive_tone_map_flag = true;
  valid_meta.baseline_hdr_headroom_log2 = 0.0f;
  smpte2094_50::ToneMappingRule rule{};
  rule.alternate_hdr_headroom_log2 = 2.0f;
  rule.mix.max = 1.0f;
  rule.use_pchip_slope = false;
  rule.curve = {{0.0f, 0.0f, 0.0f}, {1.0f, 2.0f, 0.0f}};
  valid_meta.rules = {rule};
  std::vector<uint8_t> valid_annex_c;
  ASSERT_EQ(smpte2094_50::encodeSt2094_50(valid_meta, valid_annex_c).error_code, UHDR_CODEC_OK);

  // 3. Truncated Annex C inside 'HAGC'.
  {
    std::vector<uint8_t> trunc(valid_annex_c.begin(), valid_annex_c.end() - 1);
    auto icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709, trunc.data(), trunc.size());
    ASSERT_NE(icc, nullptr);
    std::vector<uint8_t> icc_payload(
        static_cast<const uint8_t*>(icc->getData()),
        static_cast<const uint8_t*>(icc->getData()) + icc->getLength());
    expectRejectedEverywhere(
        buildSingleImageJpegWithApp2Markers(plain_sdr.data(), plain_sdr.size(), {icc_payload}),
        "truncated Annex C payload");
  }

  // 4. Invalid reserved bits in Annex C header inside 'HAGC' must fail closed, while trailing
  //    bytes (zero or non-zero per Annex C.2.1) are ignored and decode cleanly.
  {
    std::vector<uint8_t> bad_reserved = valid_annex_c;
    bad_reserved[0] |= 0x01u;
    auto icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709, bad_reserved.data(),
                                          bad_reserved.size());
    ASSERT_NE(icc, nullptr);
    std::vector<uint8_t> icc_payload(
        static_cast<const uint8_t*>(icc->getData()),
        static_cast<const uint8_t*>(icc->getData()) + icc->getLength());
    expectRejectedEverywhere(
        buildSingleImageJpegWithApp2Markers(plain_sdr.data(), plain_sdr.size(), {icc_payload}),
        "non-zero reserved bits in Annex C header");

    std::vector<uint8_t> trailing_nonzero = valid_annex_c;
    trailing_nonzero.push_back(0x01u);
    trailing_nonzero.push_back(0xABu);
    auto icc_ok = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709, trailing_nonzero.data(),
                                             trailing_nonzero.size());
    ASSERT_NE(icc_ok, nullptr);
    std::vector<uint8_t> icc_ok_payload(
        static_cast<const uint8_t*>(icc_ok->getData()),
        static_cast<const uint8_t*>(icc_ok->getData()) + icc_ok->getLength());
    auto jpg_ok =
        buildSingleImageJpegWithApp2Markers(plain_sdr.data(), plain_sdr.size(), {icc_ok_payload});
    uhdr_compressed_image_t ci_ok{jpg_ok.data(), jpg_ok.size(), jpg_ok.size(),
                                  UHDR_CG_UNSPECIFIED, UHDR_CT_UNSPECIFIED, UHDR_CR_UNSPECIFIED};
    uhdr_codec_private_t* dec_ok = uhdr_create_decoder();
    ASSERT_NE(dec_ok, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(dec_ok, &ci_ok).error_code, UHDR_CODEC_OK);
    EXPECT_EQ(uhdr_dec_probe(dec_ok).error_code, UHDR_CODEC_OK);
    uhdr_release_decoder(dec_ok);
  }

  // 5. Corrupt 'hagc' tag type in ICC profile.
  {
    auto icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709, valid_annex_c.data(),
                                          valid_annex_c.size());
    ASSERT_NE(icc, nullptr);
    std::vector<uint8_t> icc_payload(
        static_cast<const uint8_t*>(icc->getData()),
        static_cast<const uint8_t*>(icc->getData()) + icc->getLength());
    // Corrupt last tag's type descriptor ('hagc' -> 'bad!').
    for (size_t i = kICCIdentifierSize + sizeof(ICCHeader); i + 4 <= icc_payload.size(); ++i) {
      if (std::memcmp(icc_payload.data() + i, "hagc", 4) == 0) {
        std::memcpy(icc_payload.data() + i, "bad!", 4);
        break;
      }
    }
    expectRejectedEverywhere(
        buildSingleImageJpegWithApp2Markers(plain_sdr.data(), plain_sdr.size(), {icc_payload}),
        "corrupt hagc tag type");
  }

  // 6. Incomplete multi-chunk ICC_PROFILE (chunk 1/2 without chunk 2/2).
  {
    auto icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709, valid_annex_c.data(),
                                          valid_annex_c.size());
    ASSERT_NE(icc, nullptr);
    std::vector<uint8_t> chunk1(static_cast<const uint8_t*>(icc->getData()),
                                static_cast<const uint8_t*>(icc->getData()) + icc->getLength() / 2);
    chunk1[12] = 1;
    chunk1[13] = 2;
    expectRejectedEverywhere(
        buildSingleImageJpegWithApp2Markers(plain_sdr.data(), plain_sdr.size(), {chunk1}),
        "incomplete multi-chunk ICC APP2");
  }

  // 7. 2-image Dual JPEG_R + 'HAGC' with corrupted MPF association must be rejected by
  //    uhdr_is_supported_gainmap_image and getJPEGRInfoForProbe (never falling back to HAGC-only).
  {
    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    uhdr_compressed_image_t* dual = uhdr_get_encoded_stream(enc);
    ASSERT_NE(dual, nullptr);
    std::vector<uint8_t> broken_mpf(static_cast<const uint8_t*>(dual->data),
                                    static_cast<const uint8_t*>(dual->data) + dual->data_sz);
    uhdr_release_encoder(enc);

    // Corrupt MPF version ("0100" -> "9999") inside the primary image's APP2 MPF segment.
    bool corrupted = false;
    for (size_t i = 2; i + 16 <= broken_mpf.size(); ++i) {
      if (broken_mpf[i] == 0xFF && broken_mpf[i + 1] == 0xE2 &&
          std::memcmp(broken_mpf.data() + i + 4, "MPF\0", 4) == 0) {
        for (size_t j = i + 8; j + 4 <= broken_mpf.size() && j < i + 64; ++j) {
          if (std::memcmp(broken_mpf.data() + j, "0100", 4) == 0) {
            std::memcpy(broken_mpf.data() + j, "9999", 4);
            corrupted = true;
            break;
          }
        }
        break;
      }
    }
    ASSERT_TRUE(corrupted);
    EXPECT_EQ(uhdr_is_supported_gainmap_image(broken_mpf.data(), broken_mpf.size()), 0);
    uhdr_compressed_image_t broken_comp{broken_mpf.data(),   broken_mpf.size(),
                                        broken_mpf.size(),   UHDR_CG_UNSPECIFIED,
                                        UHDR_CT_UNSPECIFIED, UHDR_CR_UNSPECIFIED};
    jpegr_info_struct info{};
    EXPECT_EQ(JpegR().getJPEGRInfoForProbe(&broken_comp, &info).error_code,
              UHDR_CODEC_INVALID_PARAM);
  }
}

TEST_F(UltraHdrApiTest, HagcDataSideloadAllApisAndCameraPattern) {
  auto makeCustomHagcBytes = [](float alt_headroom_log2, float mid_gain_log2) {
    smpte2094_50::DynamicMetadata meta{};
    meta.hdr_reference_white = 203.0f;
    meta.has_adaptive_tone_map_flag = true;
    meta.baseline_hdr_headroom_log2 = 0.0f;
    smpte2094_50::ToneMappingRule rule{};
    rule.alternate_hdr_headroom_log2 = alt_headroom_log2;
    rule.mix.max = 1.0f;
    rule.use_pchip_slope = true;
    rule.curve = {{0.0f, 0.0f, 0.0f}, {0.5f, mid_gain_log2, 0.0f}, {1.0f, alt_headroom_log2, 0.0f}};
    meta.rules = {rule};
    EXPECT_EQ(smpte2094_50::populateImplicitParameters(meta).error_code, UHDR_CODEC_OK);
    std::vector<uint8_t> bytes;
    EXPECT_EQ(smpte2094_50::encodeSt2094_50(meta, bytes).error_code, UHDR_CODEC_OK);
    return bytes;
  };

  const std::vector<uint8_t> hal_hagc = makeCustomHagcBytes(2.5f, 1.25f);
  const std::vector<uint8_t> hal_hagc_alt = makeCustomHagcBytes(1.75f, 0.75f);
  ASSERT_GE(hal_hagc.size(), 2u);
  ASSERT_GE(hal_hagc_alt.size(), 2u);
  ASSERT_NE(hal_hagc, hal_hagc_alt);

  auto verifyEmbeddedHagcExact =
      [](uhdr_compressed_image_t* encoded, const std::vector<uint8_t>& expected_hagc,
         bool expect_hagc_present, int expect_gm_w = -1, int expect_gm_h = -1) {
        ASSERT_NE(encoded, nullptr);
        ASSERT_NE(encoded->data, nullptr);
        ASSERT_GT(encoded->data_sz, 0u);

        uhdr_codec_private_t* dec = uhdr_create_decoder();
        ASSERT_NE(dec, nullptr);
        ASSERT_EQ(uhdr_dec_set_image(dec, encoded).error_code, UHDR_CODEC_OK);
        ASSERT_EQ(uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_64bppRGBAHalfFloat).error_code,
                  UHDR_CODEC_OK);
        ASSERT_EQ(uhdr_dec_set_out_color_transfer(dec, UHDR_CT_LINEAR).error_code, UHDR_CODEC_OK);
        ASSERT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);

        if (expect_gm_w > 0) EXPECT_EQ(uhdr_dec_get_gainmap_width(dec), expect_gm_w);
        if (expect_gm_h > 0) EXPECT_EQ(uhdr_dec_get_gainmap_height(dec), expect_gm_h);

        uhdr_mem_block_t* icc = uhdr_dec_get_icc(dec);
        ASSERT_NE(icc, nullptr);
        std::vector<uint8_t> extracted;
        const bool found = IccHelper::readIccHagc(icc->data, icc->data_sz, extracted);
        EXPECT_EQ(found, expect_hagc_present);
        if (expect_hagc_present) {
          EXPECT_EQ(extracted, expected_hagc);
        }

        ASSERT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);
        uhdr_raw_image_t* decoded = uhdr_get_decoded_image(dec);
        ASSERT_NE(decoded, nullptr);
        EXPECT_EQ(decoded->w, kImageWidth);
        EXPECT_EQ(decoded->h, kImageHeight);

        uhdr_release_decoder(dec);
      };

  uhdr_mem_block_t hagc_blk{const_cast<uint8_t*>(hal_hagc.data()), hal_hagc.size(),
                            hal_hagc.size()};

  // API-0 with uhdr_enc_set_hagc_data + caller buffer ownership check + Camera2 Android params.
  std::vector<uint8_t> default_stream;
  {
    std::vector<uint8_t> ephemeral_hagc = hal_hagc;
    uhdr_mem_block_t ephemeral_blk{ephemeral_hagc.data(), ephemeral_hagc.size(),
                                   ephemeral_hagc.size()};
    std::vector<uint8_t> fake_exif = {'E', 'x', 'i', 'f', 0, 0, 'M', 'M', 0, 42};
    uhdr_mem_block_t exif_blk{fake_exif.data(), fake_exif.size(), fake_exif.size()};

    uhdr_raw_image_t p010_limited = mHdrRaw;
    p010_limited.range = UHDR_CR_LIMITED_RANGE;

    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_gainmap_scale_factor(enc, 4).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_quality(enc, 85, UHDR_GAIN_MAP_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_using_multi_channel_gainmap(enc, 0).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_preset(enc, UHDR_USAGE_REALTIME).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_quality(enc, 95, UHDR_BASE_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_exif_data(enc, &exif_blk).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &p010_limited, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &ephemeral_blk).error_code, UHDR_CODEC_OK);

    // Mutate caller buffer after setter returns to verify deep copy.
    std::fill(ephemeral_hagc.begin(), ephemeral_hagc.end(), 0xFFu);

    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyEmbeddedHagcExact(uhdr_get_encoded_stream(enc), hal_hagc, /*expect_hagc_present=*/true,
                            static_cast<int>(kImageWidth / 4), static_cast<int>(kImageHeight / 4));

    // Reset must clear stored HAGC payload so a subsequent encode emits no 'HAGC' tag.
    uhdr_reset_encoder(enc);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    uhdr_compressed_image_t* no_hagc_out = uhdr_get_encoded_stream(enc);
    verifyEmbeddedHagcExact(no_hagc_out, {}, /*expect_hagc_present=*/false);
    default_stream.assign(static_cast<const uint8_t*>(no_hagc_out->data),
                          static_cast<const uint8_t*>(no_hagc_out->data) + no_hagc_out->data_sz);

    // Also verify P010 PQ without EXIF & prove sideload bypasses the GainMap-to-HAGC L1 solver.
    uhdr_reset_encoder(enc);
    uhdr_raw_image_t p010_pq = mHdrRaw;
    p010_pq.ct = UHDR_CT_PQ;
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &p010_pq, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    {
      uhdr_codec_private_t* dec = uhdr_create_decoder();
      ASSERT_EQ(uhdr_dec_set_image(dec, uhdr_get_encoded_stream(enc)).error_code, UHDR_CODEC_OK);
      ASSERT_EQ(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
      uhdr_mem_block_t* icc = uhdr_dec_get_icc(dec);
      ASSERT_NE(icc, nullptr);
      std::vector<uint8_t> derived_hagc;
      ASSERT_TRUE(IccHelper::readIccHagc(icc->data, icc->data_sz, derived_hagc));
      EXPECT_NE(derived_hagc, hal_hagc);
      uhdr_release_decoder(dec);
    }
    uhdr_reset_encoder(enc);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &p010_pq, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &hagc_blk).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyEmbeddedHagcExact(uhdr_get_encoded_stream(enc), hal_hagc, /*expect_hagc_present=*/true);
    uhdr_release_encoder(enc);
  }

  // API-1 with uhdr_enc_set_hagc_data + replacement check.
  {
    uhdr_mem_block_t alt_blk{const_cast<uint8_t*>(hal_hagc_alt.data()), hal_hagc_alt.size(),
                             hal_hagc_alt.size()};
    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &hagc_blk).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &alt_blk).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyEmbeddedHagcExact(uhdr_get_encoded_stream(enc), hal_hagc_alt,
                            /*expect_hagc_present=*/true);
    uhdr_release_encoder(enc);
  }

  // API-2 with uhdr_enc_set_hagc_data.
  {
    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mSdrRaw, UHDR_SDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_compressed_image(enc, &mSdrCompressed, UHDR_SDR_IMG).error_code,
              UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &hagc_blk).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyEmbeddedHagcExact(uhdr_get_encoded_stream(enc), hal_hagc, /*expect_hagc_present=*/true);
    uhdr_release_encoder(enc);
  }

  // API-3 with uhdr_enc_set_hagc_data (exact Camera2 JpegRCompositeStream mSupportInternalJpeg
  // pattern).
  {
    uhdr_raw_image_t p010_limited = mHdrRaw;
    p010_limited.range = UHDR_CR_LIMITED_RANGE;

    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_gainmap_scale_factor(enc, 4).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_quality(enc, 85, UHDR_GAIN_MAP_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_using_multi_channel_gainmap(enc, 0).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_preset(enc, UHDR_USAGE_REALTIME).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_raw_image(enc, &p010_limited, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_compressed_image(enc, &mSdrCompressed, UHDR_SDR_IMG).error_code,
              UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &hagc_blk).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyEmbeddedHagcExact(uhdr_get_encoded_stream(enc), hal_hagc, /*expect_hagc_present=*/true,
                            static_cast<int>(kImageWidth / 4), static_cast<int>(kImageHeight / 4));
    uhdr_release_encoder(enc);
  }

  // API-4 with uhdr_enc_set_hagc_data (pre-compressed base + gainmap, e.g. LyricCameraHAL).
  {
    uhdr_compressed_image_t src{default_stream.data(), default_stream.size(), default_stream.size(),
                                UHDR_CG_UNSPECIFIED,   UHDR_CT_UNSPECIFIED,   UHDR_CR_UNSPECIFIED};
    uhdr_codec_private_t* probe_dec = uhdr_create_decoder();
    ASSERT_NE(probe_dec, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(probe_dec, &src).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_probe(probe_dec).error_code, UHDR_CODEC_OK);
    uhdr_mem_block_t* base_blk = uhdr_dec_get_base_image(probe_dec);
    uhdr_mem_block_t* gm_blk = uhdr_dec_get_gainmap_image(probe_dec);
    uhdr_gainmap_metadata_t* gm_meta = uhdr_dec_get_gainmap_metadata(probe_dec);
    ASSERT_NE(base_blk, nullptr);
    ASSERT_NE(gm_blk, nullptr);
    ASSERT_NE(gm_meta, nullptr);

    uhdr_compressed_image_t base_img{base_blk->data, base_blk->data_sz,   base_blk->capacity,
                                     UHDR_CG_BT_709, UHDR_CT_UNSPECIFIED, UHDR_CR_UNSPECIFIED};
    uhdr_compressed_image_t gm_img{gm_blk->data,        gm_blk->data_sz,     gm_blk->capacity,
                                   UHDR_CG_UNSPECIFIED, UHDR_CT_UNSPECIFIED, UHDR_CR_UNSPECIFIED};

    uhdr_codec_private_t* enc = uhdr_create_encoder();
    ASSERT_NE(enc, nullptr);
    ASSERT_EQ(uhdr_enc_set_compressed_image(enc, &base_img, UHDR_BASE_IMG).error_code,
              UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_gainmap_image(enc, &gm_img, gm_meta).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &hagc_blk).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
    verifyEmbeddedHagcExact(uhdr_get_encoded_stream(enc), hal_hagc, /*expect_hagc_present=*/true);

    uhdr_release_encoder(enc);
    uhdr_release_decoder(probe_dec);
  }
}

TEST_F(UltraHdrApiTest, HagcDataSideloadValidationAndErrors) {
  smpte2094_50::DynamicMetadata valid_meta{};
  valid_meta.hdr_reference_white = 203.0f;
  valid_meta.has_adaptive_tone_map_flag = true;
  valid_meta.baseline_hdr_headroom_log2 = 0.0f;
  smpte2094_50::ToneMappingRule rule{};
  rule.alternate_hdr_headroom_log2 = 2.0f;
  rule.mix.max = 1.0f;
  rule.use_pchip_slope = false;
  rule.curve = {{0.0f, 0.0f, 0.0f}, {1.0f, 2.0f, 0.0f}};
  valid_meta.rules = {rule};
  std::vector<uint8_t> valid_bytes;
  ASSERT_EQ(smpte2094_50::encodeSt2094_50(valid_meta, valid_bytes).error_code, UHDR_CODEC_OK);
  uhdr_mem_block_t valid_blk{valid_bytes.data(), valid_bytes.size(), valid_bytes.size()};

  // Null / non-encoder handle.
  EXPECT_EQ(uhdr_enc_set_hagc_data(nullptr, &valid_blk).error_code, UHDR_CODEC_INVALID_PARAM);
  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  EXPECT_EQ(uhdr_enc_set_hagc_data(dec, &valid_blk).error_code, UHDR_CODEC_INVALID_PARAM);
  uhdr_release_decoder(dec);

  uhdr_codec_private_t* enc = uhdr_create_encoder();
  ASSERT_NE(enc, nullptr);

  // Malformed descriptors / payloads.
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, nullptr).error_code, UHDR_CODEC_INVALID_PARAM);
  uhdr_mem_block_t null_data{nullptr, 4, 4};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &null_data).error_code, UHDR_CODEC_INVALID_PARAM);
  uhdr_mem_block_t empty_blk{valid_bytes.data(), 0, valid_bytes.size()};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &empty_blk).error_code, UHDR_CODEC_INVALID_PARAM);
  uhdr_mem_block_t tiny_blk{valid_bytes.data(), 1, valid_bytes.size()};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &tiny_blk).error_code, UHDR_CODEC_INVALID_PARAM);
  uhdr_mem_block_t bad_cap{valid_bytes.data(), valid_bytes.size(), valid_bytes.size() - 1};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &bad_cap).error_code, UHDR_CODEC_INVALID_PARAM);

  std::vector<uint8_t> oversized(kMaxHagcPayloadBytes + 1, 0u);
  uhdr_mem_block_t oversized_blk{oversized.data(), oversized.size(), oversized.size()};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &oversized_blk).error_code, UHDR_CODEC_INVALID_PARAM);

  std::vector<uint8_t> t35_prefixed = {0xB5u, 0x00u, 0x90u, 0x00u, 0x01u, 0x01u};
  t35_prefixed.insert(t35_prefixed.end(), valid_bytes.begin(), valid_bytes.end());
  uhdr_mem_block_t t35_blk{t35_prefixed.data(), t35_prefixed.size(), t35_prefixed.size()};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &t35_blk).error_code, UHDR_CODEC_INVALID_PARAM);

  // Invalid Annex C header reserved bits / unsupported min_app_version must be rejected.
  std::vector<uint8_t> bad_reserved = {0x01u, 0x00u};
  uhdr_mem_block_t bad_res_blk{bad_reserved.data(), bad_reserved.size(), bad_reserved.size()};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &bad_res_blk).error_code, UHDR_CODEC_INVALID_PARAM);
  std::vector<uint8_t> bad_min_ver = {0x04u, 0x00u};
  uhdr_mem_block_t bad_ver_blk{bad_min_ver.data(), bad_min_ver.size(), bad_min_ver.size()};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &bad_ver_blk).error_code, UHDR_CODEC_INVALID_PARAM);

  // Invalid HAGC enum values (including -1 and >1) must return INVALID_PARAM without UBSan.
  EXPECT_EQ(uhdr_enc_set_hagc_mode(enc, static_cast<uhdr_hagc_mode_t>(-1)).error_code,
            UHDR_CODEC_INVALID_PARAM);
  EXPECT_EQ(uhdr_enc_set_hagc_mode(enc, static_cast<uhdr_hagc_mode_t>(2)).error_code,
            UHDR_CODEC_INVALID_PARAM);
  EXPECT_EQ(uhdr_enc_set_hagc_mode(enc, static_cast<uhdr_hagc_mode_t>(999)).error_code,
            UHDR_CODEC_INVALID_PARAM);

  // Annex C.2.1 trailing bytes (zero and non-zero) and Annex C.3.3/C.3.4 clamped fields are
  // accepted.
  std::vector<uint8_t> trailing_zero = valid_bytes;
  trailing_zero.push_back(0x00u);
  uhdr_mem_block_t trailing_zero_blk{trailing_zero.data(), trailing_zero.size(),
                                     trailing_zero.size()};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &trailing_zero_blk).error_code, UHDR_CODEC_OK);
  std::vector<uint8_t> trailing_nonzero = valid_bytes;
  trailing_nonzero.push_back(0x01u);
  trailing_nonzero.push_back(0xABu);
  uhdr_mem_block_t trailing_nonzero_blk{trailing_nonzero.data(), trailing_nonzero.size(),
                                        trailing_nonzero.size()};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &trailing_nonzero_blk).error_code, UHDR_CODEC_OK);
  std::vector<uint8_t> zero_white = {0x00u, 0x80u, 0x00u, 0x00u};
  uhdr_mem_block_t zero_white_blk{zero_white.data(), zero_white.size(), zero_white.size()};
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &zero_white_blk).error_code, UHDR_CODEC_OK);
  uhdr_reset_encoder(enc);

  // Mutual exclusion with UHDR_HAGC_DERIVE_FROM_GAINMAP (both configuration orders).
  ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_compressed_image(enc, &mSdrCompressed, UHDR_SDR_IMG).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &valid_blk).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_INVALID_OPERATION);
  EXPECT_EQ(uhdr_get_encoded_stream(enc), nullptr);

  // Setter after uhdr_encode() fails with INVALID_OPERATION.
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &valid_blk).error_code, UHDR_CODEC_INVALID_OPERATION);

  // Reverse order: data first, then derive mode, then toggling back to DISABLED succeeds.
  uhdr_reset_encoder(enc);
  ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_compressed_image(enc, &mSdrCompressed, UHDR_SDR_IMG).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &valid_blk).error_code, UHDR_CODEC_OK);
  // A failed replacement must preserve the previously stored valid HAGC payload.
  EXPECT_EQ(uhdr_enc_set_hagc_data(enc, &bad_res_blk).error_code, UHDR_CODEC_INVALID_PARAM);
  ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DERIVE_FROM_GAINMAP).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_hagc_mode(enc, UHDR_HAGC_DISABLED).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_OK);
  uhdr_compressed_image_t* encoded = uhdr_get_encoded_stream(enc);
  ASSERT_NE(encoded, nullptr);
  {
    uhdr_codec_private_t* verify_dec = uhdr_create_decoder();
    ASSERT_NE(verify_dec, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(verify_dec, encoded).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_probe(verify_dec).error_code, UHDR_CODEC_OK);
    uhdr_mem_block_t* icc = uhdr_dec_get_icc(verify_dec);
    ASSERT_NE(icc, nullptr);
    std::vector<uint8_t> extracted;
    EXPECT_TRUE(IccHelper::readIccHagc(icc->data, icc->data_sz, extracted));
    EXPECT_EQ(extracted, valid_bytes);
    uhdr_release_decoder(verify_dec);
  }

#ifdef UHDR_ENABLE_HEIF
  uhdr_reset_encoder(enc);
  ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_AVIF).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &valid_blk).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_UNSUPPORTED_FEATURE);

  uhdr_reset_encoder(enc);
  ASSERT_EQ(uhdr_enc_set_raw_image(enc, &mHdrRaw, UHDR_HDR_IMG).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_output_format(enc, UHDR_CODEC_HEIF).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_enc_set_hagc_data(enc, &valid_blk).error_code, UHDR_CODEC_OK);
  EXPECT_EQ(uhdr_encode(enc).error_code, UHDR_CODEC_UNSUPPORTED_FEATURE);
#endif

  uhdr_release_encoder(enc);
}

TEST_F(UltraHdrApiTest, CreateIccWithHagcSizeQueryDirectWriteAndErrors) {
  smpte2094_50::DynamicMetadata meta{};
  meta.hdr_reference_white = 203.0f;
  meta.has_adaptive_tone_map_flag = true;
  meta.baseline_hdr_headroom_log2 = 0.0f;
  smpte2094_50::ToneMappingRule rule{};
  rule.alternate_hdr_headroom_log2 = 2.0f;
  rule.mix.max = 1.0f;
  rule.use_pchip_slope = true;
  rule.curve = {{0.0f, 0.0f, 0.0f}, {0.5f, 1.0f, 0.0f}, {1.0f, 2.0f, 0.0f}};
  meta.rules = {rule};
  ASSERT_EQ(smpte2094_50::populateImplicitParameters(meta).error_code, UHDR_CODEC_OK);
  std::vector<uint8_t> hal_hagc;
  ASSERT_EQ(smpte2094_50::encodeSt2094_50(meta, hal_hagc).error_code, UHDR_CODEC_OK);
  uhdr_mem_block_t hagc_blk{hal_hagc.data(), hal_hagc.size(), hal_hagc.size()};

  for (uhdr_color_transfer_t ct : {UHDR_CT_SRGB, UHDR_CT_LINEAR, UHDR_CT_HLG, UHDR_CT_PQ}) {
    for (uhdr_color_gamut_t cg : {UHDR_CG_BT_709, UHDR_CG_DISPLAY_P3, UHDR_CG_BT_2100}) {
      // 1. Two-step size query.
      uhdr_mem_block_t query{nullptr, 0, 0};
      ASSERT_EQ(uhdr_create_icc_with_hagc(ct, cg, &hagc_blk, &query).error_code, UHDR_CODEC_OK);
      ASSERT_GT(query.data_sz, 128u);

      // 2. Undersized buffer returns UHDR_CODEC_MEM_ERROR with exact required size.
      std::vector<uint8_t> too_small(query.data_sz - 1);
      uhdr_mem_block_t small_blk{too_small.data(), 0, too_small.size()};
      EXPECT_EQ(uhdr_create_icc_with_hagc(ct, cg, &hagc_blk, &small_blk).error_code,
                UHDR_CODEC_MEM_ERROR);
      EXPECT_EQ(small_blk.data_sz, query.data_sz);

      // 3. Exact-sized write produces raw 'acsp' ICC v4.4 matching internal helper byte-for-byte.
      std::vector<uint8_t> raw_icc(query.data_sz);
      uhdr_mem_block_t write_blk{raw_icc.data(), 0, raw_icc.size()};
      ASSERT_EQ(uhdr_create_icc_with_hagc(ct, cg, &hagc_blk, &write_blk).error_code, UHDR_CODEC_OK);
      ASSERT_EQ(write_blk.data_sz, query.data_sz);
      EXPECT_EQ(std::memcmp(raw_icc.data() + 36, "acsp", 4), 0);
      EXPECT_EQ(raw_icc[8], 4u);
      EXPECT_EQ(raw_icc[9], 0x40u);

      std::vector<uint8_t> expected_icc;
      ASSERT_EQ(
          encodeRawIccProfileWithEncodedHagc(ct, cg, hal_hagc.data(), hal_hagc.size(), expected_icc)
              .error_code,
          UHDR_CODEC_OK);
      EXPECT_EQ(raw_icc, expected_icc);

      std::vector<uint8_t> extracted;
      EXPECT_TRUE(IccHelper::readIccHagc(raw_icc.data(), raw_icc.size(), extracted));
      EXPECT_EQ(extracted, hal_hagc);
    }
  }

  // Error cases.
  uhdr_mem_block_t q{nullptr, 0, 0};
  EXPECT_EQ(uhdr_create_icc_with_hagc(UHDR_CT_SRGB, UHDR_CG_BT_709, &hagc_blk, nullptr).error_code,
            UHDR_CODEC_INVALID_PARAM);
  uhdr_mem_block_t bad_null{nullptr, 0, 128};
  EXPECT_EQ(
      uhdr_create_icc_with_hagc(UHDR_CT_SRGB, UHDR_CG_BT_709, &hagc_blk, &bad_null).error_code,
      UHDR_CODEC_INVALID_PARAM);
  EXPECT_EQ(
      uhdr_create_icc_with_hagc(UHDR_CT_UNSPECIFIED, UHDR_CG_BT_709, &hagc_blk, &q).error_code,
      UHDR_CODEC_INVALID_PARAM);
  EXPECT_EQ(uhdr_create_icc_with_hagc(UHDR_CT_SRGB, UHDR_CG_UNSPECIFIED, &hagc_blk, &q).error_code,
            UHDR_CODEC_INVALID_PARAM);
  EXPECT_EQ(uhdr_create_icc_with_hagc(UHDR_CT_SRGB, UHDR_CG_BT_709, nullptr, &q).error_code,
            UHDR_CODEC_INVALID_PARAM);
  std::vector<uint8_t> t35 = {0xB5u, 0x00u, 0x90u, 0x00u, 0x01u, 0x01u};
  t35.insert(t35.end(), hal_hagc.begin(), hal_hagc.end());
  uhdr_mem_block_t t35_blk{t35.data(), t35.size(), t35.size()};
  EXPECT_EQ(uhdr_create_icc_with_hagc(UHDR_CT_SRGB, UHDR_CG_BT_709, &t35_blk, &q).error_code,
            UHDR_CODEC_INVALID_PARAM);
}

TEST_F(UltraHdrApiTest, HagcOnlyPqBaseJpegDecodesExactLinearRgbAtSdrAndBaseHeadrooms) {
  constexpr unsigned int kW = 32;
  constexpr unsigned int kH = 32;

  // HAGC curve on PQ HDR base (baseline headroom = 4.0x = 2.0 stops, alternate = SDR 1.0x = 0.0):
  //   0..1.0x -> 0 stops (reference white preserved), 4.0x -> -2.0 stops (812 nits -> 203 nits).
  smpte2094_50::DynamicMetadata hagc{};
  hagc.hdr_reference_white = 203.0f;
  hagc.has_adaptive_tone_map_flag = true;
  hagc.baseline_hdr_headroom_log2 = 2.0f;
  hagc.gain_application_space_chromaticities = smpte2094_50::DynamicMetadata::kChromaticitiesRec2020;
  smpte2094_50::ToneMappingRule sdr_rule{};
  sdr_rule.alternate_hdr_headroom_log2 = 0.0f;
  sdr_rule.mix.max = 1.0f;
  sdr_rule.use_pchip_slope = false;
  sdr_rule.curve = {
      {0.0f, 0.0f, 0.0f},
      {1.0f, 0.0f, 0.0f},
      {4.0f, -2.0f, 0.0f},
  };
  hagc.rules = {sdr_rule};
  std::vector<uint8_t> hagc_bytes;
  ASSERT_EQ(smpte2094_50::encodeSt2094_50(hagc, hagc_bytes).error_code, UHDR_CODEC_OK);

  auto encodeSolidYuv444Jpeg = [&](uint8_t pq_code, const void* icc_ptr, size_t icc_sz) {
    // Neutral gray in JPEG full-range YCbCr: Y = pq_code, Cb = 128, Cr = 128.
    std::vector<uint8_t> y_plane(kW * kH, pq_code);
    std::vector<uint8_t> u_plane(kW * kH, 128u);
    std::vector<uint8_t> v_plane(kW * kH, 128u);
    const uint8_t* planes[3] = {y_plane.data(), u_plane.data(), v_plane.data()};
    const unsigned int strides[3] = {kW, kW, kW};
    JpegEncoderHelper enc;
    EXPECT_EQ(
        enc.compressImage(planes, strides, kW, kH, UHDR_IMG_FMT_24bppYCbCr444, 100, icc_ptr, icc_sz)
            .error_code,
        UHDR_CODEC_OK);
    uhdr_compressed_image_t comp = enc.getCompressedImage();
    return std::vector<uint8_t>(static_cast<const uint8_t*>(comp.data),
                                static_cast<const uint8_t*>(comp.data) + comp.data_sz);
  };

  auto decodeCenterLinear = [&](const std::vector<uint8_t>& jpg, uhdr_color_transfer_t input_ct,
                                float boost, Color& out_rgb) -> uhdr_error_info_t {
    uhdr_compressed_image_t ci{const_cast<uint8_t*>(jpg.data()),
                               jpg.size(),
                               jpg.size(),
                               UHDR_CG_BT_2100,
                               input_ct,
                               UHDR_CR_FULL_RANGE};
    uhdr_codec_private_t* dec = uhdr_create_decoder();
    EXPECT_NE(dec, nullptr);
    uhdr_error_info_t st = uhdr_dec_set_image(dec, &ci);
    if (st.error_code == UHDR_CODEC_OK)
      st = uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_64bppRGBAHalfFloat);
    if (st.error_code == UHDR_CODEC_OK) st = uhdr_dec_set_out_color_transfer(dec, UHDR_CT_LINEAR);
    if (st.error_code == UHDR_CODEC_OK) st = uhdr_dec_set_out_max_display_boost(dec, boost);
    if (st.error_code == UHDR_CODEC_OK) st = uhdr_decode(dec);
    if (st.error_code == UHDR_CODEC_OK) {
      uhdr_raw_image_t* img = uhdr_get_decoded_image(dec);
      EXPECT_NE(img, nullptr);
      EXPECT_EQ(uhdr_get_decoded_gainmap_image(dec), nullptr);
      out_rgb = getPixelFn(img->fmt)(img, kW / 2, kH / 2);
    }
    uhdr_release_decoder(dec);
    return st;
  };

  // PQ 8-bit codes for 812 nits (4.0x 203 nits) and 203 nits (1.0x 203 nits).
  const uint8_t kPqCode812Nits =
      static_cast<uint8_t>(std::lround(pqOetf(812.0f / kPqMaxNits) * 255.0f));  // 186
  const uint8_t kPqCode203Nits =
      static_cast<uint8_t>(std::lround(pqOetf(203.0f / kPqMaxNits) * 255.0f));  // 148
  const float kExpectedLin812 = pqInvOetf(kPqCode812Nits / 255.0f) * (kPqMaxNits / 203.0f);
  const float kExpectedLin203 = pqInvOetf(kPqCode203Nits / 255.0f) * (kPqMaxNits / 203.0f);

  // 1. Standard PQ ICC with CICP transfer=16 + HAGC (no gain map): uhdr_decode() must decode PQ
  //    EOTF accurately at both SDR headroom (1.0 -> ~1.0 linear) and base headroom (4.0 -> ~4.01
  //    linear), rather than mis-decoding PQ codes as sRGB (~0.49).
  auto pq_icc =
      IccHelper::writeIccProfile(UHDR_CT_PQ, UHDR_CG_BT_2100, hagc_bytes.data(), hagc_bytes.size());
  ASSERT_NE(pq_icc, nullptr);

  const std::vector<uint8_t> pq_jpg_812 =
      encodeSolidYuv444Jpeg(kPqCode812Nits, pq_icc->getData(), pq_icc->getLength());
  EXPECT_EQ(uhdr_is_supported_gainmap_image(pq_jpg_812.data(), pq_jpg_812.size()), 0);
  EXPECT_EQ(is_uhdr_image(const_cast<uint8_t*>(pq_jpg_812.data()),
                          static_cast<int>(pq_jpg_812.size())),
            1);

  Color lin_sdr{};
  ASSERT_EQ(decodeCenterLinear(pq_jpg_812, UHDR_CT_UNSPECIFIED, 1.0f, lin_sdr).error_code,
            UHDR_CODEC_OK);
  EXPECT_NEAR(lin_sdr.r, 1.0f, 0.03f);
  EXPECT_NEAR(lin_sdr.g, 1.0f, 0.03f);
  EXPECT_NEAR(lin_sdr.b, 1.0f, 0.03f);

  Color lin_base{};
  ASSERT_EQ(decodeCenterLinear(pq_jpg_812, UHDR_CT_UNSPECIFIED, 4.0f, lin_base).error_code,
            UHDR_CODEC_OK);
  EXPECT_NEAR(lin_base.r, kExpectedLin812, 0.08f);
  EXPECT_NEAR(lin_base.g, kExpectedLin812, 0.08f);
  EXPECT_NEAR(lin_base.b, kExpectedLin812, 0.08f);

  // Also check UHDR_CT_SRGB output on the same 812-nit PQ pixel (tone-mapped to ~1.0 -> sRGB 255).
  {
    uhdr_compressed_image_t ci{const_cast<uint8_t*>(pq_jpg_812.data()),
                               pq_jpg_812.size(),
                               pq_jpg_812.size(),
                               UHDR_CG_UNSPECIFIED,
                               UHDR_CT_UNSPECIFIED,
                               UHDR_CR_UNSPECIFIED};
    uhdr_codec_private_t* dec = uhdr_create_decoder();
    ASSERT_NE(dec, nullptr);
    ASSERT_EQ(uhdr_dec_set_image(dec, &ci).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_32bppRGBA8888).error_code,
              UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_dec_set_out_color_transfer(dec, UHDR_CT_SRGB).error_code, UHDR_CODEC_OK);
    ASSERT_EQ(uhdr_decode(dec).error_code, UHDR_CODEC_OK);
    uhdr_raw_image_t* img = uhdr_get_decoded_image(dec);
    ASSERT_NE(img, nullptr);
    const uint32_t px = reinterpret_cast<const uint32_t*>(
        img->planes[UHDR_PLANE_PACKED])[(kH / 2) * img->stride[UHDR_PLANE_PACKED] + (kW / 2)];
    EXPECT_GE(px & 0xFFu, 250u);
    EXPECT_GE((px >> 8) & 0xFFu, 250u);
    EXPECT_GE((px >> 16) & 0xFFu, 250u);
    uhdr_release_decoder(dec);
  }

  // 203-nit white pixel stays near 1.0 linear at both SDR and base headrooms (vs sRGB ~0.296).
  const std::vector<uint8_t> pq_jpg_203 =
      encodeSolidYuv444Jpeg(kPqCode203Nits, pq_icc->getData(), pq_icc->getLength());
  for (float boost : {1.0f, 4.0f}) {
    Color lin_white{};
    ASSERT_EQ(decodeCenterLinear(pq_jpg_203, UHDR_CT_UNSPECIFIED, boost, lin_white).error_code,
              UHDR_CODEC_OK);
    EXPECT_NEAR(lin_white.r, kExpectedLin203, 0.03f);
    EXPECT_NEAR(lin_white.g, kExpectedLin203, 0.03f);
    EXPECT_NEAR(lin_white.b, kExpectedLin203, 0.03f);
  }

  // 2. PQ JPEG whose ICC lacks a CICP tag, with caller setting compressed_image.ct = UHDR_CT_PQ:
  //    uhdr_decode() must respect compressed_image.ct rather than silently falling back to sRGB.
  auto no_cicp_icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_2100, hagc_bytes.data(),
                                                hagc_bytes.size());
  ASSERT_NE(no_cicp_icc, nullptr);
  const std::vector<uint8_t> no_cicp_jpg =
      encodeSolidYuv444Jpeg(kPqCode812Nits, no_cicp_icc->getData(), no_cicp_icc->getLength());
  Color no_cicp_sdr{}, no_cicp_base{};
  ASSERT_EQ(decodeCenterLinear(no_cicp_jpg, UHDR_CT_PQ, 1.0f, no_cicp_sdr).error_code,
            UHDR_CODEC_OK);
  ASSERT_EQ(decodeCenterLinear(no_cicp_jpg, UHDR_CT_PQ, 4.0f, no_cicp_base).error_code,
            UHDR_CODEC_OK);
  EXPECT_NEAR(no_cicp_sdr.r, 1.0f, 0.03f);
  EXPECT_NEAR(no_cicp_base.r, kExpectedLin812, 0.08f);

  // 3. Explicit unsupported CICP transfer (BT.709=1, BT.601=6) must fail closed rather than
  //    silently decoding as sRGB.
  for (uint8_t unsupported_tc : {uint8_t{1u}, uint8_t{6u}}) {
    std::vector<uint8_t> mut_icc(
        static_cast<const uint8_t*>(pq_icc->getData()),
        static_cast<const uint8_t*>(pq_icc->getData()) + pq_icc->getLength());
    bool patched = false;
    for (size_t i = kICCIdentifierSize + sizeof(ICCHeader); i + 12 <= mut_icc.size(); ++i) {
      if (std::memcmp(mut_icc.data() + i, "cicp", 4) == 0 && mut_icc[i + 4] == 0 &&
          mut_icc[i + 5] == 0 && mut_icc[i + 6] == 0 && mut_icc[i + 7] == 0 &&
          mut_icc[i + 9] == 16u) {
        mut_icc[i + 9] = unsupported_tc;
        patched = true;
        break;
      }
    }
    ASSERT_TRUE(patched);
    const std::vector<uint8_t> bad_ct_jpg =
        encodeSolidYuv444Jpeg(kPqCode812Nits, mut_icc.data(), mut_icc.size());
    Color unused{};
    EXPECT_EQ(decodeCenterLinear(bad_ct_jpg, UHDR_CT_UNSPECIFIED, 1.0f, unused).error_code,
              UHDR_CODEC_UNSUPPORTED_FEATURE);
  }
}

#if defined(UHDR_ENABLE_HEIF)
TEST_F(UltraHdrApiTest, OrdinaryAvifWithoutGainMapRejectedByDecodeSrgb) {
  if (!heif_have_encoder_for_format(heif_compression_AV1)) {
    GTEST_SKIP() << "AV1 encoder plugin not available in environment";
  }
  std::vector<uint8_t> ordinary_avif;
  ASSERT_TRUE(encodeOrdinaryAvif(ordinary_avif));
  ASSERT_FALSE(ordinary_avif.empty());

  uhdr_compressed_image_t input{};
  input.data = ordinary_avif.data();
  input.data_sz = ordinary_avif.size();
  input.capacity = ordinary_avif.size();
  input.cg = UHDR_CG_UNSPECIFIED;
  input.ct = UHDR_CT_UNSPECIFIED;
  input.range = UHDR_CR_UNSPECIFIED;

  uhdr_codec_private_t* dec = uhdr_create_decoder();
  ASSERT_NE(dec, nullptr);
  ASSERT_EQ(uhdr_dec_set_image(dec, &input).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_color_transfer(dec, UHDR_CT_SRGB).error_code, UHDR_CODEC_OK);
  ASSERT_EQ(uhdr_dec_set_out_img_format(dec, UHDR_IMG_FMT_32bppRGBA8888).error_code, UHDR_CODEC_OK);
  EXPECT_NE(uhdr_dec_probe(dec).error_code, UHDR_CODEC_OK);
  EXPECT_NE(uhdr_decode(dec).error_code, UHDR_CODEC_OK);
  uhdr_release_decoder(dec);
}
#endif

}  // namespace ultrahdr
