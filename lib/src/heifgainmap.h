/*
 * Copyright 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef ULTRAHDR_HEIFGAINMAP_H
#define ULTRAHDR_HEIFGAINMAP_H

#include <cstdint>
#include <cstring>
#include <vector>

#include <libheif/heif.h>
#include <libheif/heif_encoding.h>
#include <libheif/heif_entity_groups.h>
#include <libheif/heif_items.h>
#include <libheif/heif_properties.h>

namespace ultrahdr {

inline heif_error get_heif_gainmap_encoder(heif_context* ctx, heif_compression_format format,
                                           heif_encoder** encoder) {
  // libheif lists encoders in priority order. Keep its default choice for every codec.
  const heif_encoder_descriptor* descriptor = nullptr;
  if (format != heif_compression_AV1 ||
      heif_get_encoder_descriptors(format, nullptr, &descriptor, 1) == 0) {
    return heif_context_get_encoder_for_format(ctx, format, encoder);
  }
  heif_error err = heif_context_get_encoder(ctx, descriptor, encoder);
  if (err.code != heif_error_Ok) return err;
  const char* id = heif_encoder_descriptor_get_id_name(descriptor);
  if (!id || std::strcmp(id, "aom") != 0) return err;

  // The previous libheif AOM plugin defaulted to SSIM. Newer versions can select
  // IQ automatically, changing the quality mapping for both images at the same setting.
  const char* const* values = nullptr;
  if (heif_encoder_parameter_string_valid_values(*encoder, "tune", &values).code == heif_error_Ok &&
      values) {
    for (; *values; ++values) {
      if (std::strcmp(*values, "ssim") == 0) {
        return heif_encoder_set_parameter_string(*encoder, "tune", "ssim");
      }
    }
  }
  return err;
}

inline heif_error heif_gainmap_error(heif_error_code code, heif_suberror_code subcode,
                                     const char* message) {
  return {code, subcode, message};
}

inline void append_u16_be(std::vector<uint8_t>& data, uint16_t value) {
  data.push_back(static_cast<uint8_t>(value >> 8));
  data.push_back(static_cast<uint8_t>(value));
}

inline void append_u32_be(std::vector<uint8_t>& data, uint32_t value) {
  data.push_back(static_cast<uint8_t>(value >> 24));
  data.push_back(static_cast<uint8_t>(value >> 16));
  data.push_back(static_cast<uint8_t>(value >> 8));
  data.push_back(static_cast<uint8_t>(value));
}

inline heif_error find_heif_gainmap(heif_context* ctx, const heif_image_handle* base_handle,
                                    heif_image_handle** out_gainmap_handle,
                                    heif_item_id* out_tmap_item_id) {
  if (out_gainmap_handle) *out_gainmap_handle = nullptr;
  if (out_tmap_item_id) *out_tmap_item_id = 0;
  if (!ctx || !base_handle || !out_gainmap_handle) {
    return heif_gainmap_error(heif_error_Usage_error, heif_suberror_Null_pointer_argument,
                              "NULL gain-map argument");
  }

  const heif_item_id base_id = heif_image_handle_get_item_id(base_handle);
  const int item_count = heif_context_get_number_of_items(ctx);
  std::vector<heif_item_id> item_ids(item_count);
  const int returned_count =
      heif_context_get_list_of_item_IDs(ctx, item_ids.data(), item_count);

  for (int i = 0; i < returned_count; ++i) {
    const heif_item_id tmap_id = item_ids[i];
    if (heif_item_get_item_type(ctx, tmap_id) != heif_fourcc('t', 'm', 'a', 'p')) continue;

    for (int reference_index = 0;; ++reference_index) {
      uint32_t reference_type = 0;
      heif_item_id* references = nullptr;
      const size_t reference_count = heif_context_get_item_references(
          ctx, tmap_id, reference_index, &reference_type, &references);
      if (reference_count == 0) break;

      const bool is_gainmap = reference_type == heif_fourcc('d', 'i', 'm', 'g') &&
                              reference_count == 2 && references[0] == base_id &&
                              references[1] != base_id;
      const heif_item_id gainmap_id = is_gainmap ? references[1] : 0;
      heif_release_item_references(ctx, &references);
      if (!is_gainmap) continue;

      heif_error err = heif_context_get_image_handle(ctx, gainmap_id, out_gainmap_handle);
      if (err.code == heif_error_Ok && out_tmap_item_id) *out_tmap_item_id = tmap_id;
      return err;
    }
  }

  return heif_gainmap_error(heif_error_Input_does_not_exist,
                            heif_suberror_Nonexisting_item_referenced,
                            "No ISO tone-map derived image found");
}

inline heif_error get_heif_gainmap_metadata(heif_context* ctx, heif_item_id tmap_item_id,
                                            std::vector<uint8_t>* out_metadata,
                                            size_t max_size = SIZE_MAX) {
  if (!ctx || !out_metadata) {
    return heif_gainmap_error(heif_error_Usage_error, heif_suberror_Null_pointer_argument,
                              "NULL metadata argument");
  }
  out_metadata->clear();

  uint8_t* item_data = nullptr;
  size_t item_size = 0;
  if (max_size != SIZE_MAX) {
    // libheif still reads the item internally for this query. Checking the size first
    // avoids requesting a second, caller-owned copy of an oversized tone-map item.
    heif_error size_err = heif_item_get_item_data(ctx, tmap_item_id, nullptr, nullptr, &item_size);
    if (size_err.code != heif_error_Ok) return size_err;
    if (item_size == 0 || item_size - 1 > max_size) {
      return heif_gainmap_error(heif_error_Invalid_input, heif_suberror_Unspecified,
                                "Invalid tone-map metadata size");
    }
  }
  heif_error err = heif_item_get_item_data(ctx, tmap_item_id, nullptr, &item_data, &item_size);
  if (err.code != heif_error_Ok) return err;
  if (item_size < 2 || item_data[0] != 0) {
    heif_release_item_data(ctx, &item_data);
    return heif_gainmap_error(heif_error_Unsupported_feature,
                              heif_suberror_Unsupported_data_version,
                              "Unsupported tone-map item version");
  }

  out_metadata->assign(item_data + 1, item_data + item_size);
  heif_release_item_data(ctx, &item_data);
  return {heif_error_Ok, heif_suberror_Unspecified, "Success"};
}

inline heif_error get_heif_tmap_nclx(heif_context* ctx, heif_item_id tmap_item_id,
                                     heif_color_profile_nclx** out_nclx) {
  if (out_nclx) *out_nclx = nullptr;
  if (!ctx || !out_nclx) {
    return heif_gainmap_error(heif_error_Usage_error, heif_suberror_Null_pointer_argument,
                              "NULL color-profile argument");
  }
  const auto colr_type = static_cast<heif_item_property_type>(heif_fourcc('c', 'o', 'l', 'r'));
  const int property_count =
      heif_item_get_properties_of_type(ctx, tmap_item_id, colr_type, nullptr, 0);
  std::vector<heif_property_id> property_ids(property_count);
  heif_item_get_properties_of_type(ctx, tmap_item_id, colr_type, property_ids.data(),
                                   property_count);
  for (heif_property_id property_id : property_ids) {
    heif_error err = heif_item_get_property_nclx_color_profile(
        ctx, tmap_item_id, property_id, out_nclx);
    if (err.code == heif_error_Ok) return err;
  }

  return heif_gainmap_error(heif_error_Color_profile_does_not_exist,
                            heif_suberror_Unspecified, "Tone-map NCLX profile does not exist");
}

inline heif_error encode_heif_gainmap(heif_context* ctx, const heif_image_handle* base_handle,
                                      heif_encoder* encoder, const heif_image* gainmap_image,
                                      const heif_encoding_options* options,
                                      const uint8_t* gainmap_metadata, size_t gainmap_metadata_size,
                                      const heif_color_profile_nclx* derived_nclx,
                                      heif_image_handle** out_gainmap_handle) {
  if (out_gainmap_handle) *out_gainmap_handle = nullptr;
  if (!ctx || !base_handle || !encoder || !gainmap_image || !gainmap_metadata ||
      gainmap_metadata_size == 0 || !derived_nclx || !out_gainmap_handle) {
    return heif_gainmap_error(heif_error_Usage_error, heif_suberror_Null_pointer_argument,
                              "Invalid gain-map encoding argument");
  }

  std::vector<uint8_t> tmap_data;
  tmap_data.reserve(static_cast<size_t>(gainmap_metadata_size) + 1);
  tmap_data.push_back(0);
  tmap_data.insert(tmap_data.end(), gainmap_metadata,
                   gainmap_metadata + gainmap_metadata_size);

  heif_item_id tmap_id = 0;
  heif_error err = heif_context_add_item(ctx, "tmap", tmap_data.data(),
                                         static_cast<int>(tmap_data.size()), &tmap_id);
  if (err.code != heif_error_Ok) return err;
  if ((err = heif_item_set_item_name(ctx, tmap_id, "GMap")).code != heif_error_Ok) return err;
  if ((err = heif_item_set_item_hidden(ctx, tmap_id, 0)).code != heif_error_Ok) return err;

  std::vector<uint8_t> ispe(4, 0);
  append_u32_be(ispe, static_cast<uint32_t>(heif_image_handle_get_ispe_width(base_handle)));
  append_u32_be(ispe, static_cast<uint32_t>(heif_image_handle_get_ispe_height(base_handle)));
  if ((err = heif_item_add_raw_property(ctx, tmap_id, heif_fourcc('i', 's', 'p', 'e'), nullptr,
                                        ispe.data(), ispe.size(), 0, nullptr)).code != heif_error_Ok) {
    return err;
  }

  const uint8_t pixi[] = {0, 0, 0, 0, 3, 10, 10, 10};
  if ((err = heif_item_add_raw_property(ctx, tmap_id, heif_fourcc('p', 'i', 'x', 'i'), nullptr,
                                        pixi, sizeof(pixi), 0, nullptr)).code != heif_error_Ok) {
    return err;
  }

  std::vector<uint8_t> colr = {'n', 'c', 'l', 'x'};
  append_u16_be(colr, static_cast<uint16_t>(derived_nclx->color_primaries));
  append_u16_be(colr, static_cast<uint16_t>(derived_nclx->transfer_characteristics));
  append_u16_be(colr, static_cast<uint16_t>(derived_nclx->matrix_coefficients));
  colr.push_back(derived_nclx->full_range_flag ? 0x80 : 0);
  if ((err = heif_item_add_raw_property(ctx, tmap_id, heif_fourcc('c', 'o', 'l', 'r'), nullptr,
                                        colr.data(), colr.size(), 0, nullptr)).code != heif_error_Ok) {
    return err;
  }

  if ((err = heif_context_encode_image(ctx, gainmap_image, encoder, options,
                                       out_gainmap_handle)).code != heif_error_Ok) {
    return err;
  }
  const heif_item_id gainmap_id = heif_image_handle_get_item_id(*out_gainmap_handle);
  if ((err = heif_item_set_item_name(ctx, gainmap_id, "GMap")).code != heif_error_Ok) return err;
  if ((err = heif_item_set_item_hidden(ctx, gainmap_id, 1)).code != heif_error_Ok) return err;

  const heif_item_id dimg[] = {heif_image_handle_get_item_id(base_handle), gainmap_id};
  if ((err = heif_context_add_item_references(ctx, heif_fourcc('d', 'i', 'm', 'g'), tmap_id,
                                              dimg, 2)).code != heif_error_Ok) {
    return err;
  }
  const heif_item_id alternatives[] = {tmap_id, dimg[0]};
  heif_entity_group_id group_id = 0;
  if ((err = heif_context_add_alternative_entity_group(ctx, alternatives, 2,
                                                       &group_id)).code != heif_error_Ok) {
    return err;
  }
  heif_context_add_compatible_brand(ctx, heif_fourcc('t', 'm', 'a', 'p'));
  return {heif_error_Ok, heif_suberror_Unspecified, "Success"};
}

}  // namespace ultrahdr

#endif  // ULTRAHDR_HEIFGAINMAP_H
