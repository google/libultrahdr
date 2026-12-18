/*
 * Copyright 2024 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
 * https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
 * <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
 * option. This file may not be copied, modified, or distributed
 * except according to those terms.
 */

#include <algorithm>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <utility>

#include "ultrahdr_api.h"
#include "ultrahdr/ultrahdrcommon.h"
#include "ultrahdr/gainmapmath.h"
#include "ultrahdr/editorhelper.h"
#include "ultrahdr/jpegr.h"

#ifdef UHDR_ENABLE_HEIF
#include "ultrahdr/heifultrahdr.h"
#include "ultrahdr/avifultrahdr.h"
#include "ultrahdr/gainmapmetadata.h"
#if defined(UHDR_HAS_HEIF_ITEM_API)
#include "libheif/heif_items.h"
#endif
#endif

#include "ultrahdr/jpegrutils.h"

#include "image_io/base/data_segment_data_source.h"
#include "image_io/jpeg/jpeg_info.h"
#include "image_io/jpeg/jpeg_info_builder.h"
#include "image_io/jpeg/jpeg_marker.h"
#include "image_io/jpeg/jpeg_scanner.h"

using namespace photos_editing_formats::image_io;

namespace ultrahdr {

uhdr_owned_buffer::uhdr_owned_buffer() noexcept : m_data(nullptr), m_size(0) {}

uhdr_owned_buffer::~uhdr_owned_buffer() { free(m_data); }

uhdr_owned_buffer::uhdr_owned_buffer(uhdr_owned_buffer&& other) noexcept
    : m_data(other.m_data), m_size(other.m_size) {
  other.m_data = nullptr;
  other.m_size = 0;
}

uhdr_owned_buffer& uhdr_owned_buffer::operator=(uhdr_owned_buffer&& other) noexcept {
  if (this != &other) {
    free(m_data);
    m_data = other.m_data;
    m_size = other.m_size;
    other.m_data = nullptr;
    other.m_size = 0;
  }
  return *this;
}

void uhdr_owned_buffer::reset(uint8_t* data, size_t size) noexcept {
  if (m_data != data) free(m_data);
  m_data = data;
  m_size = size;
}

uhdr_error_info_t invalidOutputDestination() {
  uhdr_error_info_t status = g_no_error;
  status.error_code = UHDR_CODEC_INVALID_PARAM;
  status.has_detail = 1;
  snprintf(status.detail, sizeof status.detail, "output destination is null");
  return status;
}

uhdr_error_info_t copyOwnedBufferToCompressedImage(const uhdr_owned_buffer_t& source,
                                                    uhdr_compressed_image_t* dest) {
  uhdr_error_info_t status = g_no_error;
  if (dest == nullptr || dest->data == nullptr) {
    return invalidOutputDestination();
  }
  if (source.size() > dest->capacity) {
    status.error_code = UHDR_CODEC_MEM_ERROR;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "destination buffer is too small, capacity is %zu, required size is %zu",
             dest->capacity, source.size());
    return status;
  }
  if (source.size() != 0) memcpy(dest->data, source.data(), source.size());
  dest->data_sz = source.size();
  return status;
}

uhdr_memory_block::uhdr_memory_block(size_t capacity) {
  m_buffer = std::make_unique<uint8_t[]>(capacity);
  m_capacity = capacity;
}

namespace {
bool checkedMul(size_t a, size_t b, size_t* out) {
  if (a != 0 && b > (std::numeric_limits<size_t>::max)() / a) return false;
  *out = a * b;
  return true;
}

bool checkedAdd(size_t a, size_t b, size_t* out) {
  if (b > (std::numeric_limits<size_t>::max)() - a) return false;
  *out = a + b;
  return true;
}
}  // namespace

uhdr_raw_image_ext::uhdr_raw_image_ext(uhdr_img_fmt_t fmt_, uhdr_color_gamut_t cg_,
                                       uhdr_color_transfer_t ct_, uhdr_color_range_t range_,
                                       unsigned w_, unsigned h_, unsigned align_stride_to) {
  this->fmt = fmt_;
  this->cg = cg_;
  this->ct = ct_;
  this->range = range_;

  this->w = w_;
  this->h = h_;
  for (int i = 0; i < 3; ++i) {
    this->planes[i] = nullptr;
    this->stride[i] = 0;
  }

  constexpr size_t kMaxUint = (std::numeric_limits<unsigned int>::max)();
  const size_t align = align_stride_to > 0 ? static_cast<size_t>(align_stride_to) : 1;
  if (static_cast<size_t>(w_) > kMaxUint - (align - 1)) {
    return;
  }
  const size_t aligned_width = ALIGNM(static_cast<size_t>(w_), align);
  if (aligned_width > kMaxUint) {
    return;
  }

  size_t bpp = 1;
  if (fmt_ == UHDR_IMG_FMT_24bppYCbCrP010 || fmt_ == UHDR_IMG_FMT_30bppYCbCr444) {
    bpp = 2;
  } else if (fmt_ == UHDR_IMG_FMT_24bppRGB888) {
    bpp = 3;
  } else if (fmt_ == UHDR_IMG_FMT_32bppRGBA8888 || fmt_ == UHDR_IMG_FMT_32bppRGBA1010102) {
    bpp = 4;
  } else if (fmt_ == UHDR_IMG_FMT_64bppRGBAHalfFloat) {
    bpp = 8;
  }

  size_t row_bytes = 0;
  size_t plane_1_sz = 0;
  if (!checkedMul(bpp, aligned_width, &row_bytes) || !checkedMul(row_bytes, h_, &plane_1_sz)) {
    return;
  }
  size_t plane_2_sz = 0;
  size_t plane_3_sz = 0;
  const size_t chroma_width = aligned_width / 2 + aligned_width % 2;
  const size_t chroma_height = h_ / 2 + h_ % 2;
  if (fmt_ == UHDR_IMG_FMT_24bppYCbCrP010) {
    if (chroma_width > kMaxUint / 2) return;
    size_t uv_row_bytes = 0;
    if (!checkedMul(2 /* planes */ * bpp, chroma_width, &uv_row_bytes) ||
        !checkedMul(uv_row_bytes, chroma_height, &plane_2_sz)) {
      return;
    }
  } else if (fmt_ == UHDR_IMG_FMT_30bppYCbCr444 || fmt_ == UHDR_IMG_FMT_24bppYCbCr444) {
    plane_2_sz = plane_1_sz;
    plane_3_sz = plane_1_sz;
  } else if (fmt_ == UHDR_IMG_FMT_12bppYCbCr420) {
    size_t chroma_row_bytes = 0;
    if (!checkedMul(bpp, chroma_width, &chroma_row_bytes) ||
        !checkedMul(chroma_row_bytes, chroma_height, &plane_2_sz)) {
      return;
    }
    plane_3_sz = plane_2_sz;
  }
  size_t total_size = 0;
  if (!checkedAdd(plane_1_sz, plane_2_sz, &total_size) ||
      !checkedAdd(total_size, plane_3_sz, &total_size)) {
    return;
  }
  this->m_block = std::make_unique<uhdr_memory_block_t>(total_size);

  uint8_t* data = this->m_block->m_buffer.get();
  this->planes[UHDR_PLANE_Y] = data;
  this->stride[UHDR_PLANE_Y] = static_cast<unsigned int>(aligned_width);
  if (fmt_ == UHDR_IMG_FMT_24bppYCbCrP010) {
    this->planes[UHDR_PLANE_UV] = data + plane_1_sz;
    this->stride[UHDR_PLANE_UV] = static_cast<unsigned int>(2 * chroma_width);
  } else if (fmt_ == UHDR_IMG_FMT_30bppYCbCr444 || fmt_ == UHDR_IMG_FMT_24bppYCbCr444) {
    this->planes[UHDR_PLANE_U] = data + plane_1_sz;
    this->stride[UHDR_PLANE_U] = static_cast<unsigned int>(aligned_width);
    this->planes[UHDR_PLANE_V] = data + plane_1_sz + plane_2_sz;
    this->stride[UHDR_PLANE_V] = static_cast<unsigned int>(aligned_width);
  } else if (fmt_ == UHDR_IMG_FMT_12bppYCbCr420) {
    this->planes[UHDR_PLANE_U] = data + plane_1_sz;
    this->stride[UHDR_PLANE_U] = static_cast<unsigned int>(chroma_width);
    this->planes[UHDR_PLANE_V] = data + plane_1_sz + plane_2_sz;
    this->stride[UHDR_PLANE_V] = static_cast<unsigned int>(chroma_width);
  }
}

uhdr_compressed_image_ext::uhdr_compressed_image_ext(uhdr_color_gamut_t cg_,
                                                     uhdr_color_transfer_t ct_,
                                                     uhdr_color_range_t range_, size_t size) {
  this->m_block = std::make_unique<uhdr_memory_block_t>(size);
  this->data = this->m_block->m_buffer.get();
  this->capacity = size;
  this->data_sz = 0;
  this->cg = cg_;
  this->ct = ct_;
  this->range = range_;
}

uhdr_compressed_image_ext::uhdr_compressed_image_ext(uhdr_color_gamut_t cg_,
                                                     uhdr_color_transfer_t ct_,
                                                     uhdr_color_range_t range_,
                                                     uhdr_owned_buffer_t&& buffer)
    : m_owned_buffer(std::move(buffer)) {
  this->data = this->m_owned_buffer.data();
  this->capacity = this->m_owned_buffer.size();
  this->data_sz = this->m_owned_buffer.size();
  this->cg = cg_;
  this->ct = ct_;
  this->range = range_;
}

uhdr_error_info_t apply_effects(uhdr_encoder_private* enc) {
  for (auto& it : enc->m_effects) {
    std::unique_ptr<ultrahdr::uhdr_raw_image_ext_t> hdr_img = nullptr;
    std::unique_ptr<ultrahdr::uhdr_raw_image_ext_t> sdr_img = nullptr;

    if (nullptr != dynamic_cast<uhdr_rotate_effect_t*>(it)) {
      auto& hdr_raw_entry = enc->m_raw_images.find(UHDR_HDR_IMG)->second;
      hdr_img = apply_rotate(dynamic_cast<uhdr_rotate_effect_t*>(it), hdr_raw_entry.get());
      if (enc->m_raw_images.find(UHDR_SDR_IMG) != enc->m_raw_images.end()) {
        auto& sdr_raw_entry = enc->m_raw_images.find(UHDR_SDR_IMG)->second;
        sdr_img = apply_rotate(dynamic_cast<uhdr_rotate_effect_t*>(it), sdr_raw_entry.get());
      }
    } else if (nullptr != dynamic_cast<uhdr_mirror_effect_t*>(it)) {
      auto& hdr_raw_entry = enc->m_raw_images.find(UHDR_HDR_IMG)->second;
      hdr_img = apply_mirror(dynamic_cast<uhdr_mirror_effect_t*>(it), hdr_raw_entry.get());
      if (enc->m_raw_images.find(UHDR_SDR_IMG) != enc->m_raw_images.end()) {
        auto& sdr_raw_entry = enc->m_raw_images.find(UHDR_SDR_IMG)->second;
        sdr_img = apply_mirror(dynamic_cast<uhdr_mirror_effect_t*>(it), sdr_raw_entry.get());
      }
    } else if (nullptr != dynamic_cast<uhdr_crop_effect_t*>(it)) {
      auto crop_effect = dynamic_cast<uhdr_crop_effect_t*>(it);
      auto& hdr_raw_entry = enc->m_raw_images.find(UHDR_HDR_IMG)->second;
      int left = (std::max)(0, crop_effect->m_left);
      int right = (std::min)((int)hdr_raw_entry->w, crop_effect->m_right);
      int crop_width = right - left;
      if (crop_width <= 0) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "unexpected crop dimensions. crop width is expected to be > 0, crop width is %d",
                 crop_width);
        return status;
      }
      if (crop_width % 2 != 0 && hdr_raw_entry->fmt == UHDR_IMG_FMT_24bppYCbCrP010) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "unexpected crop dimensions. crop width is expected to even for format "
                 "{UHDR_IMG_FMT_24bppYCbCrP010}, crop width is %d",
                 crop_width);
        return status;
      }

      int top = (std::max)(0, crop_effect->m_top);
      int bottom = (std::min)((int)hdr_raw_entry->h, crop_effect->m_bottom);
      int crop_height = bottom - top;
      if (crop_height <= 0) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "unexpected crop dimensions. crop height is expected to be > 0, crop height is %d",
                 crop_height);
        return status;
      }
      if (crop_height % 2 != 0 && hdr_raw_entry->fmt == UHDR_IMG_FMT_24bppYCbCrP010) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "unexpected crop dimensions. crop height is expected to even for format "
                 "{UHDR_IMG_FMT_24bppYCbCrP010}. crop height is %d",
                 crop_height);
        return status;
      }
      hdr_img = apply_crop(dynamic_cast<ultrahdr::uhdr_crop_effect_t*>(it), hdr_raw_entry.get(),
                           left, top, crop_width, crop_height);
      if (enc->m_raw_images.find(UHDR_SDR_IMG) != enc->m_raw_images.end()) {
        auto& sdr_raw_entry = enc->m_raw_images.find(UHDR_SDR_IMG)->second;
        if (crop_width % 2 != 0 && sdr_raw_entry->fmt == UHDR_IMG_FMT_12bppYCbCr420) {
          uhdr_error_info_t status;
          status.error_code = UHDR_CODEC_INVALID_PARAM;
          status.has_detail = 1;
          snprintf(status.detail, sizeof status.detail,
                   "unexpected crop dimensions. crop width is expected to even for format "
                   "{UHDR_IMG_FMT_12bppYCbCr420}, crop width is %d",
                   crop_width);
          return status;
        }
        if (crop_height % 2 != 0 && sdr_raw_entry->fmt == UHDR_IMG_FMT_12bppYCbCr420) {
          uhdr_error_info_t status;
          status.error_code = UHDR_CODEC_INVALID_PARAM;
          status.has_detail = 1;
          snprintf(status.detail, sizeof status.detail,
                   "unexpected crop dimensions. crop height is expected to even for format "
                   "{UHDR_IMG_FMT_12bppYCbCr420}. crop height is %d",
                   crop_height);
          return status;
        }
        sdr_img = apply_crop(dynamic_cast<ultrahdr::uhdr_crop_effect_t*>(it), sdr_raw_entry.get(),
                             left, top, crop_width, crop_height);
      }
    } else if (nullptr != dynamic_cast<uhdr_resize_effect_t*>(it)) {
      auto resize_effect = dynamic_cast<uhdr_resize_effect_t*>(it);
      int dst_w = resize_effect->m_width;
      int dst_h = resize_effect->m_height;
      auto& hdr_raw_entry = enc->m_raw_images.find(UHDR_HDR_IMG)->second;
      if (dst_w <= 0 || dst_h <= 0 || dst_w > ultrahdr::kMaxWidth || dst_h > ultrahdr::kMaxHeight) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        snprintf(status.detail, sizeof status.detail,
                 "destination dimensions must be in range (0, %d] x (0, %d]. dest image width "
                 "is %d, dest image height is %d",
                 ultrahdr::kMaxWidth, ultrahdr::kMaxHeight, dst_w, dst_h);
        return status;
      }
      if ((dst_w % 2 != 0 || dst_h % 2 != 0) && hdr_raw_entry->fmt == UHDR_IMG_FMT_24bppYCbCrP010) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        snprintf(status.detail, sizeof status.detail,
                 "destination dimensions cannot be odd for format {UHDR_IMG_FMT_24bppYCbCrP010}. "
                 "dest image width is %d, dest image height is %d",
                 dst_w, dst_h);
        return status;
      }
      hdr_img =
          apply_resize(dynamic_cast<uhdr_resize_effect_t*>(it), hdr_raw_entry.get(), dst_w, dst_h);
      if (enc->m_raw_images.find(UHDR_SDR_IMG) != enc->m_raw_images.end()) {
        auto& sdr_raw_entry = enc->m_raw_images.find(UHDR_SDR_IMG)->second;
        if ((dst_w % 2 != 0 || dst_h % 2 != 0) &&
            sdr_raw_entry->fmt == UHDR_IMG_FMT_12bppYCbCr420) {
          uhdr_error_info_t status;
          status.error_code = UHDR_CODEC_INVALID_PARAM;
          snprintf(status.detail, sizeof status.detail,
                   "destination dimensions cannot be odd for format {UHDR_IMG_FMT_12bppYCbCr420}. "
                   "dest image width is %d, dest image height is %d",
                   dst_w, dst_h);
          return status;
        }
        sdr_img = apply_resize(dynamic_cast<uhdr_resize_effect_t*>(it), sdr_raw_entry.get(), dst_w,
                               dst_h);
      }
    }

    if (hdr_img == nullptr ||
        (enc->m_raw_images.find(UHDR_SDR_IMG) != enc->m_raw_images.end() && sdr_img == nullptr)) {
      uhdr_error_info_t status;
      status.error_code = UHDR_CODEC_UNKNOWN_ERROR;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail,
               "encountered unknown error while applying effect %s", it->to_string().c_str());
      return status;
    }
    enc->m_raw_images.insert_or_assign(UHDR_HDR_IMG, std::move(hdr_img));
    if (sdr_img != nullptr) {
      enc->m_raw_images.insert_or_assign(UHDR_SDR_IMG, std::move(sdr_img));
    }
  }

  return g_no_error;
}

bool is_resize_effect(const ultrahdr::uhdr_effect_desc_t* effect) {
  return dynamic_cast<const ultrahdr::uhdr_resize_effect_t*>(effect) != nullptr;
}

uhdr_error_info_t apply_effects(uhdr_decoder_private* dec) {
  void *gl_ctxt = nullptr, *disp_texture_ptr = nullptr, *gm_texture_ptr = nullptr;
#ifdef UHDR_ENABLE_GLES
  if (dec->m_enable_gles) {
    gl_ctxt = &dec->m_uhdr_gl_ctxt;
    bool texture_created =
        dec->m_uhdr_gl_ctxt.mDecodedImgTexture != 0 && dec->m_uhdr_gl_ctxt.mGainmapImgTexture != 0;
    bool resize_effect_present = std::find_if(dec->m_effects.begin(), dec->m_effects.end(),
                                              is_resize_effect) != dec->m_effects.end();
    if (!texture_created && resize_effect_present &&
        isBufferDataContiguous(dec->m_decoded_img_buffer.get()) &&
        isBufferDataContiguous(dec->m_gainmap_img_buffer.get())) {
      dec->m_uhdr_gl_ctxt.mDecodedImgTexture = dec->m_uhdr_gl_ctxt.create_texture(
          dec->m_decoded_img_buffer->fmt, dec->m_decoded_img_buffer->w,
          dec->m_decoded_img_buffer->h, dec->m_decoded_img_buffer->planes[0]);
      dec->m_uhdr_gl_ctxt.mGainmapImgTexture = dec->m_uhdr_gl_ctxt.create_texture(
          dec->m_gainmap_img_buffer->fmt, dec->m_gainmap_img_buffer->w,
          dec->m_gainmap_img_buffer->h, dec->m_gainmap_img_buffer->planes[0]);
    }
    disp_texture_ptr = &dec->m_uhdr_gl_ctxt.mDecodedImgTexture;
    gm_texture_ptr = &dec->m_uhdr_gl_ctxt.mGainmapImgTexture;
  }
#endif
  for (auto& it : dec->m_effects) {
    std::unique_ptr<ultrahdr::uhdr_raw_image_ext_t> disp_img = nullptr;
    std::unique_ptr<ultrahdr::uhdr_raw_image_ext_t> gm_img = nullptr;

    if (nullptr != dynamic_cast<uhdr_rotate_effect_t*>(it)) {
      disp_img = apply_rotate(dynamic_cast<uhdr_rotate_effect_t*>(it),
                              dec->m_decoded_img_buffer.get(), gl_ctxt, disp_texture_ptr);
      gm_img = apply_rotate(dynamic_cast<uhdr_rotate_effect_t*>(it),
                            dec->m_gainmap_img_buffer.get(), gl_ctxt, gm_texture_ptr);
    } else if (nullptr != dynamic_cast<uhdr_mirror_effect_t*>(it)) {
      disp_img = apply_mirror(dynamic_cast<uhdr_mirror_effect_t*>(it),
                              dec->m_decoded_img_buffer.get(), gl_ctxt, disp_texture_ptr);
      gm_img = apply_mirror(dynamic_cast<uhdr_mirror_effect_t*>(it),
                            dec->m_gainmap_img_buffer.get(), gl_ctxt, gm_texture_ptr);
    } else if (nullptr != dynamic_cast<uhdr_crop_effect_t*>(it)) {
      auto crop_effect = dynamic_cast<uhdr_crop_effect_t*>(it);
      uhdr_raw_image_t* disp = dec->m_decoded_img_buffer.get();
      uhdr_raw_image_t* gm = dec->m_gainmap_img_buffer.get();
      int left = (std::max)(0, crop_effect->m_left);
      int right = (std::min)((int)disp->w, crop_effect->m_right);
      if (right <= left) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(
            status.detail, sizeof status.detail,
            "unexpected crop dimensions. crop right is <= crop left, after crop image width is %d",
            right - left);
        return status;
      }

      int top = (std::max)(0, crop_effect->m_top);
      int bottom = (std::min)((int)disp->h, crop_effect->m_bottom);
      if (bottom <= top) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(
            status.detail, sizeof status.detail,
            "unexpected crop dimensions. crop bottom is <= crop top, after crop image height is %d",
            bottom - top);
        return status;
      }

      float wd_ratio = ((float)disp->w) / gm->w;
      float ht_ratio = ((float)disp->h) / gm->h;
      int gm_left = (int)(left / wd_ratio);
      int gm_right = (int)(right / wd_ratio);
      if (gm_right <= gm_left) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "unexpected crop dimensions. crop right is <= crop left for gainmap image, after "
                 "crop gainmap image width is %d",
                 gm_right - gm_left);
        return status;
      }

      int gm_top = (int)(top / ht_ratio);
      int gm_bottom = (int)(bottom / ht_ratio);
      if (gm_bottom <= gm_top) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "unexpected crop dimensions. crop bottom is <= crop top for gainmap image, after "
                 "crop gainmap image height is %d",
                 gm_bottom - gm_top);
        return status;
      }

      disp_img = apply_crop(dynamic_cast<ultrahdr::uhdr_crop_effect_t*>(it), disp, left, top,
                            right - left, bottom - top, gl_ctxt, disp_texture_ptr);
      gm_img = apply_crop(dynamic_cast<ultrahdr::uhdr_crop_effect_t*>(it), gm, gm_left, gm_top,
                          (gm_right - gm_left), (gm_bottom - gm_top), gl_ctxt, gm_texture_ptr);
    } else if (nullptr != dynamic_cast<uhdr_resize_effect_t*>(it)) {
      auto resize_effect = dynamic_cast<uhdr_resize_effect_t*>(it);
      int dst_w = resize_effect->m_width;
      int dst_h = resize_effect->m_height;
      float wd_ratio =
          ((float)dec->m_decoded_img_buffer.get()->w) / dec->m_gainmap_img_buffer.get()->w;
      float ht_ratio =
          ((float)dec->m_decoded_img_buffer.get()->h) / dec->m_gainmap_img_buffer.get()->h;
      int dst_gm_w = (int)(dst_w / wd_ratio);
      int dst_gm_h = (int)(dst_h / ht_ratio);
      if (dst_w <= 0 || dst_h <= 0 || dst_gm_w <= 0 || dst_gm_h <= 0 ||
          dst_w > ultrahdr::kMaxWidth || dst_h > ultrahdr::kMaxHeight ||
          dst_gm_w > ultrahdr::kMaxWidth || dst_gm_h > ultrahdr::kMaxHeight) {
        uhdr_error_info_t status;
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        snprintf(status.detail, sizeof status.detail,
                 "destination dimension must be in range (0, %d] x (0, %d]. dest image width is "
                 "%d, dest image height is %d, dest gainmap width is %d, dest gainmap height is %d",
                 ultrahdr::kMaxWidth, ultrahdr::kMaxHeight, dst_w, dst_h, dst_gm_w, dst_gm_h);
        return status;
      }
      disp_img =
          apply_resize(dynamic_cast<uhdr_resize_effect_t*>(it), dec->m_decoded_img_buffer.get(),
                       dst_w, dst_h, gl_ctxt, disp_texture_ptr);
      gm_img =
          apply_resize(dynamic_cast<uhdr_resize_effect_t*>(it), dec->m_gainmap_img_buffer.get(),
                       dst_gm_w, dst_gm_h, gl_ctxt, gm_texture_ptr);
    }

    if (disp_img == nullptr || gm_img == nullptr) {
      uhdr_error_info_t status;
      status.error_code = UHDR_CODEC_UNKNOWN_ERROR;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail,
               "encountered unknown error while applying effect %s", it->to_string().c_str());
      return status;
    }
    dec->m_decoded_img_buffer = std::move(disp_img);
    dec->m_gainmap_img_buffer = std::move(gm_img);
  }
  return g_no_error;
}

uhdr_error_info_t uhdr_validate_gainmap_metadata_descriptor(uhdr_gainmap_metadata_t* metadata) {
  uhdr_error_info_t status = g_no_error;

  if (metadata == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "received nullptr for gainmap metadata descriptor");
  } else {
    for (int i = 0; i < 3; i++) {
      if (!std::isfinite(metadata->min_content_boost[i]) ||
          !std::isfinite(metadata->max_content_boost[i]) ||
          !std::isfinite(metadata->offset_sdr[i]) || !std::isfinite(metadata->offset_hdr[i]) ||
          !std::isfinite(metadata->hdr_capacity_min) ||
          !std::isfinite(metadata->hdr_capacity_max) || !std::isfinite(metadata->gamma[i])) {
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(
            status.detail, sizeof status.detail,
            "Field(s) of gainmap metadata descriptor are either NaN or infinite. min content "
            "boost %f, max content boost %f, offset sdr %f, offset hdr %f, hdr capacity min %f, "
            "hdr capacity max %f, gamma %f",
            metadata->min_content_boost[i], metadata->max_content_boost[i], metadata->offset_sdr[i],
            metadata->offset_hdr[i], metadata->hdr_capacity_min, metadata->hdr_capacity_max,
            metadata->gamma[i]);
      } else if (metadata->max_content_boost[i] < metadata->min_content_boost[i]) {
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(
            status.detail, sizeof status.detail,
            "received bad value for content boost max %f, expects to be >= content boost min %f",
            metadata->max_content_boost[i], metadata->min_content_boost[i]);
      } else if (metadata->min_content_boost[i] <= 0.0f) {
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "received bad value for min boost %f, expects > 0.0f",
                 metadata->min_content_boost[i]);
        return status;
      } else if (metadata->gamma[i] <= 0.0f) {
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "received bad value for gamma %f, expects > 0.0f", metadata->gamma[i]);
      } else if (metadata->offset_sdr[i] < 0.0f) {
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "received bad value for offset sdr %f, expects to be >= 0.0f",
                 metadata->offset_sdr[i]);
      } else if (metadata->offset_hdr[i] < 0.0f) {
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "received bad value for offset hdr %f, expects to be >= 0.0f",
                 metadata->offset_hdr[i]);
      } else if (metadata->hdr_capacity_max <= metadata->hdr_capacity_min) {
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "received bad value for hdr capacity max %f, expects to be > hdr capacity min %f",
                 metadata->hdr_capacity_max, metadata->hdr_capacity_min);
      } else if (metadata->hdr_capacity_min < 1.0f) {
        status.error_code = UHDR_CODEC_INVALID_PARAM;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "received bad value for hdr capacity min %f, expects to be >= 1.0f",
                 metadata->hdr_capacity_min);
      }
    }
  }
  return status;
}

}  // namespace ultrahdr

namespace {

bool inspect_jpeg_gainmap(const void* data, size_t size) {
  uhdr_compressed_image_t image{};
  image.data = const_cast<void*>(data);
  image.data_sz = size;
  image.capacity = size;
  image.cg = UHDR_CG_UNSPECIFIED;
  image.ct = UHDR_CT_UNSPECIFIED;
  image.range = UHDR_CR_UNSPECIFIED;

  ultrahdr::jpeg_info_struct primary;
  ultrahdr::jpeg_info_struct gainmap;
  ultrahdr::jpegr_info_struct info;
  info.primaryImgInfo = &primary;
  info.gainmapImgInfo = &gainmap;

  ultrahdr::JpegR jpegr;
  if (jpegr.getJPEGRInfoForProbe(&image, &info).error_code != UHDR_CODEC_OK) return false;

  ultrahdr::uhdr_gainmap_metadata_ext_t metadata;
  return jpegr
             .parseGainMapMetadata(gainmap.isoData.data(), gainmap.isoData.size(),
                                   gainmap.xmpData.data(), gainmap.xmpData.size(),
                                   primary.exifData.data(), primary.exifData.size(), &metadata)
             .error_code == UHDR_CODEC_OK;
}

#ifdef UHDR_ENABLE_HEIF
bool is_supported_heif_dimensions(const heif_image_handle* handle) {
  const int width = heif_image_handle_get_width(handle);
  const int height = heif_image_handle_get_height(handle);
  return width > 0 && height > 0 && width <= ultrahdr::kMaxWidth && height <= ultrahdr::kMaxHeight;
}
#endif

#if defined(UHDR_ENABLE_HEIF) && defined(UHDR_HAS_HEIF_ITEM_API)

constexpr size_t kMaxProbeMetadataSize = 64 * 1024;
constexpr int kMaxProbeAuxiliaryImages = 16;

struct HeifContextDeleter {
  void operator()(heif_context* context) const { heif_context_free(context); }
};

struct HeifHandleDeleter {
  void operator()(heif_image_handle* handle) const { heif_image_handle_release(handle); }
};

bool is_supported_heif_layout(const heif_image_handle* handle, bool allow_monochrome) {
  heif_colorspace colorspace;
  heif_chroma chroma;
  const heif_error error =
      heif_image_handle_get_preferred_decoding_colorspace(handle, &colorspace, &chroma);
  if (error.code != heif_error_Ok) return false;
  if (colorspace == heif_colorspace_monochrome) {
    return allow_monochrome && chroma == heif_chroma_monochrome;
  }
  if (colorspace == heif_colorspace_RGB) return true;
  return colorspace == heif_colorspace_YCbCr &&
         (chroma == heif_chroma_420 || chroma == heif_chroma_422 || chroma == heif_chroma_444);
}

bool get_direct_image_decoder_format(const heif_context* context, const heif_image_handle* handle,
                                     heif_compression_format* format) {
  const uint32_t type = heif_item_get_item_type(context, heif_image_handle_get_item_id(handle));
  if (type == heif_fourcc('a', 'v', '0', '1')) {
    *format = heif_compression_AV1;
    return true;
  }
  if (type == heif_fourcc('h', 'v', 'c', '1') || type == heif_fourcc('h', 'e', 'v', '1')) {
    *format = heif_compression_HEVC;
    return true;
  }
  return false;
}

bool is_known_alpha_auxiliary_type(const char* type) {
  return type != nullptr &&
         (strcmp(type, "urn:mpeg:avc:2015:auxid:1") == 0 ||
          strcmp(type, "urn:mpeg:hevc:2015:auxid:1") == 0 ||
          strcmp(type, "urn:mpeg:mpegB:cicp:systems:auxiliary:alpha") == 0);
}

bool inspect_heif_alpha_dependencies(const heif_context* context,
                                     const heif_image_handle* handle) {
  if (!heif_image_handle_has_alpha_channel(handle)) return true;

  const int auxiliary_count = heif_image_handle_get_number_of_auxiliary_images(handle, 0);
  if (auxiliary_count <= 0 || auxiliary_count > kMaxProbeAuxiliaryImages) return false;

  std::vector<heif_item_id> auxiliary_ids(auxiliary_count);
  if (heif_image_handle_get_list_of_auxiliary_image_IDs(handle, 0, auxiliary_ids.data(),
                                                        auxiliary_count) != auxiliary_count) {
    return false;
  }

  bool found_alpha = false;
  for (heif_item_id auxiliary_id : auxiliary_ids) {
    heif_image_handle* auxiliary_raw = nullptr;
    if (heif_image_handle_get_auxiliary_image_handle(handle, auxiliary_id, &auxiliary_raw).code !=
            heif_error_Ok ||
        auxiliary_raw == nullptr) {
      return false;
    }
    std::unique_ptr<heif_image_handle, HeifHandleDeleter> auxiliary(auxiliary_raw);

    const char* auxiliary_type = nullptr;
    const heif_error type_error =
        heif_image_handle_get_auxiliary_type(auxiliary.get(), &auxiliary_type);
    const bool type_resolved = type_error.code == heif_error_Ok && auxiliary_type != nullptr;
    const bool is_alpha = type_resolved && is_known_alpha_auxiliary_type(auxiliary_type);
    heif_image_handle_release_auxiliary_type(auxiliary.get(), &auxiliary_type);
    if (!type_resolved) return false;
    if (!is_alpha) continue;
    if (found_alpha) return false;
    found_alpha = true;

    heif_compression_format auxiliary_format;
    if (!get_direct_image_decoder_format(context, auxiliary.get(), &auxiliary_format) ||
        !heif_have_decoder_for_format(auxiliary_format)) {
      return false;
    }

    // Alpha is supported as a direct independent dependency, allowing monochrome layouts. Do not
    // follow an alpha dependency's own auxiliary graph.
    if (heif_image_handle_has_alpha_channel(auxiliary.get()) ||
        !is_supported_heif_dimensions(auxiliary.get()) ||
        !is_supported_heif_layout(auxiliary.get(), true)) {
      return false;
    }
  }

  return found_alpha;
}

bool inspect_heif_gainmap(const void* data, size_t size) {
  const int sniff_size =
      static_cast<int>((std::min)(size, static_cast<size_t>((std::numeric_limits<int>::max)())));
  const heif_filetype_result filetype =
      heif_check_filetype(static_cast<const uint8_t*>(data), sniff_size);
  if (filetype != heif_filetype_yes_supported && filetype != heif_filetype_maybe) return false;

  std::unique_ptr<heif_context, HeifContextDeleter> context(heif_context_alloc());
  if (context == nullptr) return false;
  if (heif_context_read_from_memory_without_copy(context.get(), data, size, nullptr).code !=
      heif_error_Ok) {
    return false;
  }

  heif_image_handle* primary_raw = nullptr;
  if (heif_context_get_primary_image_handle(context.get(), &primary_raw).code != heif_error_Ok ||
      primary_raw == nullptr) {
    return false;
  }
  std::unique_ptr<heif_image_handle, HeifHandleDeleter> primary(primary_raw);
  if (!heif_image_handle_is_primary_image(primary.get())) return false;

  heif_image_handle* gainmap_raw = nullptr;
  if (heif_image_handle_get_gain_map_image_handle(primary.get(), &gainmap_raw).code !=
          heif_error_Ok ||
      gainmap_raw == nullptr) {
    return false;
  }
  std::unique_ptr<heif_image_handle, HeifHandleDeleter> gainmap(gainmap_raw);

  const size_t metadata_size = heif_image_handle_get_gain_map_metadata_size(primary.get());
  if (metadata_size == 0 || metadata_size > kMaxProbeMetadataSize) return false;
  std::vector<uint8_t> metadata_bytes(metadata_size);
  if (heif_image_handle_get_gain_map_metadata(primary.get(), metadata_bytes.data()).code !=
      heif_error_Ok) {
    return false;
  }
  ultrahdr::uhdr_gainmap_metadata_frac metadata_fraction;
  ultrahdr::uhdr_gainmap_metadata_ext_t metadata;
  if (ultrahdr::uhdr_gainmap_metadata_frac::decodeGainmapMetadata(metadata_bytes,
                                                                  &metadata_fraction)
              .error_code != UHDR_CODEC_OK ||
      ultrahdr::uhdr_gainmap_metadata_frac::gainmapMetadataFractionToFloat(&metadata_fraction,
                                                                           &metadata)
              .error_code != UHDR_CODEC_OK) {
    return false;
  }

  if (!is_supported_heif_dimensions(primary.get()) ||
      !is_supported_heif_dimensions(gainmap.get()) ||
      !is_supported_heif_layout(primary.get(), false) ||
      !is_supported_heif_layout(gainmap.get(), true)) {
    return false;
  }

  heif_compression_format primary_format;
  heif_compression_format gainmap_format;
  if (!get_direct_image_decoder_format(context.get(), primary.get(), &primary_format) ||
      !get_direct_image_decoder_format(context.get(), gainmap.get(), &gainmap_format)) {
    return false;
  }
  if (!heif_have_decoder_for_format(primary_format) ||
      !heif_have_decoder_for_format(gainmap_format)) {
    return false;
  }
  return inspect_heif_alpha_dependencies(context.get(), primary.get()) &&
         inspect_heif_alpha_dependencies(context.get(), gainmap.get());
}

#endif  // defined(UHDR_ENABLE_HEIF) && defined(UHDR_HAS_HEIF_ITEM_API)

bool inspect_gainmap_image(const void* data, size_t size) {
  if (data == nullptr || size == 0) return false;
  const uint8_t* bytes = static_cast<const uint8_t*>(data);
  if (size >= 3 && memcmp(bytes, "\377\330\377", 3) == 0) {
    return inspect_jpeg_gainmap(data, size);
  }
#if defined(UHDR_ENABLE_HEIF) && defined(UHDR_HAS_HEIF_ITEM_API)
  return inspect_heif_gainmap(data, size);
#else
  return false;
#endif
}

int inspect_gainmap_image_for_c_api(const void* data, size_t size) {
#if defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)
  try {
    return inspect_gainmap_image(data, size);
  } catch (...) {
    return 0;
  }
#else
  return inspect_gainmap_image(data, size);
#endif
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 2, 3)))
#endif
uhdr_error_info_t makeApiError(uhdr_codec_err_t code, const char* fmt, ...) {
  uhdr_error_info_t status{};
  status.error_code = code;
  status.has_detail = 1;
  va_list args;
  va_start(args, fmt);
  vsnprintf(status.detail, sizeof status.detail, fmt, args);
  va_end(args);
  return status;
}

uhdr_error_info_t makeEncoderSailedError() {
  return makeApiError(UHDR_CODEC_INVALID_OPERATION,
                      "An earlier call to uhdr_encode() has switched the context from configurable "
                      "state to end state. The context is no longer configurable. To reuse, call "
                      "reset()");
}

bool buffersOverlap(const void* a, size_t a_sz, const void* b, size_t b_sz) {
  if (a == nullptr || b == nullptr || a_sz == 0 || b_sz == 0) return false;
  const uintptr_t a_start = reinterpret_cast<uintptr_t>(a);
  const uintptr_t b_start = reinterpret_cast<uintptr_t>(b);
  const uintptr_t a_end = (a_start <= UINTPTR_MAX - a_sz) ? (a_start + a_sz) : UINTPTR_MAX;
  const uintptr_t b_end = (b_start <= UINTPTR_MAX - b_sz) ? (b_start + b_sz) : UINTPTR_MAX;
  return a_start < b_end && b_start < a_end;
}

bool planeOverlaps(const void* plane, size_t width_samples, size_t stride, size_t rows,
                   size_t sample_bytes, const void* buf, size_t buf_sz) {
  if (plane == nullptr || width_samples == 0 || rows == 0 || sample_bytes == 0) return false;
  const size_t max_elements = SIZE_MAX / sample_bytes;
  size_t bytes = SIZE_MAX;
  if (rows == 1) {
    if (width_samples <= max_elements) {
      bytes = width_samples * sample_bytes;
    }
  } else if (stride <= max_elements / (rows - 1)) {
    const size_t prev_rows_elements = (rows - 1) * stride;
    if (width_samples <= max_elements - prev_rows_elements) {
      bytes = (prev_rows_elements + width_samples) * sample_bytes;
    }
  }
  return buffersOverlap(plane, bytes, buf, buf_sz);
}

bool rawImageOverlapsBuffer(const uhdr_raw_image_t* img, const void* buf, size_t buf_sz) {
  if (img == nullptr || buf == nullptr || buf_sz == 0) return false;
  const size_t w = img->w;
  const size_t h = img->h;
  const size_t chroma_w = w / 2 + w % 2;
  const size_t chroma_h = h / 2 + h % 2;
  switch (img->fmt) {
    case UHDR_IMG_FMT_24bppYCbCrP010:
      return planeOverlaps(img->planes[UHDR_PLANE_Y], w, img->stride[UHDR_PLANE_Y], h, 2, buf,
                           buf_sz) ||
             planeOverlaps(img->planes[UHDR_PLANE_UV], 2 * chroma_w, img->stride[UHDR_PLANE_UV],
                           chroma_h, 2, buf, buf_sz);
    case UHDR_IMG_FMT_12bppYCbCr420:
      return planeOverlaps(img->planes[UHDR_PLANE_Y], w, img->stride[UHDR_PLANE_Y], h, 1, buf,
                           buf_sz) ||
             planeOverlaps(img->planes[UHDR_PLANE_U], chroma_w, img->stride[UHDR_PLANE_U], chroma_h,
                           1, buf, buf_sz) ||
             planeOverlaps(img->planes[UHDR_PLANE_V], chroma_w, img->stride[UHDR_PLANE_V], chroma_h,
                           1, buf, buf_sz);
    case UHDR_IMG_FMT_32bppRGBA1010102:
    case UHDR_IMG_FMT_32bppRGBA8888:
      return planeOverlaps(img->planes[UHDR_PLANE_PACKED], w, img->stride[UHDR_PLANE_PACKED], h, 4,
                           buf, buf_sz);
    case UHDR_IMG_FMT_64bppRGBAHalfFloat:
      return planeOverlaps(img->planes[UHDR_PLANE_PACKED], w, img->stride[UHDR_PLANE_PACKED], h, 8,
                           buf, buf_sz);
    default:
      return false;
  }
}

bool externalOutputOverlapsInputs(const uhdr_encoder_private* handle) {
  if (handle->m_external_output_data == nullptr || handle->m_external_output_capacity == 0) {
    return false;
  }
  const void* out = handle->m_external_output_data;
  const size_t cap = handle->m_external_output_capacity;
  for (const auto& kv : handle->m_compressed_images) {
    if (kv.second != nullptr && buffersOverlap(kv.second->data, kv.second->data_sz, out, cap)) {
      return true;
    }
  }
  for (const auto& kv : handle->m_raw_images) {
    if (rawImageOverlapsBuffer(kv.second.get(), out, cap)) {
      return true;
    }
  }
  return false;
}

uhdr_error_info_t validate_enc_raw_image(uhdr_codec_private_t* enc, const uhdr_raw_image_t* img,
                                         uhdr_img_label_t intent) {
  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  if (handle == nullptr) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM, "received nullptr for uhdr codec instance");
  }
  if (img == nullptr) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM, "received nullptr for raw image handle");
  }
  if (intent != UHDR_HDR_IMG && intent != UHDR_SDR_IMG) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "invalid intent %d, expects one of {UHDR_HDR_IMG, UHDR_SDR_IMG}", intent);
  }
  if (intent == UHDR_HDR_IMG &&
      (img->fmt != UHDR_IMG_FMT_24bppYCbCrP010 && img->fmt != UHDR_IMG_FMT_32bppRGBA1010102 &&
       img->fmt != UHDR_IMG_FMT_64bppRGBAHalfFloat)) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "unsupported input pixel format for hdr intent %d, expects one of "
                        "{UHDR_IMG_FMT_24bppYCbCrP010, UHDR_IMG_FMT_32bppRGBA1010102, "
                        "UHDR_IMG_FMT_64bppRGBAHalfFloat}",
                        img->fmt);
  }
  if (intent == UHDR_SDR_IMG &&
      (img->fmt != UHDR_IMG_FMT_12bppYCbCr420 && img->fmt != UHDR_IMG_FMT_32bppRGBA8888)) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "unsupported input pixel format for sdr intent %d, expects one of "
                        "{UHDR_IMG_FMT_12bppYCbCr420, UHDR_IMG_FMT_32bppRGBA8888}",
                        img->fmt);
  }
  if (img->cg != UHDR_CG_BT_2100 && img->cg != UHDR_CG_DISPLAY_P3 && img->cg != UHDR_CG_BT_709) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "invalid input color gamut %d, expects one of {UHDR_CG_BT_2100, "
                        "UHDR_CG_DISPLAY_P3, UHDR_CG_BT_709}",
                        img->cg);
  }
  if (intent == UHDR_SDR_IMG && img->ct != UHDR_CT_SRGB) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "invalid input color transfer for sdr intent image %d, expects "
                        "UHDR_CT_SRGB",
                        img->ct);
  }
  if (intent == UHDR_HDR_IMG && img->fmt == UHDR_IMG_FMT_64bppRGBAHalfFloat &&
      img->ct != UHDR_CT_LINEAR) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "invalid input color transfer for hdr intent image %d with format "
                        "UHDR_IMG_FMT_64bppRGBAHalfFloat, expects one of {UHDR_CT_LINEAR}",
                        img->ct);
  }
  if (intent == UHDR_HDR_IMG && img->fmt != UHDR_IMG_FMT_64bppRGBAHalfFloat &&
      (img->ct != UHDR_CT_HLG && img->ct != UHDR_CT_PQ)) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "invalid input color transfer for hdr intent image %d with format %d, "
                        "expects one of {UHDR_CT_HLG, UHDR_CT_PQ}",
                        img->fmt, img->ct);
  }
  if ((img->w % 2 != 0 || img->h % 2 != 0) &&
      (img->fmt == UHDR_IMG_FMT_12bppYCbCr420 || img->fmt == UHDR_IMG_FMT_24bppYCbCrP010)) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "image dimensions cannot be odd for formats {UHDR_IMG_FMT_12bppYCbCr420, "
                        "UHDR_IMG_FMT_24bppYCbCrP010}, received image dimensions %dx%d",
                        img->w, img->h);
  }
  if ((int)img->w < ultrahdr::kMinWidth || (int)img->h < ultrahdr::kMinHeight) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "image dimensions cannot be less than %dx%d, received image dimensions "
                        "%dx%d",
                        ultrahdr::kMinWidth, ultrahdr::kMinHeight, img->w, img->h);
  }
  if ((int)img->w > ultrahdr::kMaxWidth || (int)img->h > ultrahdr::kMaxHeight) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "image dimensions cannot be larger than %dx%d, received image dimensions "
                        "%dx%d",
                        ultrahdr::kMaxWidth, ultrahdr::kMaxHeight, img->w, img->h);
  }
  if (img->fmt == UHDR_IMG_FMT_24bppYCbCrP010) {
    if (img->planes[UHDR_PLANE_Y] == nullptr || img->planes[UHDR_PLANE_UV] == nullptr) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "received nullptr for data field(s), luma ptr %p, chroma_uv ptr %p",
                          img->planes[UHDR_PLANE_Y], img->planes[UHDR_PLANE_UV]);
    }
    if (img->stride[UHDR_PLANE_Y] < img->w) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "luma stride must not be smaller than width, stride=%d, width=%d",
                          img->stride[UHDR_PLANE_Y], img->w);
    }
    if (img->stride[UHDR_PLANE_UV] < img->w) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "chroma_uv stride must not be smaller than width, stride=%d, width=%d",
                          img->stride[UHDR_PLANE_UV], img->w);
    }
    if (img->range != UHDR_CR_FULL_RANGE && img->range != UHDR_CR_LIMITED_RANGE) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "invalid range, expects one of {UHDR_CR_FULL_RANGE, "
                          "UHDR_CR_LIMITED_RANGE}");
    }
  } else if (img->fmt == UHDR_IMG_FMT_12bppYCbCr420) {
    if (img->planes[UHDR_PLANE_Y] == nullptr || img->planes[UHDR_PLANE_U] == nullptr ||
        img->planes[UHDR_PLANE_V] == nullptr) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "received nullptr for data field(s) luma ptr %p, chroma_u ptr %p, "
                          "chroma_v ptr %p",
                          img->planes[UHDR_PLANE_Y], img->planes[UHDR_PLANE_U],
                          img->planes[UHDR_PLANE_V]);
    }
    if (img->stride[UHDR_PLANE_Y] < img->w) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "luma stride must not be smaller than width, stride=%d, width=%d",
                          img->stride[UHDR_PLANE_Y], img->w);
    }
    if (img->stride[UHDR_PLANE_U] < img->w / 2) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "chroma_u stride must not be smaller than width / 2, stride=%d, width=%d",
                          img->stride[UHDR_PLANE_U], img->w);
    }
    if (img->stride[UHDR_PLANE_V] < img->w / 2) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "chroma_v stride must not be smaller than width / 2, stride=%d, width=%d",
                          img->stride[UHDR_PLANE_V], img->w);
    }
    if (img->range != UHDR_CR_FULL_RANGE) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "invalid range, expects one of {UHDR_CR_FULL_RANGE}");
    }
  } else {
    if (img->planes[UHDR_PLANE_PACKED] == nullptr) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "received nullptr for data field(s) rgb plane packed ptr %p",
                          img->planes[UHDR_PLANE_PACKED]);
    }
    if (img->stride[UHDR_PLANE_PACKED] < img->w) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "rgb planar stride must not be smaller than width, stride=%d, width=%d",
                          img->stride[UHDR_PLANE_PACKED], img->w);
    }
    if (img->range != UHDR_CR_FULL_RANGE) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "invalid range, expects one of {UHDR_CR_FULL_RANGE}");
    }
  }

  const uhdr_img_label_t peer_intent = (intent == UHDR_HDR_IMG) ? UHDR_SDR_IMG : UHDR_HDR_IMG;
  auto peer_it = handle->m_raw_images.find(peer_intent);
  if (peer_it != handle->m_raw_images.end() &&
      (img->w != peer_it->second->w || img->h != peer_it->second->h)) {
    return makeApiError(
        UHDR_CODEC_INVALID_PARAM, "image resolutions mismatch: %s intent: %dx%d, %s intent: %dx%d",
        intent == UHDR_HDR_IMG ? "hdr" : "sdr", img->w, img->h,
        peer_intent == UHDR_HDR_IMG ? "hdr" : "sdr", peer_it->second->w, peer_it->second->h);
  }
  if (handle->m_sailed) {
    return makeEncoderSailedError();
  }
  return g_no_error;
}

uhdr_error_info_t validate_enc_compressed_img_descriptor(uhdr_codec_private_t* enc,
                                                         const uhdr_compressed_image_t* img,
                                                         bool require_jpeg_soi) {
  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  if (handle == nullptr) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM, "received nullptr for uhdr codec instance");
  }
  if (img == nullptr) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM, "received nullptr for compressed image handle");
  }
  if (img->data == nullptr) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM,
                        "received nullptr for compressed img->data field");
  }
  if (img->capacity < img->data_sz) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM, "img->capacity %zu is less than img->data_sz %zu",
                        img->capacity, img->data_sz);
  }
  if (require_jpeg_soi) {
    if (img->data_sz < 2) {
      return makeApiError(UHDR_CODEC_INVALID_PARAM,
                          "compressed image size %zu is too small to be a valid jpeg bitstream",
                          img->data_sz);
    }
    const uint8_t* bytes = static_cast<const uint8_t*>(img->data);
    if (bytes[0] != 0xFF || bytes[1] != 0xD8) {
      return makeApiError(
          UHDR_CODEC_INVALID_PARAM,
          "external compressed image does not begin with a JPEG SOI marker (0xFF 0xD8)");
    }
  }
  if (handle->m_sailed) {
    return makeEncoderSailedError();
  }
  return g_no_error;
}

uhdr_error_info_t validate_and_set_external_compressed_img(uhdr_codec_private_t* enc,
                                                           const uhdr_compressed_image_t* img,
                                                           uhdr_img_label_t intent) {
  uhdr_error_info_t status =
      validate_enc_compressed_img_descriptor(enc, img, /*require_jpeg_soi=*/true);
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  auto entry = std::make_unique<ultrahdr::uhdr_compressed_image_ext_t>(*img);
  handle->m_compressed_images.insert_or_assign(intent, std::move(entry));
  return g_no_error;
}

}  // namespace

uhdr_codec_private::~uhdr_codec_private() {
  for (auto it : m_effects) delete it;
  m_effects.clear();
}

uhdr_error_info_t uhdr_enc_validate_and_set_compressed_img(uhdr_codec_private_t* enc,
                                                           uhdr_compressed_image_t* img,
                                                           uhdr_img_label_t intent) {
  uhdr_error_info_t status =
      validate_enc_compressed_img_descriptor(enc, img, /*require_jpeg_soi=*/false);
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);

  std::shared_ptr<DataSegment> seg =
      DataSegment::Create(DataRange(0, img->data_sz), static_cast<const uint8_t*>(img->data),
                          DataSegment::BufferDispositionPolicy::kDontDelete);
  DataSegmentDataSource data_source(seg);
  JpegInfoBuilder jpeg_info_builder;
  JpegScanner jpeg_scanner(nullptr);
  jpeg_scanner.Run(&data_source, &jpeg_info_builder);
  data_source.Reset();
  if (jpeg_scanner.HasError()) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    snprintf(status.detail, sizeof status.detail,
             "received bad/corrupted jpeg image as part of input configuration");
    return status;
  }

  const auto& image_ranges = jpeg_info_builder.GetInfo().GetImageRanges();
  if (image_ranges.empty()) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "compressed image received as part of input config contains no valid jpeg images");
    return status;
  }

  if (image_ranges.size() > 1) {
    ALOGW(
        "compressed image received as part of input config contains multiple jpeg images, "
        "selecting first image for intent %d, rest are ignored",
        intent);
  }

  auto entry = std::make_unique<ultrahdr::uhdr_compressed_image_ext_t>(img->cg, img->ct, img->range,
                                                                       image_ranges[0].GetLength());
  memcpy(entry->data, static_cast<uint8_t*>(img->data) + image_ranges[0].GetBegin(),
         image_ranges[0].GetLength());
  entry->data_sz = image_ranges[0].GetLength();
  handle->m_compressed_images.insert_or_assign(intent, std::move(entry));

  return status;
}

uhdr_codec_private_t* uhdr_create_encoder(void) {
  uhdr_encoder_private* handle = new uhdr_encoder_private();

  if (handle != nullptr) {
    uhdr_reset_encoder(handle);
  }
  return handle;
}

void uhdr_release_encoder(uhdr_codec_private_t* enc) {
  if (dynamic_cast<uhdr_encoder_private*>(enc) != nullptr) {
    uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
    delete handle;
  }
}

UHDR_EXTERN uhdr_error_info_t
uhdr_enc_set_using_multi_channel_gainmap(uhdr_codec_private_t* enc, int use_multi_channel_gainmap) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);

  if (handle->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_encode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_use_multi_channel_gainmap = use_multi_channel_gainmap;

  return status;
}

UHDR_EXTERN uhdr_error_info_t uhdr_enc_set_gainmap_scale_factor(uhdr_codec_private_t* enc,
                                                                int gainmap_scale_factor) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  if (gainmap_scale_factor <= 0 || gainmap_scale_factor > ultrahdr::kMapDimensionScaleFactorMax) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "gainmap scale factor is expected to be in range (0, %d], received %d",
             ultrahdr::kMapDimensionScaleFactorMax, gainmap_scale_factor);
    return status;
  }

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);

  if (handle->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_encode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_gainmap_scale_factor = gainmap_scale_factor;

  return status;
}

UHDR_EXTERN uhdr_error_info_t uhdr_enc_set_gainmap_gamma(uhdr_codec_private_t* enc, float gamma) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  if (!std::isfinite(gamma) || gamma <= 0.0f) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "unsupported gainmap gamma %f, expects to be > 0",
             gamma);
    return status;
  }

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);

  if (handle->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_encode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_gamma = gamma;

  return status;
}

uhdr_error_info_t uhdr_enc_set_preset(uhdr_codec_private_t* enc, uhdr_enc_preset_t preset) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  if (preset != UHDR_USAGE_REALTIME && preset != UHDR_USAGE_BEST_QUALITY) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "invalid preset %d, expects one of {UHDR_USAGE_REALTIME, UHDR_USAGE_BEST_QUALITY}",
             preset);
    return status;
  }

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);

  if (handle->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_encode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_enc_preset = preset;

  return status;
}

uhdr_error_info_t uhdr_enc_set_min_max_content_boost(uhdr_codec_private_t* enc, float min_boost,
                                                     float max_boost) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  if (!std::isfinite(min_boost) || !std::isfinite(max_boost)) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "received an argument with value either NaN or infinite. Configured min boost %f, "
             "max boost %f",
             max_boost, min_boost);
    return status;
  }

  if (max_boost < min_boost) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "Invalid min boost / max boost configuration. configured max boost %f is less than "
             "min boost %f",
             max_boost, min_boost);
    return status;
  }

  if (min_boost <= 0.0f) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "Invalid min boost configuration %f, expects > 0.0f", min_boost);
    return status;
  }

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);

  if (handle->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_encode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_min_content_boost = min_boost;
  handle->m_max_content_boost = max_boost;

  return status;
}

uhdr_error_info_t uhdr_enc_set_target_display_peak_brightness(uhdr_codec_private_t* enc,
                                                              float nits) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  if (!std::isfinite(nits) || nits < ultrahdr::kSdrWhiteNits || nits > ultrahdr::kPqMaxNits) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(
        status.detail, sizeof status.detail,
        "unexpected target display peak brightness nits %f, expects to be with in range [%f, %f]",
        nits, ultrahdr::kSdrWhiteNits, ultrahdr::kPqMaxNits);
    return status;
  }

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);

  if (handle->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_encode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_target_disp_max_brightness = nits;

  return status;
}

uhdr_error_info_t uhdr_enc_set_raw_image(uhdr_codec_private_t* enc, uhdr_raw_image_t* img,
                                         uhdr_img_label_t intent) {
  uhdr_error_info_t status = validate_enc_raw_image(enc, img, intent);
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  std::unique_ptr<ultrahdr::uhdr_raw_image_ext_t> entry = ultrahdr::copy_raw_image(img);
  if (entry == nullptr) {
    return makeApiError(UHDR_CODEC_UNKNOWN_ERROR,
                        "encountered unknown error during color space conversion");
  }

  handle->m_raw_images.insert_or_assign(intent, std::move(entry));
  return g_no_error;
}

uhdr_error_info_t uhdr_enc_set_raw_image_external(uhdr_codec_private_t* enc,
                                                  const uhdr_raw_image_t* img,
                                                  uhdr_img_label_t intent) {
  uhdr_error_info_t status = validate_enc_raw_image(enc, img, intent);
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  auto entry = std::make_unique<ultrahdr::uhdr_raw_image_ext_t>(*img);
  handle->m_raw_images.insert_or_assign(intent, std::move(entry));
  return g_no_error;
}

uhdr_error_info_t uhdr_enc_set_compressed_image(uhdr_codec_private_t* enc,
                                                uhdr_compressed_image_t* img,
                                                uhdr_img_label_t intent) {
  if (intent != UHDR_HDR_IMG && intent != UHDR_SDR_IMG && intent != UHDR_BASE_IMG) {
    return makeApiError(
        UHDR_CODEC_INVALID_PARAM,
        "invalid intent %d, expects one of {UHDR_HDR_IMG, UHDR_SDR_IMG, UHDR_BASE_IMG}", intent);
  }

  return uhdr_enc_validate_and_set_compressed_img(enc, img, intent);
}

uhdr_error_info_t uhdr_enc_set_compressed_image_external(uhdr_codec_private_t* enc,
                                                         const uhdr_compressed_image_t* img,
                                                         uhdr_img_label_t intent) {
  if (intent != UHDR_HDR_IMG && intent != UHDR_SDR_IMG && intent != UHDR_BASE_IMG) {
    return makeApiError(
        UHDR_CODEC_INVALID_PARAM,
        "invalid intent %d, expects one of {UHDR_HDR_IMG, UHDR_SDR_IMG, UHDR_BASE_IMG}", intent);
  }

  return validate_and_set_external_compressed_img(enc, img, intent);
}

uhdr_error_info_t uhdr_enc_set_gainmap_image(uhdr_codec_private_t* enc,
                                             uhdr_compressed_image_t* img,
                                             uhdr_gainmap_metadata_t* metadata) {
  uhdr_error_info_t status = ultrahdr::uhdr_validate_gainmap_metadata_descriptor(metadata);
  if (status.error_code != UHDR_CODEC_OK) return status;

  status = uhdr_enc_validate_and_set_compressed_img(enc, img, UHDR_GAIN_MAP_IMG);
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  memcpy(&handle->m_metadata, metadata, sizeof *metadata);

  return status;
}

uhdr_error_info_t uhdr_enc_set_gainmap_image_external(uhdr_codec_private_t* enc,
                                                      const uhdr_compressed_image_t* img,
                                                      const uhdr_gainmap_metadata_t* metadata) {
  uhdr_error_info_t status = ultrahdr::uhdr_validate_gainmap_metadata_descriptor(
      const_cast<uhdr_gainmap_metadata_t*>(metadata));
  if (status.error_code != UHDR_CODEC_OK) return status;

  status = validate_and_set_external_compressed_img(enc, img, UHDR_GAIN_MAP_IMG);
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  memcpy(&handle->m_metadata, metadata, sizeof *metadata);

  return status;
}

uhdr_error_info_t uhdr_enc_set_output_buffer(uhdr_codec_private_t* enc, void* data,
                                             size_t capacity) {
  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  if (handle == nullptr) {
    return makeApiError(UHDR_CODEC_INVALID_PARAM, "received nullptr for uhdr codec instance");
  }
  if ((data == nullptr) != (capacity == 0)) {
    return makeApiError(
        UHDR_CODEC_INVALID_PARAM,
        "output buffer data (%p) and capacity (%zu) must either both be non-zero or both zero",
        data, capacity);
  }
  if (handle->m_sailed) {
    return makeEncoderSailedError();
  }

  handle->m_external_output_data = data;
  handle->m_external_output_capacity = capacity;
  return g_no_error;
}

uhdr_error_info_t uhdr_enc_set_quality(uhdr_codec_private_t* enc, int quality,
                                       uhdr_img_label_t intent) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
  } else if (quality < 0 || quality > 100) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "invalid quality factor %d, expects in range [0-100]", quality);
  } else if (intent != UHDR_HDR_IMG && intent != UHDR_SDR_IMG && intent != UHDR_BASE_IMG &&
             intent != UHDR_GAIN_MAP_IMG) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "invalid intent %d, expects one of {UHDR_HDR_IMG, UHDR_SDR_IMG, UHDR_BASE_IMG, "
             "UHDR_GAIN_MAP_IMG}",
             intent);
  }
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  if (handle->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_encode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_quality.insert_or_assign(intent, quality);

  return status;
}

uhdr_error_info_t uhdr_enc_set_exif_data(uhdr_codec_private_t* enc, uhdr_mem_block_t* exif) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
  } else if (exif == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for exif image handle");
  } else if (exif->data == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for exif->data field");
  } else if (exif->capacity < exif->data_sz) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "exif->capacity %zd is less than exif->data_sz %zd", exif->capacity, exif->data_sz);
  }
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  if (handle->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_encode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  uint8_t* data = static_cast<uint8_t*>(exif->data);
  std::vector<uint8_t> entry(data, data + exif->data_sz);
  handle->m_exif = std::move(entry);

  return status;
}

uhdr_error_info_t uhdr_enc_set_output_format(uhdr_codec_private_t* enc, uhdr_codec_t media_type) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
  }
#ifdef UHDR_ENABLE_HEIF
  else if (media_type != UHDR_CODEC_JPG && media_type != UHDR_CODEC_AVIF &&
           media_type != UHDR_CODEC_HEIF) {
    status.error_code = UHDR_CODEC_UNSUPPORTED_FEATURE;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "invalid output format %d, expects one of {UHDR_CODEC_JPG, UHDR_CODEC_AVIF, "
             "UHDR_CODEC_HEIF}",
             media_type);
  }
#else
  else if (media_type != UHDR_CODEC_JPG) {
    status.error_code = UHDR_CODEC_UNSUPPORTED_FEATURE;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "invalid output format %d, expects {UHDR_CODEC_JPG}", media_type);
  }
#endif
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  if (handle->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_encode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_output_format = media_type;

  return status;
}

uhdr_error_info_t uhdr_encode(uhdr_codec_private_t* enc) {
  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);

  if (handle->m_sailed) {
    return handle->m_encode_call_status;
  }

  handle->m_sailed = true;

  uhdr_error_info_t& status = handle->m_encode_call_status;

  if (externalOutputOverlapsInputs(handle)) {
    status = makeApiError(UHDR_CODEC_INVALID_OPERATION,
                          "caller-supplied output buffer overlaps an input image buffer");
    return status;
  }

  if (handle->m_compressed_images.find(UHDR_BASE_IMG) != handle->m_compressed_images.end() &&
      handle->m_compressed_images.find(UHDR_GAIN_MAP_IMG) != handle->m_compressed_images.end()) {
    if (handle->m_effects.size() != 0) {
      status.error_code = UHDR_CODEC_INVALID_OPERATION;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail,
               "image effects are not enabled for inputs with compressed intent");
      return status;
    }
  } else if (handle->m_raw_images.find(UHDR_HDR_IMG) != handle->m_raw_images.end()) {
    if (handle->m_compressed_images.find(UHDR_SDR_IMG) == handle->m_compressed_images.end() &&
        handle->m_raw_images.find(UHDR_SDR_IMG) == handle->m_raw_images.end()) {
      // api - 0
      if (handle->m_effects.size() != 0) {
        status = ultrahdr::apply_effects(handle);
        if (status.error_code != UHDR_CODEC_OK) return status;
      }
    } else if (handle->m_compressed_images.find(UHDR_SDR_IMG) !=
                   handle->m_compressed_images.end() &&
               handle->m_raw_images.find(UHDR_SDR_IMG) == handle->m_raw_images.end()) {
      if (handle->m_effects.size() != 0) {
        status.error_code = UHDR_CODEC_INVALID_OPERATION;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "image effects are not enabled for inputs with compressed intent");
        return status;
      }
    } else if (handle->m_raw_images.find(UHDR_SDR_IMG) != handle->m_raw_images.end()) {
      if (handle->m_compressed_images.find(UHDR_SDR_IMG) == handle->m_compressed_images.end()) {
        if (handle->m_effects.size() != 0) {
          status = ultrahdr::apply_effects(handle);
          if (status.error_code != UHDR_CODEC_OK) return status;
        }
      } else {
        if (handle->m_effects.size() != 0) {
          status.error_code = UHDR_CODEC_INVALID_OPERATION;
          status.has_detail = 1;
          snprintf(status.detail, sizeof status.detail,
                   "image effects are not enabled for inputs with compressed intent");
          return status;
        }
      }
    }
  }

  uhdr_mem_block_t exif{};
  if (!handle->m_exif.empty()) {
    exif.data = handle->m_exif.data();
    exif.capacity = exif.data_sz = handle->m_exif.size();
  }

  auto prepareOutputBuffer = [&](size_t fallback_size) {
    if (handle->m_external_output_data != nullptr) {
      uhdr_compressed_image_t ext_out{handle->m_external_output_data,
                                      0,
                                      handle->m_external_output_capacity,
                                      UHDR_CG_UNSPECIFIED,
                                      UHDR_CT_UNSPECIFIED,
                                      UHDR_CR_UNSPECIFIED};
      handle->m_compressed_output_buffer =
          std::make_unique<ultrahdr::uhdr_compressed_image_ext_t>(ext_out);
    } else {
      handle->m_compressed_output_buffer = std::make_unique<ultrahdr::uhdr_compressed_image_ext_t>(
          UHDR_CG_UNSPECIFIED, UHDR_CT_UNSPECIFIED, UHDR_CR_UNSPECIFIED, fallback_size);
    }
  };
#ifdef UHDR_ENABLE_HEIF
  auto commitOwnedOutputBuffer = [&](ultrahdr::uhdr_owned_buffer_t& output) {
    if (handle->m_external_output_data != nullptr) {
      prepareOutputBuffer(0);
      status = ultrahdr::copyOwnedBufferToCompressedImage(output,
                                                          handle->m_compressed_output_buffer.get());
    } else {
      handle->m_compressed_output_buffer = std::make_unique<ultrahdr::uhdr_compressed_image_ext_t>(
          UHDR_CG_UNSPECIFIED, UHDR_CT_UNSPECIFIED, UHDR_CR_UNSPECIFIED, std::move(output));
    }
  };
#endif

  if (handle->m_output_format == UHDR_CODEC_JPG) {
    ultrahdr::JpegR jpegr(nullptr, handle->m_gainmap_scale_factor,
                          handle->m_quality.find(UHDR_GAIN_MAP_IMG)->second,
                          handle->m_use_multi_channel_gainmap, handle->m_gamma,
                          handle->m_enc_preset, handle->m_min_content_boost,
                          handle->m_max_content_boost, handle->m_target_disp_max_brightness);
    if (handle->m_compressed_images.find(UHDR_BASE_IMG) != handle->m_compressed_images.end() &&
        handle->m_compressed_images.find(UHDR_GAIN_MAP_IMG) != handle->m_compressed_images.end()) {
      auto& base_entry = handle->m_compressed_images.find(UHDR_BASE_IMG)->second;
      auto& gainmap_entry = handle->m_compressed_images.find(UHDR_GAIN_MAP_IMG)->second;

      size_t size =
          (std::max)(((size_t)64 * 1024), 2 * (base_entry->data_sz + gainmap_entry->data_sz));
      prepareOutputBuffer(size);

      ultrahdr::uhdr_gainmap_metadata_ext_t metadata(handle->m_metadata, ultrahdr::kJpegrVersion);

      // api - 4
      status = jpegr.encodeJPEGR(base_entry.get(), gainmap_entry.get(), &metadata,
                                 handle->m_compressed_output_buffer.get());
    } else if (handle->m_raw_images.find(UHDR_HDR_IMG) != handle->m_raw_images.end()) {
      auto& hdr_raw_entry = handle->m_raw_images.find(UHDR_HDR_IMG)->second;

      size_t size = (std::max)(static_cast<size_t>(64u * 1024),
                               static_cast<size_t>(hdr_raw_entry->w) * hdr_raw_entry->h * 3 * 2);
      prepareOutputBuffer(size);

      if (handle->m_compressed_images.find(UHDR_SDR_IMG) == handle->m_compressed_images.end() &&
          handle->m_raw_images.find(UHDR_SDR_IMG) == handle->m_raw_images.end()) {
        // api - 0
        status = jpegr.encodeJPEGR(hdr_raw_entry.get(), handle->m_compressed_output_buffer.get(),
                                   handle->m_quality.find(UHDR_BASE_IMG)->second,
                                   handle->m_exif.size() > 0 ? &exif : nullptr);
      } else if (handle->m_compressed_images.find(UHDR_SDR_IMG) !=
                     handle->m_compressed_images.end() &&
                 handle->m_raw_images.find(UHDR_SDR_IMG) == handle->m_raw_images.end()) {
        auto& sdr_compressed_entry = handle->m_compressed_images.find(UHDR_SDR_IMG)->second;
        // api - 3
        status = jpegr.encodeJPEGR(hdr_raw_entry.get(), sdr_compressed_entry.get(),
                                   handle->m_compressed_output_buffer.get());
      } else if (handle->m_raw_images.find(UHDR_SDR_IMG) != handle->m_raw_images.end()) {
        auto& sdr_raw_entry = handle->m_raw_images.find(UHDR_SDR_IMG)->second;

        if (handle->m_compressed_images.find(UHDR_SDR_IMG) == handle->m_compressed_images.end()) {
          // api - 1: protect borrowed YUV SDR inputs from in-place convertYuv() mutation.
          std::unique_ptr<ultrahdr::uhdr_raw_image_ext_t> sdr_mutable_copy;
          uhdr_raw_image_t* sdr_for_encode = sdr_raw_entry.get();
          if (!sdr_raw_entry->is_owned() && !ultrahdr::isPixelFormatRgb(sdr_raw_entry->fmt) &&
              sdr_raw_entry->cg != UHDR_CG_DISPLAY_P3) {
            sdr_mutable_copy = ultrahdr::copy_raw_image(sdr_raw_entry.get());
            if (sdr_mutable_copy == nullptr) {
              status = makeApiError(
                  UHDR_CODEC_MEM_ERROR,
                  "failed to copy external SDR image prior to YUV color space conversion");
              return status;
            }
            sdr_for_encode = sdr_mutable_copy.get();
          }
          status = jpegr.encodeJPEGR(hdr_raw_entry.get(), sdr_for_encode,
                                     handle->m_compressed_output_buffer.get(),
                                     handle->m_quality.find(UHDR_BASE_IMG)->second,
                                     handle->m_exif.size() > 0 ? &exif : nullptr);
        } else {
          auto& sdr_compressed_entry = handle->m_compressed_images.find(UHDR_SDR_IMG)->second;
          // api - 2
          status = jpegr.encodeJPEGR(hdr_raw_entry.get(), sdr_raw_entry.get(),
                                     sdr_compressed_entry.get(),
                                     handle->m_compressed_output_buffer.get());
        }
      }
    } else {
      status.error_code = UHDR_CODEC_INVALID_OPERATION;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail,
               "resources required for uhdr_encode() operation are not present");
    }
  }
#ifdef UHDR_ENABLE_HEIF
  else if (handle->m_output_format == UHDR_CODEC_AVIF) {
    ultrahdr::AvifUltraHdr avifultrahdr(
        nullptr, handle->m_gainmap_scale_factor, handle->m_quality.find(UHDR_GAIN_MAP_IMG)->second,
        handle->m_use_multi_channel_gainmap, handle->m_gamma, handle->m_enc_preset,
        handle->m_min_content_boost, handle->m_max_content_boost,
        handle->m_target_disp_max_brightness);
    if (handle->m_compressed_images.find(UHDR_BASE_IMG) != handle->m_compressed_images.end() &&
        handle->m_compressed_images.find(UHDR_GAIN_MAP_IMG) != handle->m_compressed_images.end()) {
      status.error_code = UHDR_CODEC_UNSUPPORTED_FEATURE;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail,
               "heif/avif encoding is supported only with raw intents");
    } else if (handle->m_raw_images.find(UHDR_HDR_IMG) != handle->m_raw_images.end()) {
      auto& hdr_raw_entry = handle->m_raw_images.find(UHDR_HDR_IMG)->second;

      ultrahdr::uhdr_owned_buffer_t output;

      if (handle->m_compressed_images.find(UHDR_SDR_IMG) == handle->m_compressed_images.end() &&
          handle->m_raw_images.find(UHDR_SDR_IMG) == handle->m_raw_images.end()) {
        // api - 0
        status = avifultrahdr.encodeAvifUltraHdrToOwnedBuffer(
            hdr_raw_entry.get(), &output, handle->m_quality.find(UHDR_BASE_IMG)->second,
            handle->m_exif.size() > 0 ? &exif : nullptr);
      } else if (handle->m_compressed_images.find(UHDR_SDR_IMG) !=
                     handle->m_compressed_images.end() &&
                 handle->m_raw_images.find(UHDR_SDR_IMG) == handle->m_raw_images.end()) {
        status.error_code = UHDR_CODEC_UNSUPPORTED_FEATURE;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "heif/avif encoding is supported only with raw intents");
      } else if (handle->m_raw_images.find(UHDR_SDR_IMG) != handle->m_raw_images.end()) {
        auto& sdr_raw_entry = handle->m_raw_images.find(UHDR_SDR_IMG)->second;
        if (handle->m_compressed_images.find(UHDR_SDR_IMG) == handle->m_compressed_images.end()) {
          // api - 1
          status = avifultrahdr.encodeAvifUltraHdrToOwnedBuffer(
              hdr_raw_entry.get(), sdr_raw_entry.get(), &output,
              handle->m_quality.find(UHDR_BASE_IMG)->second,
              handle->m_exif.size() > 0 ? &exif : nullptr);
        } else {
          status.error_code = UHDR_CODEC_UNSUPPORTED_FEATURE;
          status.has_detail = 1;
          snprintf(status.detail, sizeof status.detail,
                   "heif/avif encoding is supported only with raw intents");
        }
      }
      if (status.error_code == UHDR_CODEC_OK) {
        commitOwnedOutputBuffer(output);
      }
    } else {
      status.error_code = UHDR_CODEC_INVALID_OPERATION;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail,
               "resources required for uhdr_encode() operation are not present");
    }
  }
  else if (handle->m_output_format == UHDR_CODEC_HEIF) {
    ultrahdr::HeifUltraHdr heifultrahdr(
        nullptr, handle->m_gainmap_scale_factor, handle->m_quality.find(UHDR_GAIN_MAP_IMG)->second,
        handle->m_use_multi_channel_gainmap, handle->m_gamma, handle->m_enc_preset,
        handle->m_min_content_boost, handle->m_max_content_boost,
        handle->m_target_disp_max_brightness);
    if (handle->m_compressed_images.find(UHDR_BASE_IMG) != handle->m_compressed_images.end() &&
        handle->m_compressed_images.find(UHDR_GAIN_MAP_IMG) != handle->m_compressed_images.end()) {
      status.error_code = UHDR_CODEC_UNSUPPORTED_FEATURE;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail,
               "heif/avif encoding is supported only with raw intents");
    } else if (handle->m_raw_images.find(UHDR_HDR_IMG) != handle->m_raw_images.end()) {
      auto& hdr_raw_entry = handle->m_raw_images.find(UHDR_HDR_IMG)->second;

      ultrahdr::uhdr_owned_buffer_t output;

      if (handle->m_compressed_images.find(UHDR_SDR_IMG) == handle->m_compressed_images.end() &&
          handle->m_raw_images.find(UHDR_SDR_IMG) == handle->m_raw_images.end()) {
        // api - 0
        status = heifultrahdr.encodeHeicUltraHdrToOwnedBuffer(
            hdr_raw_entry.get(), &output, handle->m_quality.find(UHDR_BASE_IMG)->second,
            handle->m_exif.size() > 0 ? &exif : nullptr);
      } else if (handle->m_compressed_images.find(UHDR_SDR_IMG) !=
                     handle->m_compressed_images.end() &&
                 handle->m_raw_images.find(UHDR_SDR_IMG) == handle->m_raw_images.end()) {
        status.error_code = UHDR_CODEC_UNSUPPORTED_FEATURE;
        status.has_detail = 1;
        snprintf(status.detail, sizeof status.detail,
                 "heif/avif encoding is supported only with raw intents");
      } else if (handle->m_raw_images.find(UHDR_SDR_IMG) != handle->m_raw_images.end()) {
        auto& sdr_raw_entry = handle->m_raw_images.find(UHDR_SDR_IMG)->second;
        if (handle->m_compressed_images.find(UHDR_SDR_IMG) == handle->m_compressed_images.end()) {
          // api - 1
          status = heifultrahdr.encodeHeicUltraHdrToOwnedBuffer(
              hdr_raw_entry.get(), sdr_raw_entry.get(), &output,
              handle->m_quality.find(UHDR_BASE_IMG)->second,
              handle->m_exif.size() > 0 ? &exif : nullptr);
        } else {
          status.error_code = UHDR_CODEC_UNSUPPORTED_FEATURE;
          status.has_detail = 1;
          snprintf(status.detail, sizeof status.detail,
                   "heif/avif encoding is supported only with raw intents");
        }
      }
      if (status.error_code == UHDR_CODEC_OK) {
        commitOwnedOutputBuffer(output);
      }
    } else {
      status.error_code = UHDR_CODEC_INVALID_OPERATION;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail,
               "resources required for uhdr_encode() operation are not present");
    }
  }
#endif

  return status;
}

uhdr_compressed_image_t* uhdr_get_encoded_stream(uhdr_codec_private_t* enc) {
  if (dynamic_cast<uhdr_encoder_private*>(enc) == nullptr) {
    return nullptr;
  }

  uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);
  if (!handle->m_sailed || handle->m_encode_call_status.error_code != UHDR_CODEC_OK) {
    return nullptr;
  }

  return handle->m_compressed_output_buffer.get();
}

void uhdr_reset_encoder(uhdr_codec_private_t* enc) {
  if (dynamic_cast<uhdr_encoder_private*>(enc) != nullptr) {
    uhdr_encoder_private* handle = dynamic_cast<uhdr_encoder_private*>(enc);

    // clear entries and restore defaults
    for (auto it : handle->m_effects) delete it;
    handle->m_effects.clear();
#ifdef UHDR_ENABLE_GLES
    handle->m_uhdr_gl_ctxt.reset_opengl_ctxt();
    handle->m_enable_gles = false;
#endif
    handle->m_sailed = false;
    handle->m_raw_images.clear();
    handle->m_compressed_images.clear();
    handle->m_quality.clear();
    handle->m_quality.emplace(UHDR_HDR_IMG, ultrahdr::kBaseCompressQualityDefault);
    handle->m_quality.emplace(UHDR_SDR_IMG, ultrahdr::kBaseCompressQualityDefault);
    handle->m_quality.emplace(UHDR_BASE_IMG, ultrahdr::kBaseCompressQualityDefault);
    handle->m_quality.emplace(UHDR_GAIN_MAP_IMG, ultrahdr::kMapCompressQualityDefault);
    handle->m_exif.clear();
    handle->m_output_format = UHDR_CODEC_JPG;
    handle->m_gainmap_scale_factor = ultrahdr::kMapDimensionScaleFactorDefault;
    handle->m_use_multi_channel_gainmap = ultrahdr::kUseMultiChannelGainMapDefault;
    handle->m_gamma = ultrahdr::kGainMapGammaDefault;
    handle->m_enc_preset = ultrahdr::kEncSpeedPresetDefault;
    handle->m_min_content_boost = FLT_MIN;
    handle->m_max_content_boost = FLT_MAX;
    handle->m_target_disp_max_brightness = -1.0f;
    handle->m_external_output_data = nullptr;
    handle->m_external_output_capacity = 0;

    handle->m_compressed_output_buffer.reset();
    handle->m_encode_call_status = g_no_error;
  }
}

int is_uhdr_image(void* data, int size) {
  if (data == nullptr || size < 4) return 0;

#define RET_IF_ERR(x)                         \
  {                                           \
    uhdr_error_info_t status = (x);           \
    if (status.error_code != UHDR_CODEC_OK) { \
      uhdr_release_decoder(obj);              \
      return 0;                               \
    }                                         \
  }

  uhdr_codec_private_t* obj = uhdr_create_decoder();
  uhdr_compressed_image_t uhdr_image;
  uhdr_image.data = data;
  uhdr_image.data_sz = size;
  uhdr_image.capacity = size;
  uhdr_image.cg = UHDR_CG_UNSPECIFIED;
  uhdr_image.ct = UHDR_CT_UNSPECIFIED;
  uhdr_image.range = UHDR_CR_UNSPECIFIED;

  RET_IF_ERR(uhdr_dec_set_image(obj, &uhdr_image));
  RET_IF_ERR(uhdr_dec_probe(obj));
#undef RET_IF_ERR

  uhdr_release_decoder(obj);

  return 1;
}

UHDR_EXTERN int uhdr_is_supported_gainmap_image(const void* data, size_t size) {
  return inspect_gainmap_image_for_c_api(data, size);
}

uhdr_codec_private_t* uhdr_create_decoder(void) {
  uhdr_decoder_private* handle = new uhdr_decoder_private();

  if (handle != nullptr) {
    uhdr_reset_decoder(handle);
  }
  return handle;
}

void uhdr_release_decoder(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) != nullptr) {
    uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
    delete handle;
  }
}

uhdr_error_info_t uhdr_dec_set_image(uhdr_codec_private_t* dec, uhdr_compressed_image_t* img) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
  } else if (img == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for compressed image handle");
  } else if (img->data == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "received nullptr for compressed img->data field");
  } else if (img->capacity < img->data_sz) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "img->capacity %zd is less than img->data_sz %zd",
             img->capacity, img->data_sz);
  }
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (handle->m_probed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_decode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_uhdr_compressed_img = std::make_unique<ultrahdr::uhdr_compressed_image_ext_t>(
      img->cg, img->ct, img->range, img->data_sz);
  memcpy(handle->m_uhdr_compressed_img->data, img->data, img->data_sz);
  handle->m_uhdr_compressed_img->data_sz = img->data_sz;

  return status;
}

uhdr_error_info_t uhdr_dec_set_out_img_format(uhdr_codec_private_t* dec, uhdr_img_fmt_t fmt) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
  } else if (fmt != UHDR_IMG_FMT_32bppRGBA8888 && fmt != UHDR_IMG_FMT_64bppRGBAHalfFloat &&
             fmt != UHDR_IMG_FMT_32bppRGBA1010102) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "invalid output format %d, expects one of {UHDR_IMG_FMT_32bppRGBA8888,  "
             "UHDR_IMG_FMT_64bppRGBAHalfFloat, UHDR_IMG_FMT_32bppRGBA1010102}",
             fmt);
  }
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (handle->m_probed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_decode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_output_fmt = fmt;

  return status;
}

uhdr_error_info_t uhdr_dec_set_out_color_transfer(uhdr_codec_private_t* dec,
                                                  uhdr_color_transfer_t ct) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
  } else if (ct != UHDR_CT_HLG && ct != UHDR_CT_PQ && ct != UHDR_CT_LINEAR && ct != UHDR_CT_SRGB) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "invalid output color transfer %d, expects one of {UHDR_CT_HLG, UHDR_CT_PQ, "
             "UHDR_CT_LINEAR, UHDR_CT_SRGB}",
             ct);
  }
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (handle->m_probed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_decode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_output_ct = ct;

  return status;
}

uhdr_error_info_t uhdr_dec_set_out_max_display_boost(uhdr_codec_private_t* dec,
                                                     float display_boost) {
  uhdr_error_info_t status = g_no_error;

  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
  } else if (!std::isfinite(display_boost) || display_boost < 1.0f) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "invalid display boost %f, expects to be >= 1.0f}", display_boost);
  }
  if (status.error_code != UHDR_CODEC_OK) return status;

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (handle->m_probed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "An earlier call to uhdr_decode() has switched the context from configurable state to "
             "end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  handle->m_output_max_disp_boost = display_boost;

  return status;
}

uhdr_error_info_t uhdr_dec_probe(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  uhdr_error_info_t& status = handle->m_probe_call_status;

  if (!handle->m_probed) {
    handle->m_probed = true;

    if (handle->m_uhdr_compressed_img.get() == nullptr) {
      status.error_code = UHDR_CODEC_INVALID_OPERATION;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail, "did not receive any image for decoding");
      return status;
    }

#ifdef UHDR_ENABLE_HEIF
    enum heif_filetype_result filetype = heif_check_filetype(
        static_cast<const uint8_t*>(handle->m_uhdr_compressed_img->data),
        handle->m_uhdr_compressed_img->data_sz);
    if (filetype == heif_filetype_yes_supported || filetype == heif_filetype_maybe) {
      struct heif_context* ctx = heif_context_alloc();
      if (ctx) {
        heif_error err = heif_context_read_from_memory_without_copy(
            ctx, static_cast<const uint8_t*>(handle->m_uhdr_compressed_img->data),
            handle->m_uhdr_compressed_img->data_sz, nullptr);
        if (err.code == heif_error_Ok) {
          struct heif_image_handle* base_handle = nullptr;
          err = heif_context_get_primary_image_handle(ctx, &base_handle);
          if (err.code == heif_error_Ok && base_handle != nullptr) {
            handle->m_img_wd = heif_image_handle_get_width(base_handle);
            handle->m_img_ht = heif_image_handle_get_height(base_handle);
            if (!is_supported_heif_dimensions(base_handle)) {
              status.error_code = UHDR_CODEC_ERROR;
              status.has_detail = 1;
              snprintf(status.detail, sizeof status.detail,
                       "unsupported primary image dimensions %dx%d", handle->m_img_wd,
                       handle->m_img_ht);
            }

            struct heif_image_handle* gainmap_handle = nullptr;
            if (status.error_code == UHDR_CODEC_OK) {
              err = heif_image_handle_get_gain_map_image_handle(base_handle, &gainmap_handle);
            }
            if (err.code == heif_error_Ok && gainmap_handle != nullptr) {
              handle->m_gainmap_wd = heif_image_handle_get_width(gainmap_handle);
              handle->m_gainmap_ht = heif_image_handle_get_height(gainmap_handle);
              heif_colorspace gm_colorspace = heif_colorspace_undefined;
              heif_chroma gm_chroma = heif_chroma_undefined;
              const heif_error cs_err = heif_image_handle_get_preferred_decoding_colorspace(
                  gainmap_handle, &gm_colorspace, &gm_chroma);
              handle->m_gainmap_num_comp =
                  (cs_err.code == heif_error_Ok && gm_colorspace == heif_colorspace_monochrome)
                      ? 1
                      : 3;

              size_t meta_len = heif_image_handle_get_gain_map_metadata_size(base_handle);
              if (!is_supported_heif_dimensions(gainmap_handle)) {
                status.error_code = UHDR_CODEC_ERROR;
                status.has_detail = 1;
                snprintf(status.detail, sizeof status.detail,
                         "unsupported gain map image dimensions %dx%d", handle->m_gainmap_wd,
                         handle->m_gainmap_ht);
              } else if (meta_len > 0) {
                std::vector<uint8_t> meta(meta_len);
                err = heif_image_handle_get_gain_map_metadata(base_handle, meta.data());
                if (err.code != heif_error_Ok) {
                  status.error_code = UHDR_CODEC_ERROR;
                  status.has_detail = 1;
                  snprintf(status.detail, sizeof status.detail, "%s", err.message);
                } else {
                  ultrahdr::uhdr_gainmap_metadata_frac frac;
                  status = ultrahdr::uhdr_gainmap_metadata_frac::decodeGainmapMetadata(meta, &frac);
                  ultrahdr::uhdr_gainmap_metadata_ext_t metadata;
                  if (status.error_code == UHDR_CODEC_OK) {
                    status = ultrahdr::uhdr_gainmap_metadata_frac::gainmapMetadataFractionToFloat(
                        &frac, &metadata);
                  }
                  if (status.error_code == UHDR_CODEC_OK) {
                    std::copy(metadata.max_content_boost, metadata.max_content_boost + 3,
                              handle->m_metadata.max_content_boost);
                    std::copy(metadata.min_content_boost, metadata.min_content_boost + 3,
                              handle->m_metadata.min_content_boost);
                    std::copy(metadata.gamma, metadata.gamma + 3, handle->m_metadata.gamma);
                    std::copy(metadata.offset_sdr, metadata.offset_sdr + 3,
                              handle->m_metadata.offset_sdr);
                    std::copy(metadata.offset_hdr, metadata.offset_hdr + 3,
                              handle->m_metadata.offset_hdr);
                    handle->m_metadata.hdr_capacity_min = metadata.hdr_capacity_min;
                    handle->m_metadata.hdr_capacity_max = metadata.hdr_capacity_max;
                    handle->m_metadata.use_base_cg = metadata.use_base_cg;
                  }
                }
              } else {
                status.error_code = UHDR_CODEC_INVALID_PARAM;
                status.has_detail = 1;
                snprintf(status.detail, sizeof status.detail, "gain map metadata is empty");
              }
              heif_image_handle_release(gainmap_handle);
            } else if (status.error_code == UHDR_CODEC_OK) {
              if (gainmap_handle != nullptr) {
                heif_image_handle_release(gainmap_handle);
              }
              status.error_code = UHDR_CODEC_ERROR;
              status.has_detail = 1;
              snprintf(status.detail, sizeof status.detail, "%s",
                       (err.code != heif_error_Ok && err.message != nullptr &&
                        err.message[0] != '\0')
                           ? err.message
                           : "failed to retrieve gain map image handle");
            }
            heif_image_handle_release(base_handle);
            heif_context_free(ctx);
            return status;
          }
        }
        heif_context_free(ctx);
      }
    }
#endif

    ultrahdr::jpeg_info_struct primary_image;
    ultrahdr::jpeg_info_struct gainmap_image;
    ultrahdr::jpegr_info_struct jpegr_info;
    jpegr_info.primaryImgInfo = &primary_image;
    jpegr_info.gainmapImgInfo = &gainmap_image;

    ultrahdr::JpegR jpegr;
    status = jpegr.getJPEGRInfo(handle->m_uhdr_compressed_img.get(), &jpegr_info);
    if (status.error_code != UHDR_CODEC_OK) return status;

    ultrahdr::uhdr_gainmap_metadata_ext_t metadata;
    status = jpegr.parseGainMapMetadata(gainmap_image.isoData.data(), gainmap_image.isoData.size(),
                                        gainmap_image.xmpData.data(), gainmap_image.xmpData.size(),
                                        primary_image.exifData.data(),
                                        primary_image.exifData.size(), &metadata);
    if (status.error_code != UHDR_CODEC_OK) return status;
    std::copy(metadata.max_content_boost, metadata.max_content_boost + 3,
              handle->m_metadata.max_content_boost);
    std::copy(metadata.min_content_boost, metadata.min_content_boost + 3,
              handle->m_metadata.min_content_boost);
    std::copy(metadata.gamma, metadata.gamma + 3, handle->m_metadata.gamma);
    std::copy(metadata.offset_sdr, metadata.offset_sdr + 3, handle->m_metadata.offset_sdr);
    std::copy(metadata.offset_hdr, metadata.offset_hdr + 3, handle->m_metadata.offset_hdr);
    handle->m_metadata.hdr_capacity_min = metadata.hdr_capacity_min;
    handle->m_metadata.hdr_capacity_max = metadata.hdr_capacity_max;
    handle->m_metadata.use_base_cg = metadata.use_base_cg;

    handle->m_img_wd = primary_image.width;
    handle->m_img_ht = primary_image.height;
    handle->m_gainmap_wd = gainmap_image.width;
    handle->m_gainmap_ht = gainmap_image.height;
    handle->m_gainmap_num_comp = gainmap_image.numComponents;
    handle->m_exif = std::move(primary_image.exifData);
    handle->m_exif_block.data = handle->m_exif.data();
    handle->m_exif_block.data_sz = handle->m_exif_block.capacity = handle->m_exif.size();
    handle->m_icc = std::move(primary_image.iccData);
    handle->m_icc_block.data = handle->m_icc.data();
    handle->m_icc_block.data_sz = handle->m_icc_block.capacity = handle->m_icc.size();
    handle->m_base_img = std::move(primary_image.imgData);
    handle->m_base_img_block.data = handle->m_base_img.data();
    handle->m_base_img_block.data_sz = handle->m_base_img_block.capacity =
        handle->m_base_img.size();
    handle->m_gainmap_img = std::move(gainmap_image.imgData);
    handle->m_gainmap_img_block.data = handle->m_gainmap_img.data();
    handle->m_gainmap_img_block.data_sz = handle->m_gainmap_img_block.capacity =
        handle->m_gainmap_img.size();
  }

  return status;
}

int uhdr_dec_get_image_width(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return -1;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_probed || handle->m_probe_call_status.error_code != UHDR_CODEC_OK) {
    return -1;
  }

  return handle->m_img_wd;
}

int uhdr_dec_get_image_height(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return -1;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_probed || handle->m_probe_call_status.error_code != UHDR_CODEC_OK) {
    return -1;
  }

  return handle->m_img_ht;
}

int uhdr_dec_get_gainmap_width(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return -1;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_probed || handle->m_probe_call_status.error_code != UHDR_CODEC_OK) {
    return -1;
  }

  return handle->m_gainmap_wd;
}

int uhdr_dec_get_gainmap_height(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return -1;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_probed || handle->m_probe_call_status.error_code != UHDR_CODEC_OK) {
    return -1;
  }

  return handle->m_gainmap_ht;
}

uhdr_mem_block_t* uhdr_dec_get_exif(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return nullptr;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_probed || handle->m_probe_call_status.error_code != UHDR_CODEC_OK) {
    return nullptr;
  }

  return &handle->m_exif_block;
}

uhdr_mem_block_t* uhdr_dec_get_icc(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return nullptr;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_probed || handle->m_probe_call_status.error_code != UHDR_CODEC_OK) {
    return nullptr;
  }

  return &handle->m_icc_block;
}

uhdr_mem_block_t* uhdr_dec_get_base_image(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return nullptr;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_probed || handle->m_probe_call_status.error_code != UHDR_CODEC_OK ||
      handle->m_base_img_block.data == nullptr || handle->m_base_img_block.data_sz == 0) {
    return nullptr;
  }

  return &handle->m_base_img_block;
}

uhdr_mem_block_t* uhdr_dec_get_gainmap_image(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return nullptr;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_probed || handle->m_probe_call_status.error_code != UHDR_CODEC_OK ||
      handle->m_gainmap_img_block.data == nullptr || handle->m_gainmap_img_block.data_sz == 0) {
    return nullptr;
  }

  return &handle->m_gainmap_img_block;
}

uhdr_gainmap_metadata_t* uhdr_dec_get_gainmap_metadata(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return nullptr;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_probed || handle->m_probe_call_status.error_code != UHDR_CODEC_OK) {
    return nullptr;
  }

  return &handle->m_metadata;
}

uhdr_error_info_t uhdr_decode(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);

  if (handle->m_sailed) {
    return handle->m_decode_call_status;
  }

  uhdr_error_info_t& status = handle->m_decode_call_status;
  status = uhdr_dec_probe(dec);
  if (status.error_code != UHDR_CODEC_OK) return status;

  handle->m_sailed = true;

  if ((handle->m_output_fmt == UHDR_IMG_FMT_32bppRGBA1010102 &&
       (handle->m_output_ct != UHDR_CT_HLG && handle->m_output_ct != UHDR_CT_PQ)) ||
      (handle->m_output_fmt == UHDR_IMG_FMT_64bppRGBAHalfFloat &&
       handle->m_output_ct != UHDR_CT_LINEAR) ||
      (handle->m_output_fmt == UHDR_IMG_FMT_32bppRGBA8888 && handle->m_output_ct != UHDR_CT_SRGB)) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "unsupported output pixel format and output color transfer pair");
    return status;
  }

  handle->m_decoded_img_buffer = std::make_unique<ultrahdr::uhdr_raw_image_ext_t>(
      handle->m_output_fmt, UHDR_CG_UNSPECIFIED, handle->m_output_ct, UHDR_CR_UNSPECIFIED,
      handle->m_img_wd, handle->m_img_ht, 1);

  handle->m_gainmap_img_buffer = std::make_unique<ultrahdr::uhdr_raw_image_ext_t>(
      handle->m_gainmap_num_comp == 1 ? UHDR_IMG_FMT_8bppYCbCr400 : UHDR_IMG_FMT_32bppRGBA8888,
      UHDR_CG_UNSPECIFIED, UHDR_CT_UNSPECIFIED, UHDR_CR_UNSPECIFIED, handle->m_gainmap_wd,
      handle->m_gainmap_ht, 1);

#ifdef UHDR_ENABLE_HEIF
  enum heif_filetype_result filetype = heif_check_filetype(
      static_cast<const uint8_t*>(handle->m_uhdr_compressed_img->data),
      handle->m_uhdr_compressed_img->data_sz);
  if (filetype == heif_filetype_yes_supported || filetype == heif_filetype_maybe) {
    ultrahdr::HeifUltraHdr heifApp;
    status = heifApp.decodeHeicUltraHdr(
        handle->m_uhdr_compressed_img.get(), handle->m_decoded_img_buffer.get(),
        handle->m_output_max_disp_boost, handle->m_output_ct, handle->m_output_fmt,
        handle->m_gainmap_img_buffer.get(), nullptr);
    if (status.error_code == UHDR_CODEC_OK && dec->m_effects.size() != 0) {
      status = ultrahdr::apply_effects(handle);
    }
    return status;
  }
#endif

#ifdef UHDR_ENABLE_GLES
  ultrahdr::uhdr_opengl_ctxt_t* uhdrGLESCtxt = nullptr;
  if (handle->m_enable_gles &&
      (handle->m_output_ct != UHDR_CT_SRGB || handle->m_effects.size() > 0)) {
    handle->m_uhdr_gl_ctxt.init_opengl_ctxt();
    status = handle->m_uhdr_gl_ctxt.mErrorStatus;
    if (status.error_code != UHDR_CODEC_OK) return status;
    uhdrGLESCtxt = &handle->m_uhdr_gl_ctxt;
  }
  ultrahdr::JpegR jpegr(uhdrGLESCtxt);
#else
  ultrahdr::JpegR jpegr;
#endif

  status =
      jpegr.decodeJPEGR(handle->m_uhdr_compressed_img.get(), handle->m_decoded_img_buffer.get(),
                        handle->m_output_max_disp_boost, handle->m_output_ct, handle->m_output_fmt,
                        handle->m_gainmap_img_buffer.get(), nullptr);

  if (status.error_code == UHDR_CODEC_OK && dec->m_effects.size() != 0) {
    status = ultrahdr::apply_effects(handle);
  }

#ifdef UHDR_ENABLE_GLES
  if (handle->m_enable_gles) {
    if (handle->m_uhdr_gl_ctxt.mDecodedImgTexture != 0) {
      handle->m_uhdr_gl_ctxt.read_texture(
          &handle->m_uhdr_gl_ctxt.mDecodedImgTexture, handle->m_decoded_img_buffer->fmt,
          handle->m_decoded_img_buffer->w, handle->m_decoded_img_buffer->h,
          handle->m_decoded_img_buffer->planes[0]);
    }
    if (handle->m_uhdr_gl_ctxt.mGainmapImgTexture != 0 && dec->m_effects.size() != 0) {
      handle->m_uhdr_gl_ctxt.read_texture(
          &handle->m_uhdr_gl_ctxt.mGainmapImgTexture, handle->m_gainmap_img_buffer->fmt,
          handle->m_gainmap_img_buffer->w, handle->m_gainmap_img_buffer->h,
          handle->m_gainmap_img_buffer->planes[0]);
    }
  }
#endif
  return status;
}

uhdr_raw_image_t* uhdr_get_decoded_image(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return nullptr;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_sailed || handle->m_decode_call_status.error_code != UHDR_CODEC_OK) {
    return nullptr;
  }

  return handle->m_decoded_img_buffer.get();
}

uhdr_raw_image_t* uhdr_get_decoded_gainmap_image(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) == nullptr) {
    return nullptr;
  }

  uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);
  if (!handle->m_sailed || handle->m_decode_call_status.error_code != UHDR_CODEC_OK) {
    return nullptr;
  }

  return handle->m_gainmap_img_buffer.get();
}

void uhdr_reset_decoder(uhdr_codec_private_t* dec) {
  if (dynamic_cast<uhdr_decoder_private*>(dec) != nullptr) {
    uhdr_decoder_private* handle = dynamic_cast<uhdr_decoder_private*>(dec);

    // clear entries and restore defaults
    for (auto it : handle->m_effects) delete it;
    handle->m_effects.clear();
#ifdef UHDR_ENABLE_GLES
    handle->m_uhdr_gl_ctxt.reset_opengl_ctxt();
    handle->m_enable_gles = false;
#endif
    handle->m_sailed = false;
    handle->m_uhdr_compressed_img.reset();
    handle->m_output_fmt = UHDR_IMG_FMT_64bppRGBAHalfFloat;
    handle->m_output_ct = UHDR_CT_LINEAR;
    handle->m_output_max_disp_boost = FLT_MAX;

    // ready to be configured
    handle->m_probed = false;
    handle->m_decoded_img_buffer.reset();
    handle->m_gainmap_img_buffer.reset();
    handle->m_img_wd = 0;
    handle->m_img_ht = 0;
    handle->m_gainmap_wd = 0;
    handle->m_gainmap_ht = 0;
    handle->m_gainmap_num_comp = 0;
    handle->m_exif.clear();
    memset(&handle->m_exif_block, 0, sizeof handle->m_exif_block);
    handle->m_icc.clear();
    memset(&handle->m_icc_block, 0, sizeof handle->m_icc_block);
    handle->m_base_img.clear();
    memset(&handle->m_base_img_block, 0, sizeof handle->m_base_img_block);
    handle->m_gainmap_img.clear();
    memset(&handle->m_gainmap_img_block, 0, sizeof handle->m_gainmap_img_block);
    memset(&handle->m_metadata, 0, sizeof handle->m_metadata);
    handle->m_probe_call_status = g_no_error;
    handle->m_decode_call_status = g_no_error;
  }
}

uhdr_error_info_t uhdr_enable_gpu_acceleration(uhdr_codec_private_t* codec,
                                               [[maybe_unused]] int enable) {
  uhdr_error_info_t status = g_no_error;

  if (codec == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  if (codec->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(
        status.detail, sizeof status.detail,
        "An earlier call to uhdr_encode()/uhdr_decode() has switched the context from configurable "
        "state to end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

#ifdef UHDR_ENABLE_GLES
  codec->m_enable_gles = enable;
#endif

  return status;
}

uhdr_error_info_t uhdr_add_effect_mirror(uhdr_codec_private_t* codec,
                                         uhdr_mirror_direction_t direction) {
  uhdr_error_info_t status = g_no_error;

  if (codec == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  if (direction != UHDR_MIRROR_HORIZONTAL && direction != UHDR_MIRROR_VERTICAL) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(
        status.detail, sizeof status.detail,
        "unsupported direction, expects one of {UHDR_MIRROR_HORIZONTAL, UHDR_MIRROR_VERTICAL}");
    return status;
  }

  if (codec->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(
        status.detail, sizeof status.detail,
        "An earlier call to uhdr_encode()/uhdr_decode() has switched the context from configurable "
        "state to end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  codec->m_effects.push_back(new ultrahdr::uhdr_mirror_effect_t(direction));

  return status;
}

uhdr_error_info_t uhdr_add_effect_rotate(uhdr_codec_private_t* codec, int degrees) {
  uhdr_error_info_t status = g_no_error;

  if (codec == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  if (degrees != 90 && degrees != 180 && degrees != 270) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "unsupported degrees, expects one of {90, 180, 270}");
    return status;
  }

  if (codec->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(
        status.detail, sizeof status.detail,
        "An earlier call to uhdr_encode()/uhdr_decode() has switched the context from configurable "
        "state to end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  codec->m_effects.push_back(new ultrahdr::uhdr_rotate_effect_t(degrees));

  return status;
}

uhdr_error_info_t uhdr_add_effect_crop(uhdr_codec_private_t* codec, int left, int right, int top,
                                       int bottom) {
  uhdr_error_info_t status = g_no_error;

  if (codec == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  if (codec->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(
        status.detail, sizeof status.detail,
        "An earlier call to uhdr_encode()/uhdr_decode() has switched the context from configurable "
        "state to end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  codec->m_effects.push_back(new ultrahdr::uhdr_crop_effect_t(left, right, top, bottom));

  return status;
}

uhdr_error_info_t uhdr_add_effect_resize(uhdr_codec_private_t* codec, int width, int height) {
  uhdr_error_info_t status = g_no_error;

  if (codec == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "received nullptr for uhdr codec instance");
    return status;
  }

  if (codec->m_sailed) {
    status.error_code = UHDR_CODEC_INVALID_OPERATION;
    status.has_detail = 1;
    snprintf(
        status.detail, sizeof status.detail,
        "An earlier call to uhdr_encode()/uhdr_decode() has switched the context from configurable "
        "state to end state. The context is no longer configurable. To reuse, call reset()");
    return status;
  }

  codec->m_effects.push_back(new ultrahdr::uhdr_resize_effect_t(width, height));

  return status;
}
