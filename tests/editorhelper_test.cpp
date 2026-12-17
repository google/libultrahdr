/*
 * Copyright 2024 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
 * https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
 * <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
 * option. This file may not be copied, modified, or distributed
 * except according to those terms.
 */

#include <gtest/gtest.h>

#include <fstream>
#include <iostream>
#include <limits>
#include <vector>

#include "ultrahdr/editorhelper.h"

// #define DUMP_OUTPUT

#ifdef __ANDROID__
#define INPUT_IMAGE "/data/local/tmp/raw_p010_image.p010"
#else
#define INPUT_IMAGE "raw_p010_image.p010"
#endif

#define OUTPUT_P010_IMAGE "output.p010"
#define OUTPUT_YUV_IMAGE "output.yuv"
#define OUTPUT_RGBA_IMAGE "output.rgb"

#ifdef DUMP_OUTPUT
static bool writeFile(std::string prefixName, uhdr_raw_image_t* img) {
  char filename[50];

  if (img->fmt == UHDR_IMG_FMT_24bppYCbCrP010) {
    snprintf(filename, sizeof filename, "%s_%d_%s", prefixName.c_str(), img->fmt,
             OUTPUT_P010_IMAGE);
  } else if (img->fmt == UHDR_IMG_FMT_12bppYCbCr420 || img->fmt == UHDR_IMG_FMT_8bppYCbCr400) {
    snprintf(filename, sizeof filename, "%s_%d_%s", prefixName.c_str(), img->fmt, OUTPUT_YUV_IMAGE);
  } else if (img->fmt == UHDR_IMG_FMT_32bppRGBA1010102 || img->fmt == UHDR_IMG_FMT_32bppRGBA8888 ||
             img->fmt == UHDR_IMG_FMT_64bppRGBAHalfFloat) {
    snprintf(filename, sizeof filename, "%s_%d_%s", prefixName.c_str(), img->fmt,
             OUTPUT_RGBA_IMAGE);
  } else {
    return false;
  }

  std::ofstream ofd(filename, std::ios::binary);
  if (ofd.is_open()) {
    int bpp = 1;

    if (img->fmt == UHDR_IMG_FMT_24bppYCbCrP010) {
      bpp = 2;
    } else if (img->fmt == UHDR_IMG_FMT_32bppRGBA8888 ||
               img->fmt == UHDR_IMG_FMT_32bppRGBA1010102) {
      bpp = 4;
    } else if (img->fmt == UHDR_IMG_FMT_64bppRGBAHalfFloat) {
      bpp = 8;
    }

    const char* data = static_cast<char*>(img->planes[UHDR_PLANE_Y]);
    size_t stride = img->stride[UHDR_PLANE_Y] * bpp;
    size_t length = img->w * bpp;
    for (unsigned i = 0; i < img->h; i++, data += stride) {
      ofd.write(data, length);
    }

    if (img->fmt == UHDR_IMG_FMT_24bppYCbCrP010) {
      data = static_cast<char*>(img->planes[UHDR_PLANE_UV]);
      stride = img->stride[UHDR_PLANE_UV] * bpp;
      length = img->w * bpp;
      for (unsigned i = 0; i < img->h / 2; i++, data += stride) {
        ofd.write(data, length);
      }
    } else if (img->fmt == UHDR_IMG_FMT_12bppYCbCr420) {
      data = static_cast<char*>(img->planes[UHDR_PLANE_U]);
      stride = img->stride[UHDR_PLANE_U] * bpp;
      length = (img->w / 2) * bpp;
      for (unsigned i = 0; i < img->h / 2; i++, data += stride) {
        ofd.write(data, length);
      }
      data = static_cast<char*>(img->planes[UHDR_PLANE_V]);
      stride = img->stride[UHDR_PLANE_V] * bpp;
      length = (img->w / 2) * bpp;
      for (unsigned i = 0; i < img->h / 2; i++, data += stride) {
        ofd.write(data, length);
      }
    }
    return true;
  }
  std::cerr << "unable to write to file : " << filename << std::endl;
  return false;
}
#endif

namespace ultrahdr {

static bool loadFile(const char* filename, uhdr_raw_image_t* handle) {
  std::vector<std::string> candidates = {
      filename,
      std::string("tests/data/") + filename,
      std::string("./data/") + filename,
      std::string("data/") + filename,
      std::string("../tests/data/") + filename,
      std::string("third_party/libultrahdr/tests/data/") + filename,
  };
  for (const auto& path : candidates) {
    std::ifstream ifd(path, std::ios::binary);
    if (ifd.good()) {
      if (handle->fmt == UHDR_IMG_FMT_24bppYCbCrP010) {
        const int bpp = 2;
        ifd.read(static_cast<char*>(handle->planes[UHDR_PLANE_Y]), handle->w * handle->h * bpp);
        ifd.read(static_cast<char*>(handle->planes[UHDR_PLANE_UV]),
                 (handle->w / 2) * (handle->h / 2) * bpp * 2);
        return true;
      } else if (handle->fmt == UHDR_IMG_FMT_12bppYCbCr420) {
        ifd.read(static_cast<char*>(handle->planes[UHDR_PLANE_Y]), handle->w * handle->h);
        ifd.read(static_cast<char*>(handle->planes[UHDR_PLANE_U]), (handle->w / 2) * (handle->h / 2));
        ifd.read(static_cast<char*>(handle->planes[UHDR_PLANE_V]), (handle->w / 2) * (handle->h / 2));
        return true;
      } else if (handle->fmt == UHDR_IMG_FMT_32bppRGBA8888 ||
                 handle->fmt == UHDR_IMG_FMT_64bppRGBAHalfFloat ||
                 handle->fmt == UHDR_IMG_FMT_32bppRGBA1010102) {
        int bpp = handle->fmt == UHDR_IMG_FMT_64bppRGBAHalfFloat ? 8 : 4;
        ifd.read(static_cast<char*>(handle->planes[UHDR_PLANE_PACKED]), handle->w * handle->h * bpp);
        return true;
      } else if (handle->fmt == UHDR_IMG_FMT_8bppYCbCr400) {
        ifd.read(static_cast<char*>(handle->planes[UHDR_PLANE_Y]), handle->w * handle->h);
        return true;
      }
    }
  }
  std::cerr << "unable to open file : " << filename << std::endl;
  return false;
}

void initImageHandle(uhdr_raw_image_t* handle, int width, int height, uhdr_img_fmt_t format) {
  handle->fmt = format;
  handle->cg = UHDR_CG_DISPLAY_P3;
  handle->ct = UHDR_CT_SRGB;
  handle->range = UHDR_CR_UNSPECIFIED;
  handle->w = width;
  handle->h = height;
  if (handle->fmt == UHDR_IMG_FMT_24bppYCbCrP010) {
    handle->planes[UHDR_PLANE_Y] = malloc(width * height * 2);
    handle->planes[UHDR_PLANE_UV] = malloc((width / 2) * (height / 2) * 2 * 2);
    handle->planes[UHDR_PLANE_V] = nullptr;
    handle->stride[UHDR_PLANE_Y] = width;
    handle->stride[UHDR_PLANE_UV] = width;
    handle->stride[UHDR_PLANE_V] = 0;
  } else if (handle->fmt == UHDR_IMG_FMT_12bppYCbCr420) {
    handle->planes[UHDR_PLANE_Y] = malloc(width * height);
    handle->planes[UHDR_PLANE_U] = malloc((width / 2) * (height / 2));
    handle->planes[UHDR_PLANE_V] = malloc((width / 2) * (height / 2));
    handle->stride[UHDR_PLANE_Y] = width;
    handle->stride[UHDR_PLANE_U] = width / 2;
    handle->stride[UHDR_PLANE_V] = width / 2;
  } else if (handle->fmt == UHDR_IMG_FMT_32bppRGBA8888 ||
             handle->fmt == UHDR_IMG_FMT_64bppRGBAHalfFloat ||
             handle->fmt == UHDR_IMG_FMT_32bppRGBA1010102) {
    int bpp = handle->fmt == UHDR_IMG_FMT_64bppRGBAHalfFloat ? 8 : 4;
    handle->planes[UHDR_PLANE_PACKED] = malloc(width * height * bpp);
    handle->planes[UHDR_PLANE_U] = nullptr;
    handle->planes[UHDR_PLANE_V] = nullptr;
    handle->stride[UHDR_PLANE_PACKED] = width;
    handle->stride[UHDR_PLANE_U] = 0;
    handle->stride[UHDR_PLANE_V] = 0;
  } else if (handle->fmt == UHDR_IMG_FMT_8bppYCbCr400) {
    handle->planes[UHDR_PLANE_Y] = malloc(width * height);
    handle->planes[UHDR_PLANE_U] = nullptr;
    handle->planes[UHDR_PLANE_V] = nullptr;
    handle->stride[UHDR_PLANE_Y] = width;
    handle->stride[UHDR_PLANE_U] = 0;
    handle->stride[UHDR_PLANE_V] = 0;
  }
}

void compare_planes(void* ref_plane, void* test_plane, int ref_stride, int test_stride, int width,
                    int height, int bpp) {
  uint8_t* ref = (uint8_t*)ref_plane;
  uint8_t* test = (uint8_t*)test_plane;
  const size_t length = width * bpp;

  for (int i = 0; i < height; i++, ref += (ref_stride * bpp), test += (test_stride * bpp)) {
    ASSERT_EQ(0, memcmp(ref, test, length));
  }
}

void compareImg(uhdr_raw_image_t* ref, uhdr_raw_image_t* test) {
  ASSERT_EQ(ref->fmt, test->fmt);
  ASSERT_EQ(ref->cg, test->cg);
  ASSERT_EQ(ref->ct, test->ct);
  ASSERT_EQ(ref->range, test->range);
  ASSERT_EQ(ref->w, test->w);
  ASSERT_EQ(ref->h, test->h);
  int bpp = 1;
  if (ref->fmt == UHDR_IMG_FMT_24bppYCbCrP010) {
    bpp = 2;
    compare_planes(ref->planes[UHDR_PLANE_Y], test->planes[UHDR_PLANE_Y], ref->stride[UHDR_PLANE_Y],
                   test->stride[UHDR_PLANE_Y], ref->w, ref->h, bpp);
    compare_planes(ref->planes[UHDR_PLANE_UV], test->planes[UHDR_PLANE_UV],
                   ref->stride[UHDR_PLANE_UV], test->stride[UHDR_PLANE_UV], ref->w, ref->h / 2,
                   bpp);
  } else if (ref->fmt == UHDR_IMG_FMT_12bppYCbCr420) {
    compare_planes(ref->planes[UHDR_PLANE_Y], test->planes[UHDR_PLANE_Y], ref->stride[UHDR_PLANE_Y],
                   test->stride[UHDR_PLANE_Y], ref->w, ref->h, bpp);
    compare_planes(ref->planes[UHDR_PLANE_U], test->planes[UHDR_PLANE_U], ref->stride[UHDR_PLANE_U],
                   test->stride[UHDR_PLANE_U], ref->w / 2, ref->h / 2, bpp);
    compare_planes(ref->planes[UHDR_PLANE_V], test->planes[UHDR_PLANE_V], ref->stride[UHDR_PLANE_V],
                   test->stride[UHDR_PLANE_V], ref->w / 2, ref->h / 2, bpp);
  } else if (ref->fmt == UHDR_IMG_FMT_32bppRGBA8888 || ref->fmt == UHDR_IMG_FMT_32bppRGBA1010102 ||
             ref->fmt == UHDR_IMG_FMT_64bppRGBAHalfFloat) {
    bpp = ref->fmt == UHDR_IMG_FMT_64bppRGBAHalfFloat ? 8 : 4;
    compare_planes(ref->planes[UHDR_PLANE_PACKED], test->planes[UHDR_PLANE_PACKED],
                   ref->stride[UHDR_PLANE_PACKED], test->stride[UHDR_PLANE_PACKED], ref->w, ref->h,
                   bpp);
  } else if (ref->fmt == UHDR_IMG_FMT_8bppYCbCr400) {
    compare_planes(ref->planes[UHDR_PLANE_Y], test->planes[UHDR_PLANE_Y], ref->stride[UHDR_PLANE_Y],
                   test->stride[UHDR_PLANE_Y], ref->w, ref->h, bpp);
  }
}

class EditorHelperTest
    : public ::testing::TestWithParam<std::tuple<std::string, int, int, uhdr_img_fmt_t>> {
 public:
  EditorHelperTest()
      : filename(std::get<0>(GetParam())),
        width(std::get<1>(GetParam())),
        height(std::get<2>(GetParam())),
        fmt(std::get<3>(GetParam())) {
#ifdef UHDR_ENABLE_GLES
    gl_ctxt = new uhdr_opengl_ctxt();
    opengl_ctxt = static_cast<uhdr_opengl_ctxt*>(gl_ctxt);
    opengl_ctxt->init_opengl_ctxt();
    if (opengl_ctxt->mErrorStatus.error_code != UHDR_CODEC_OK) {
      opengl_ctxt->delete_opengl_ctxt();
      delete opengl_ctxt;
      gl_ctxt = nullptr;
    }
#endif
  };

  ~EditorHelperTest() {
    int count = sizeof img_a.planes / sizeof img_a.planes[0];
    for (int i = 0; i < count; i++) {
      if (img_a.planes[i]) {
        free(img_a.planes[i]);
        img_a.planes[i] = nullptr;
      }
    }
#ifdef UHDR_ENABLE_GLES
    if (gl_ctxt) {
      uhdr_opengl_ctxt* opengl_ctxt = static_cast<uhdr_opengl_ctxt*>(gl_ctxt);
      opengl_ctxt->delete_opengl_ctxt();
      delete opengl_ctxt;
    }
    if (Texture) glDeleteTextures(1, &Texture);
#endif
  }

  std::string filename;
  int width;
  int height;
  uhdr_img_fmt_t fmt;
  uhdr_raw_image_t img_a{};
  void* gl_ctxt = nullptr;
  void* texture = nullptr;
#ifdef UHDR_ENABLE_GLES
  GLuint Texture = 0;
  uhdr_opengl_ctxt* opengl_ctxt = nullptr;
#endif
};

TEST_P(EditorHelperTest, Rotate) {
  initImageHandle(&img_a, width, height, fmt);
  ASSERT_TRUE(loadFile(filename.c_str(), &img_a)) << "unable to load file " << filename;
  ultrahdr::uhdr_rotate_effect_t r90(90), r180(180), r270(270);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    Texture = opengl_ctxt->create_texture(img_a.fmt, img_a.w, img_a.h, img_a.planes[0]);
    texture = static_cast<void*>(&Texture);
  }
#endif
  auto dst = apply_rotate(&r90, &img_a, gl_ctxt, texture);
  dst = apply_rotate(&r90, dst.get(), gl_ctxt, texture);
  dst = apply_rotate(&r180, dst.get(), gl_ctxt, texture);
  dst = apply_rotate(&r270, dst.get(), gl_ctxt, texture);
  dst = apply_rotate(&r90, dst.get(), gl_ctxt, texture);
  dst = apply_rotate(&r90, dst.get(), gl_ctxt, texture);
  dst = apply_rotate(&r270, dst.get(), gl_ctxt, texture);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    opengl_ctxt->read_texture(static_cast<GLuint*>(texture), dst->fmt, dst->w, dst->h,
                              dst->planes[0]);
  }
#endif
  ASSERT_NO_FATAL_FAILURE(compareImg(&img_a, dst.get()))
      << "failed for resolution " << width << " x " << height << " format: " << fmt;
}

TEST_P(EditorHelperTest, Mirror) {
  initImageHandle(&img_a, width, height, fmt);
  ASSERT_TRUE(loadFile(filename.c_str(), &img_a)) << "unable to load file " << filename;
  ultrahdr::uhdr_mirror_effect_t mhorz(UHDR_MIRROR_HORIZONTAL), mvert(UHDR_MIRROR_VERTICAL);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    Texture = opengl_ctxt->create_texture(img_a.fmt, img_a.w, img_a.h, img_a.planes[0]);
    texture = static_cast<void*>(&Texture);
  }
#endif
  auto dst = apply_mirror(&mhorz, &img_a, gl_ctxt, texture);
  dst = apply_mirror(&mvert, dst.get(), gl_ctxt, texture);
  dst = apply_mirror(&mhorz, dst.get(), gl_ctxt, texture);
  dst = apply_mirror(&mvert, dst.get(), gl_ctxt, texture);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    opengl_ctxt->read_texture(static_cast<GLuint*>(texture), dst->fmt, dst->w, dst->h,
                              dst->planes[0]);
  }
#endif
  ASSERT_NO_FATAL_FAILURE(compareImg(&img_a, dst.get()))
      << "failed for resolution " << width << " x " << height << " format: " << fmt;
}

TEST_P(EditorHelperTest, Crop) {
  const int left = 16;
  const int top = 16;
  const int crop_wd = 32;
  const int crop_ht = 32;

  if (width < (left + crop_wd) || height <= (top + crop_ht)) {
    GTEST_SKIP() << "Test skipped as crop attributes are too large for resolution " +
                        std::to_string(width) + " x " + std::to_string(height) +
                        " format: " + std::to_string(fmt);
  }
  std::string msg = "failed for resolution " + std::to_string(width) + " x " +
                    std::to_string(height) + " format: " + std::to_string(fmt);
  initImageHandle(&img_a, width, height, fmt);
  ASSERT_TRUE(loadFile(filename.c_str(), &img_a)) << "unable to load file " << filename;
  ultrahdr::uhdr_crop_effect_t crop(left, left + crop_wd, top, top + crop_ht);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    Texture = opengl_ctxt->create_texture(img_a.fmt, img_a.w, img_a.h, img_a.planes[0]);
    texture = static_cast<void*>(&Texture);
  }
#endif
  auto dst = apply_crop(&crop, &img_a, left, top, crop_wd, crop_ht, gl_ctxt, texture);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    opengl_ctxt->read_texture(static_cast<GLuint*>(texture), dst->fmt, dst->w, dst->h,
                              dst->planes[0]);
  }
#endif
  ASSERT_EQ(img_a.fmt, dst->fmt) << msg;
  ASSERT_EQ(img_a.cg, dst->cg) << msg;
  ASSERT_EQ(img_a.ct, dst->ct) << msg;
  ASSERT_EQ(img_a.range, dst->range) << msg;
  ASSERT_EQ(dst->w, crop_wd) << msg;
  ASSERT_EQ(dst->h, crop_ht) << msg;
#ifdef DUMP_OUTPUT
  if (!writeFile("cropped", dst.get())) {
    std::cerr << "unable to write output file" << std::endl;
  }
#endif
}

TEST_P(EditorHelperTest, Resize) {
  if ((fmt == UHDR_IMG_FMT_12bppYCbCr420 || UHDR_IMG_FMT_24bppYCbCrP010) &&
      (((width / 2) % 2 != 0) || ((height / 2) % 2 != 0))) {
    GTEST_SKIP() << "Test skipped for resolution " + std::to_string(width) + " x " +
                        std::to_string(height) + " format: " + std::to_string(fmt);
  }
  std::string msg = "failed for resolution " + std::to_string(width) + " x " +
                    std::to_string(height) + " format: " + std::to_string(fmt);
  initImageHandle(&img_a, width, height, fmt);
  ASSERT_TRUE(loadFile(filename.c_str(), &img_a)) << "unable to load file " << filename;
  ultrahdr::uhdr_resize_effect_t resize(width / 2, height / 2);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    Texture = opengl_ctxt->create_texture(img_a.fmt, img_a.w, img_a.h, img_a.planes[0]);
    texture = static_cast<void*>(&Texture);
  }
#endif
  auto dst = apply_resize(&resize, &img_a, width / 2, height / 2, gl_ctxt, texture);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    opengl_ctxt->read_texture(static_cast<GLuint*>(texture), dst->fmt, dst->w, dst->h,
                              dst->planes[0]);
  }
#endif
  ASSERT_EQ(img_a.fmt, dst->fmt) << msg;
  ASSERT_EQ(img_a.cg, dst->cg) << msg;
  ASSERT_EQ(img_a.ct, dst->ct) << msg;
  ASSERT_EQ(img_a.range, dst->range) << msg;
  ASSERT_EQ(dst->w, width / 2) << msg;
  ASSERT_EQ(dst->h, height / 2) << msg;
#ifdef DUMP_OUTPUT
  if (!writeFile("resize", dst.get())) {
    std::cerr << "unable to write output file" << std::endl;
  }
#endif
}

TEST_P(EditorHelperTest, MultipleEffects) {
  std::string msg = "failed for resolution " + std::to_string(width) + " x " +
                    std::to_string(height) + " format: " + std::to_string(fmt);
  initImageHandle(&img_a, width, height, fmt);
  ASSERT_TRUE(loadFile(filename.c_str(), &img_a)) << "unable to load file " << filename;
  ultrahdr::uhdr_rotate_effect_t r90(90), r180(180), r270(270);
  ultrahdr::uhdr_mirror_effect_t mhorz(UHDR_MIRROR_HORIZONTAL), mvert(UHDR_MIRROR_VERTICAL);
  ultrahdr::uhdr_resize_effect_t resize(width / 2, height / 2);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    Texture = opengl_ctxt->create_texture(img_a.fmt, img_a.w, img_a.h, img_a.planes[0]);
    texture = static_cast<void*>(&Texture);
  }
#endif
  auto dst = apply_mirror(&mhorz, &img_a, gl_ctxt, texture);
  dst = apply_rotate(&r180, dst.get(), gl_ctxt, texture);
  dst = apply_mirror(&mhorz, dst.get(), gl_ctxt, texture);
  dst = apply_rotate(&r180, dst.get(), gl_ctxt, texture);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    opengl_ctxt->read_texture(static_cast<GLuint*>(texture), dst->fmt, dst->w, dst->h,
                              dst->planes[0]);
  }
#endif
  ASSERT_NO_FATAL_FAILURE(compareImg(&img_a, dst.get())) << msg;

  dst = apply_mirror(&mhorz, dst.get(), gl_ctxt, texture);
  dst = apply_rotate(&r90, dst.get(), gl_ctxt, texture);
  dst = apply_rotate(&r90, dst.get(), gl_ctxt, texture);
  dst = apply_mirror(&mvert, dst.get(), gl_ctxt, texture);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    opengl_ctxt->read_texture(static_cast<GLuint*>(texture), dst->fmt, dst->w, dst->h,
                              dst->planes[0]);
  }
#endif
  ASSERT_NO_FATAL_FAILURE(compareImg(&img_a, dst.get())) << msg;

  dst = apply_rotate(&r270, dst.get(), gl_ctxt, texture);
  dst = apply_mirror(&mvert, dst.get(), gl_ctxt, texture);
  dst = apply_rotate(&r90, dst.get(), gl_ctxt, texture);
  dst = apply_mirror(&mhorz, dst.get(), gl_ctxt, texture);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    opengl_ctxt->read_texture(static_cast<GLuint*>(texture), dst->fmt, dst->w, dst->h,
                              dst->planes[0]);
  }
#endif
  ASSERT_NO_FATAL_FAILURE(compareImg(&img_a, dst.get())) << msg;

  dst = apply_resize(&resize, dst.get(), width * 2, height * 2, gl_ctxt, texture);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    opengl_ctxt->read_texture(static_cast<GLuint*>(texture), dst->fmt, dst->w, dst->h,
                              dst->planes[0]);
  }
#endif
  ASSERT_EQ(img_a.fmt, dst->fmt) << msg;
  ASSERT_EQ(img_a.cg, dst->cg) << msg;
  ASSERT_EQ(img_a.ct, dst->ct) << msg;
  ASSERT_EQ(img_a.range, dst->range) << msg;
  ASSERT_EQ(dst->w, width * 2) << msg;
  ASSERT_EQ(dst->h, height * 2) << msg;

  const int left = 16;
  const int top = 16;
  const int crop_wd = 32;
  const int crop_ht = 32;
  if (dst->w < (left + crop_wd) || dst->h <= (top + crop_ht)) {
    GTEST_SKIP() << "Test skipped as crop attributes are too large for resolution " +
                        std::to_string(dst->w) + " x " + std::to_string(dst->h) +
                        " format: " + std::to_string(fmt);
  }
  ultrahdr::uhdr_crop_effect_t crop(left, left + crop_wd, top, top + crop_ht);
  dst = apply_crop(&crop, dst.get(), left, top, crop_wd, crop_ht, gl_ctxt, texture);
#ifdef UHDR_ENABLE_GLES
  if (gl_ctxt != nullptr) {
    opengl_ctxt->read_texture(static_cast<GLuint*>(texture), dst->fmt, dst->w, dst->h,
                              dst->planes[0]);
  }
#endif
  ASSERT_EQ(img_a.fmt, dst->fmt) << msg;
  ASSERT_EQ(img_a.cg, dst->cg) << msg;
  ASSERT_EQ(img_a.ct, dst->ct) << msg;
  ASSERT_EQ(img_a.range, dst->range) << msg;
  ASSERT_EQ(crop_wd, dst->w) << msg;
  ASSERT_EQ(crop_ht, dst->h) << msg;
}

INSTANTIATE_TEST_SUITE_P(
    EditorAPIParameterizedTests, EditorHelperTest,
    ::testing::Combine(::testing::Values(INPUT_IMAGE), ::testing::Range(2, 80, 2),
                       ::testing::Values(64),
                       ::testing::Values(UHDR_IMG_FMT_24bppYCbCrP010, UHDR_IMG_FMT_12bppYCbCr420,
                                         UHDR_IMG_FMT_8bppYCbCr400, UHDR_IMG_FMT_32bppRGBA1010102,
                                         UHDR_IMG_FMT_64bppRGBAHalfFloat,
                                         UHDR_IMG_FMT_32bppRGBA8888)));

// resize_image() interpolates between the four neighboring pixels, horizontally and vertically.
TEST(ResizeImageTest, InterpolatesInBothDirections) {
  uhdr_raw_image_ext_t src(UHDR_IMG_FMT_8bppYCbCr400, UHDR_CG_UNSPECIFIED, UHDR_CT_UNSPECIFIED,
                           UHDR_CR_FULL_RANGE, 2, 2, 1);
  uint8_t* src_data = static_cast<uint8_t*>(src.planes[UHDR_PLANE_Y]);
  const uint8_t src_values[2][2] = {{0, 100}, {200, 40}};
  for (int y = 0; y < 2; y++) {
    for (int x = 0; x < 2; x++) src_data[y * src.stride[UHDR_PLANE_Y] + x] = src_values[y][x];
  }

  auto dst = resize_image(&src, 4, 4);
  ASSERT_NE(dst, nullptr);
  ASSERT_EQ(dst->w, 4u);
  ASSERT_EQ(dst->h, 4u);
  // Pixel (x, y) samples the source at (x / 2, y / 2), clamped at the right and bottom edges.
  const int expected[4][4] = {
      {0, 50, 100, 100}, {100, 85, 70, 70}, {200, 120, 40, 40}, {200, 120, 40, 40}};
  uint8_t* dst_data = static_cast<uint8_t*>(dst->planes[UHDR_PLANE_Y]);
  for (int y = 0; y < 4; y++) {
    for (int x = 0; x < 4; x++) {
      EXPECT_EQ(static_cast<int>(dst_data[y * dst->stride[UHDR_PLANE_Y] + x]), expected[y][x])
          << "x: " << x << " y: " << y;
    }
  }
}

// Each channel of an RGB image is interpolated likewise, also with different horizontal and
// vertical scale factors, as when a gain map is resized to the aspect ratio of its base image.
TEST(ResizeImageTest, InterpolatesRgbWithUnequalScaleFactors) {
  uhdr_raw_image_ext_t src(UHDR_IMG_FMT_24bppRGB888, UHDR_CG_UNSPECIFIED, UHDR_CT_UNSPECIFIED,
                           UHDR_CR_FULL_RANGE, 2, 2, 1);
  uint8_t* src_data = static_cast<uint8_t*>(src.planes[UHDR_PLANE_PACKED]);
  const uint8_t src_values[2][2][3] = {{{0, 210, 240}, {60, 150, 0}},
                                       {{120, 30, 0}, {180, 90, 240}}};
  for (int y = 0; y < 2; y++) {
    for (int x = 0; x < 2; x++) {
      for (int c = 0; c < 3; c++) {
        src_data[(y * src.stride[UHDR_PLANE_PACKED] + x) * 3 + c] = src_values[y][x][c];
      }
    }
  }

  auto dst = resize_image(&src, 4, 3);
  ASSERT_NE(dst, nullptr);
  ASSERT_EQ(dst->w, 4u);
  ASSERT_EQ(dst->h, 3u);
  // Pixel (x, y) samples the source at (x / 2, y * 2 / 3), clamped at the right and bottom edges.
  const int expected[3][4][3] = {{{0, 210, 240}, {30, 180, 120}, {60, 150, 0}, {60, 150, 0}},
                                 {{80, 90, 80}, {110, 100, 120}, {140, 110, 160}, {140, 110, 160}},
                                 {{120, 30, 0}, {150, 60, 120}, {180, 90, 240}, {180, 90, 240}}};
  uint8_t* dst_data = static_cast<uint8_t*>(dst->planes[UHDR_PLANE_PACKED]);
  for (int y = 0; y < 3; y++) {
    for (int x = 0; x < 4; x++) {
      for (int c = 0; c < 3; c++) {
        EXPECT_EQ(static_cast<int>(dst_data[(y * dst->stride[UHDR_PLANE_PACKED] + x) * 3 + c]),
                  expected[y][x][c])
            << "x: " << x << " y: " << y << " channel: " << c;
      }
    }
  }
}

#ifdef UHDR_ENABLE_GLES
// Planes are tightly packed, so textures must hold exactly the bytes of the buffer for widths
// whose rows are not a multiple of 4 bytes.
TEST(OpenGLContextTest, TextureUploadOfTightlyPackedRows) {
  uhdr_opengl_ctxt opengl_ctxt;
  opengl_ctxt.init_opengl_ctxt();
  if (opengl_ctxt.mErrorStatus.error_code != UHDR_CODEC_OK) {
    GTEST_SKIP() << "opengl context unavailable";
  }
  struct {
    uhdr_img_fmt_t fmt;
    int rows_per_line;  // texture rows per image row, in halves
    int bpp;
  } formats[] = {
      {UHDR_IMG_FMT_8bppYCbCr400, 2, 1},  {UHDR_IMG_FMT_12bppYCbCr420, 3, 1},
      {UHDR_IMG_FMT_16bppYCbCr422, 4, 1}, {UHDR_IMG_FMT_24bppYCbCr444, 6, 1},
      {UHDR_IMG_FMT_24bppRGB888, 2, 3},
  };
  const int ht = 8;
  for (const auto& f : formats) {
    for (int wd = 1; wd <= 10; wd++) {
      std::string msg = "format: " + std::to_string(f.fmt) + " width: " + std::to_string(wd);
      const int tex_ht = ht * f.rows_per_line / 2;
      std::vector<uint8_t> src(static_cast<size_t>(wd) * tex_ht * f.bpp);
      for (size_t i = 0; i < src.size(); i++) src[i] = static_cast<uint8_t>(i * 7 + 1);
      GLuint texture = opengl_ctxt.create_texture(f.fmt, wd, ht, src.data());
      ASSERT_NE(texture, 0u) << msg;
      std::vector<uint8_t> dst;
      if (f.bpp == 1) {
        dst.resize(src.size());
        opengl_ctxt.read_texture(&texture, UHDR_IMG_FMT_8bppYCbCr400, wd, tex_ht, dst.data());
      } else {
        std::vector<uint8_t> rgba(static_cast<size_t>(wd) * tex_ht * 4);
        opengl_ctxt.read_texture(&texture, UHDR_IMG_FMT_32bppRGBA8888, wd, tex_ht, rgba.data());
        for (size_t i = 0; i < rgba.size(); i += 4) dst.insert(dst.end(), &rgba[i], &rgba[i + 3]);
      }
      glDeleteTextures(1, &texture);
      ASSERT_EQ(opengl_ctxt.mErrorStatus.error_code, UHDR_CODEC_OK) << msg;
      ASSERT_EQ(src, dst) << msg;
    }
  }
}
#endif

TEST(EditorHelperInvalidArgsTest, ResizeImageRejectsNullOrNonPositiveDims) {
  EXPECT_EQ(resize_image(nullptr, 16, 16), nullptr);

  std::vector<uint8_t> buf(16, 128);
  uhdr_raw_image_t img{};
  img.fmt = UHDR_IMG_FMT_8bppYCbCr400;
  img.w = 4;
  img.h = 4;
  img.planes[UHDR_PLANE_Y] = buf.data();
  img.stride[UHDR_PLANE_Y] = 4;

  EXPECT_EQ(resize_image(&img, 0, 16), nullptr);
  EXPECT_EQ(resize_image(&img, 16, 0), nullptr);
  EXPECT_EQ(resize_image(&img, -4, 16), nullptr);
  EXPECT_EQ(resize_image(&img, 16, -4), nullptr);

  img.w = 0;
  EXPECT_EQ(resize_image(&img, 16, 16), nullptr);
  img.w = 4;
  img.h = 0;
  EXPECT_EQ(resize_image(&img, 16, 16), nullptr);
}

TEST(EditorHelperInvalidArgsTest, ResizeImageRejectsInvalidPlanesStridesAndExtremeDims) {
  std::vector<uint8_t> buf(4 * 4 * 4, 128);
  for (uhdr_img_fmt_t fmt :
       {UHDR_IMG_FMT_8bppYCbCr400, UHDR_IMG_FMT_24bppRGB888, UHDR_IMG_FMT_32bppRGBA8888}) {
    uhdr_raw_image_t img{};
    img.fmt = fmt;
    img.w = 4;
    img.h = 4;
    img.planes[0] = nullptr;
    img.stride[0] = 4;
    EXPECT_EQ(resize_image(&img, 8, 8), nullptr);

    img.planes[0] = buf.data();
    img.stride[0] = 3;
    EXPECT_EQ(resize_image(&img, 8, 8), nullptr);

    img.stride[0] = 4;
    EXPECT_NE(resize_image(&img, 8, 8), nullptr);
  }

  // Planar 24bppYCbCr444 checks all three planes and strides.
  std::vector<uint8_t> plane(16, 128);
  uhdr_raw_image_t yuv444{};
  yuv444.fmt = UHDR_IMG_FMT_24bppYCbCr444;
  yuv444.w = 4;
  yuv444.h = 4;
  for (int p = 0; p < 3; ++p) {
    yuv444.planes[p] = plane.data();
    yuv444.stride[p] = 4;
  }
  EXPECT_NE(resize_image(&yuv444, 8, 8), nullptr);
  for (int p = 0; p < 3; ++p) {
    yuv444.planes[p] = nullptr;
    EXPECT_EQ(resize_image(&yuv444, 8, 8), nullptr) << "plane=" << p;
    yuv444.planes[p] = plane.data();

    yuv444.stride[p] = 3;
    EXPECT_EQ(resize_image(&yuv444, 8, 8), nullptr) << "plane=" << p;
    yuv444.stride[p] = 4;
  }

  // Reject unsigned->int narrowing and ALIGNM(dst_w, 64) signed-int overflow.
  constexpr int kMaxInt = (std::numeric_limits<int>::max)();
  constexpr unsigned int kMaxUint = (std::numeric_limits<unsigned int>::max)();
  uhdr_raw_image_t gray{};
  gray.fmt = UHDR_IMG_FMT_8bppYCbCr400;
  gray.w = static_cast<unsigned int>(kMaxInt) + 1u;
  gray.h = 4;
  gray.planes[UHDR_PLANE_Y] = plane.data();
  gray.stride[UHDR_PLANE_Y] = kMaxUint;
  EXPECT_EQ(resize_image(&gray, 4, 4), nullptr);

  gray.w = kMaxUint;
  EXPECT_EQ(resize_image(&gray, 4, 4), nullptr);

  gray.w = 4;
  gray.h = static_cast<unsigned int>(kMaxInt) + 1u;
  EXPECT_EQ(resize_image(&gray, 4, 4), nullptr);

  gray.h = 4;
  gray.stride[UHDR_PLANE_Y] = 4;
  EXPECT_EQ(resize_image(&gray, kMaxInt, 1), nullptr);
  EXPECT_EQ(resize_image(&gray, kMaxInt - 62, 1), nullptr);

  // Direct uhdr_raw_image_ext alignment overflow and zero-alignment safety.
  uhdr_raw_image_ext_t overflow_img(UHDR_IMG_FMT_8bppYCbCr400, UHDR_CG_BT_709, UHDR_CT_SRGB,
                                    UHDR_CR_FULL_RANGE, kMaxUint, 1, 64);
  EXPECT_EQ(overflow_img.planes[UHDR_PLANE_Y], nullptr);
  EXPECT_EQ(overflow_img.stride[UHDR_PLANE_Y], 0u);

  uhdr_raw_image_ext_t zero_align_img(UHDR_IMG_FMT_8bppYCbCr400, UHDR_CG_BT_709, UHDR_CT_SRGB,
                                      UHDR_CR_FULL_RANGE, 4, 4, 0);
  EXPECT_NE(zero_align_img.planes[UHDR_PLANE_Y], nullptr);
  EXPECT_EQ(zero_align_img.stride[UHDR_PLANE_Y], 4u);
}

TEST(EditorHelperInvalidArgsTest,
     ResizeImageIntoValidatesDestinationAndResizes) {
  std::vector<uint8_t> src_buf(4 * 4, 64);
  uhdr_raw_image_t src{};
  src.fmt = UHDR_IMG_FMT_8bppYCbCr400;
  src.w = 4;
  src.h = 4;
  src.planes[UHDR_PLANE_Y] = src_buf.data();
  src.stride[UHDR_PLANE_Y] = 4;

  std::vector<uint8_t> dst_buf(8 * 8, 0);
  uhdr_raw_image_t dst{};
  dst.fmt = UHDR_IMG_FMT_8bppYCbCr400;
  dst.w = 8;
  dst.h = 8;
  dst.planes[UHDR_PLANE_Y] = dst_buf.data();
  dst.stride[UHDR_PLANE_Y] = 8;

  EXPECT_FALSE(resize_image_into(nullptr, &dst));
  EXPECT_FALSE(resize_image_into(&src, nullptr));
  EXPECT_FALSE(resize_image_into(&src, &src));

  uhdr_raw_image_t bad_dst = dst;
  bad_dst.fmt = UHDR_IMG_FMT_32bppRGBA8888;
  EXPECT_FALSE(resize_image_into(&src, &bad_dst));

  bad_dst = dst;
  bad_dst.w = 0;
  EXPECT_FALSE(resize_image_into(&src, &bad_dst));

  bad_dst = dst;
  bad_dst.planes[UHDR_PLANE_Y] = nullptr;
  EXPECT_FALSE(resize_image_into(&src, &bad_dst));

  bad_dst = dst;
  bad_dst.stride[UHDR_PLANE_Y] = 7;
  EXPECT_FALSE(resize_image_into(&src, &bad_dst));

  uhdr_raw_image_t unsupported_src = src;
  unsupported_src.fmt = UHDR_IMG_FMT_12bppYCbCr420;
  uhdr_raw_image_t unsupported_dst = dst;
  unsupported_dst.fmt = UHDR_IMG_FMT_12bppYCbCr420;
  EXPECT_FALSE(resize_image_into(&unsupported_src, &unsupported_dst));

  EXPECT_TRUE(resize_image_into(&src, &dst));
  EXPECT_EQ(dst_buf[0], 64);
}

}  // namespace ultrahdr
