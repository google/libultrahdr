/*
 * Copyright 2022 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
 * https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
 * <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
 * option. This file may not be copied, modified, or distributed
 * except according to those terms.
 */

#include <gtest/gtest.h>

#include <map>

#include "ultrahdr/icc.h"

namespace ultrahdr {

class IccHelperTest : public testing::Test {
 public:
  IccHelperTest();
  ~IccHelperTest();

 protected:
  virtual void SetUp();
  virtual void TearDown();
};

IccHelperTest::IccHelperTest() {}

IccHelperTest::~IccHelperTest() {}

void IccHelperTest::SetUp() {}

void IccHelperTest::TearDown() {}

TEST_F(IccHelperTest, iccWriteThenRead) {
  std::shared_ptr<DataStruct> iccBt709 = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709);
  ASSERT_NE(iccBt709->getLength(), 0);
  ASSERT_NE(iccBt709->getData(), nullptr);
  EXPECT_EQ(IccHelper::readIccColorGamut(iccBt709->getData(), iccBt709->getLength()),
            UHDR_CG_BT_709);

  std::shared_ptr<DataStruct> iccP3 = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_DISPLAY_P3);
  ASSERT_NE(iccP3->getLength(), 0);
  ASSERT_NE(iccP3->getData(), nullptr);
  EXPECT_EQ(IccHelper::readIccColorGamut(iccP3->getData(), iccP3->getLength()), UHDR_CG_DISPLAY_P3);

  std::shared_ptr<DataStruct> iccBt2100 = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_2100);
  ASSERT_NE(iccBt2100->getLength(), 0);
  ASSERT_NE(iccBt2100->getData(), nullptr);
  EXPECT_EQ(IccHelper::readIccColorGamut(iccBt2100->getData(), iccBt2100->getLength()),
            UHDR_CG_BT_2100);
}

TEST_F(IccHelperTest, displayP3NeedsP3PrimariesAndSrgbCurves) {
  auto recognizes = [](uhdr_color_transfer_t transfer, uhdr_color_gamut_t gamut) {
    auto icc = IccHelper::writeIccProfile(transfer, gamut);
    const auto* raw = static_cast<const uint8_t*>(icc->getData()) + kICCIdentifierSize;
    return IccHelper::isDisplayP3Profile(raw, icc->getLength() - kICCIdentifierSize);
  };
  EXPECT_TRUE(recognizes(UHDR_CT_SRGB, UHDR_CG_DISPLAY_P3));
  EXPECT_FALSE(recognizes(UHDR_CT_LINEAR, UHDR_CG_DISPLAY_P3));
  EXPECT_FALSE(recognizes(UHDR_CT_SRGB, UHDR_CG_BT_709));
}

TEST_F(IccHelperTest, displayP3WithSharedType3Curve) {
  auto icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_DISPLAY_P3);
  auto* raw = static_cast<uint8_t*>(icc->getData()) + kICCIdentifierSize;
  const size_t size = icc->getLength() - kICCIdentifierSize;
  auto read32 = [](const uint8_t* p) {
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return Endian_SwapBE32(value);
  };
  auto write32 = [](uint8_t* p, uint32_t value) {
    value = Endian_SwapBE32(value);
    memcpy(p, &value, sizeof(value));
  };
  // Append a type 3 curve for all three channels, keeping the writer's original
  // green curve available for the single-channel mismatch below.
  std::vector<uint8_t> profile(raw, raw + size);
  profile.resize(size + 32);
  write32(profile.data(), profile.size());
  ASSERT_GE(size, kICCHeaderSize);
  const uint32_t count = read32(raw + 128);
  ASSERT_LE(count, (size - kICCHeaderSize) / kICCTagTableEntrySize);
  std::map<uint32_t, uint8_t*> tags;
  for (uint32_t i = 0; i < count; ++i) {
    auto* entry = profile.data() + kICCHeaderSize + i * kICCTagTableEntrySize;
    tags.emplace(read32(entry), entry);
  }
  for (auto tag : {kTAG_rTRC, kTAG_gTRC, kTAG_bTRC, kTAG_desc}) ASSERT_TRUE(tags.count(tag));
  auto* green = tags.at(kTAG_gTRC);
  const uint32_t originalGreen = read32(green + 4);
  ASSERT_EQ(read32(green + 8), 40u);
  ASSERT_LE(originalGreen, size - 40);
  memcpy(profile.data() + size, raw + originalGreen, 32);
  write32(profile.data() + size + 8, 0x30000);
  for (auto tag : {kTAG_rTRC, kTAG_gTRC, kTAG_bTRC}) {
    write32(tags.at(tag) + 4, size);
    write32(tags.at(tag) + 8, 32);
  }
  auto recognizes = [&] { return IccHelper::isDisplayP3Profile(profile.data(), profile.size()); };
  EXPECT_TRUE(recognizes());
  EXPECT_FALSE(IccHelper::isDisplayP3Profile(profile.data(), profile.size() - 1));

  write32(tags.at(kTAG_desc), kTAG_A2B0);
  EXPECT_FALSE(recognizes());
  write32(tags.at(kTAG_desc), kTAG_desc);

  write32(green + 4, profile.size());
  EXPECT_FALSE(recognizes());
  write32(green + 4, originalGreen);
  write32(green + 8, 40);
  write32(profile.data() + originalGreen + 12, float_round_to_fixed(2.2f));
  EXPECT_FALSE(recognizes());
}

TEST_F(IccHelperTest, iccEndianness) {
  std::shared_ptr<DataStruct> icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709);
  size_t profile_size = icc->getLength() - kICCIdentifierSize;

  uint8_t* icc_bytes = reinterpret_cast<uint8_t*>(icc->getData()) + kICCIdentifierSize;
  uint32_t encoded_size =
      static_cast<uint32_t>(icc_bytes[0]) << 24 | static_cast<uint32_t>(icc_bytes[1]) << 16 |
      static_cast<uint32_t>(icc_bytes[2]) << 8 | static_cast<uint32_t>(icc_bytes[3]);

  EXPECT_EQ(static_cast<size_t>(encoded_size), profile_size);
}

TEST_F(IccHelperTest, iccIntegerOverflowOffset) {
  std::shared_ptr<DataStruct> icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709);
  ASSERT_NE(icc->getLength(), 0);
  ASSERT_NE(icc->getData(), nullptr);

  // 1. Mutate cicp tag offset to cause integer overflow when added to identifier size.
  std::vector<uint8_t> buffer_cicp(reinterpret_cast<uint8_t*>(icc->getData()),
                                   reinterpret_cast<uint8_t*>(icc->getData()) + icc->getLength());
  uint8_t* icc_bytes = buffer_cicp.data() + kICCIdentifierSize;
  uint32_t tag_count_be;
  memcpy(&tag_count_be, icc_bytes + offsetof(ICCHeader, tag_count), sizeof(tag_count_be));
  size_t tag_count = Endian_SwapBE32(tag_count_be);
  for (size_t tag_idx = 0; tag_idx < tag_count; ++tag_idx) {
    size_t entry_offset = sizeof(ICCHeader) + tag_idx * 12;
    uint32_t sig_be;
    memcpy(&sig_be, icc_bytes + entry_offset, sizeof(sig_be));
    if (sig_be == Endian_SwapBE32(kTAG_cicp)) {
      uint32_t bad_offset_be = Endian_SwapBE32(0xfffffff1U);
      memcpy(icc_bytes + entry_offset + 4, &bad_offset_be, sizeof(bad_offset_be));
      break;
    }
  }
  // With overflow-safe bounds checks, cicp is ignored and fallback matrix tags return BT_709 cleanly without crash.
  EXPECT_EQ(IccHelper::readIccColorGamut(buffer_cicp.data(), buffer_cicp.size()), UHDR_CG_BT_709);

  // 2. Mutate red colorant tag offset to cause integer overflow.
  std::vector<uint8_t> buffer_rxyz(reinterpret_cast<uint8_t*>(icc->getData()),
                                   reinterpret_cast<uint8_t*>(icc->getData()) + icc->getLength());
  icc_bytes = buffer_rxyz.data() + kICCIdentifierSize;
  for (size_t tag_idx = 0; tag_idx < tag_count; ++tag_idx) {
    size_t entry_offset = sizeof(ICCHeader) + tag_idx * 12;
    uint32_t sig_be;
    memcpy(&sig_be, icc_bytes + entry_offset, sizeof(sig_be));
    if (sig_be == Endian_SwapBE32(kTAG_rXYZ)) {
      uint32_t bad_offset_be = Endian_SwapBE32(0xfffffff1U);
      memcpy(icc_bytes + entry_offset + 4, &bad_offset_be, sizeof(bad_offset_be));
      break;
    }
  }
  // With overflow-safe bounds checks, invalid colorant offset returns UHDR_CG_UNSPECIFIED without crash.
  EXPECT_EQ(IccHelper::readIccColorGamut(buffer_rxyz.data(), buffer_rxyz.size()), UHDR_CG_UNSPECIFIED);
}

}  // namespace ultrahdr
