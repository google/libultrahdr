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

#include <cstring>
#include <vector>

#include "ultrahdr/agtm.h"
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

namespace {

uint32_t readBE32IccTest(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

void writeBE32IccTest(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  p[3] = static_cast<uint8_t>(v & 0xFFu);
}

size_t countTagOccurrences(const uint8_t* prof, size_t prof_len, uint32_t target_sig) {
  if (prof_len < sizeof(ICCHeader)) return 0;
  const size_t tag_cnt = readBE32IccTest(prof + offsetof(ICCHeader, tag_count));
  if (sizeof(ICCHeader) + tag_cnt * kICCTagTableEntrySize > prof_len) return 0;
  size_t count = 0;
  for (size_t i = 0; i < tag_cnt; ++i) {
    const uint8_t* e = prof + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
    if (readBE32IccTest(e) == target_sig) ++count;
  }
  return count;
}

bool findTagEntry(const uint8_t* prof, size_t prof_len, uint32_t target_sig, uint32_t& out_off,
                  uint32_t& out_sz) {
  if (prof_len < sizeof(ICCHeader)) return false;
  const size_t tag_cnt = readBE32IccTest(prof + offsetof(ICCHeader, tag_count));
  if (sizeof(ICCHeader) + tag_cnt * kICCTagTableEntrySize > prof_len) return false;
  for (size_t i = 0; i < tag_cnt; ++i) {
    const uint8_t* e = prof + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
    if (readBE32IccTest(e) == target_sig) {
      out_off = readBE32IccTest(e + 4);
      out_sz = readBE32IccTest(e + 8);
      return true;
    }
  }
  return false;
}

}  // namespace

TEST_F(IccHelperTest, WriteIccProfileDefaultIsBitIdentical) {
  const uhdr_color_gamut_t gamuts[] = {UHDR_CG_BT_709, UHDR_CG_DISPLAY_P3, UHDR_CG_BT_2100};
  const uhdr_color_transfer_t transfers[] = {UHDR_CT_SRGB, UHDR_CT_HLG, UHDR_CT_PQ, UHDR_CT_LINEAR};
  for (uhdr_color_gamut_t cg : gamuts) {
    for (uhdr_color_transfer_t tf : transfers) {
      auto def_icc = IccHelper::writeIccProfile(tf, cg);
      auto null_icc = IccHelper::writeIccProfile(tf, cg, nullptr, 0);
      ASSERT_NE(def_icc, nullptr);
      ASSERT_NE(null_icc, nullptr);
      ASSERT_EQ(def_icc->getLength(), null_icc->getLength());
      EXPECT_EQ(std::memcmp(def_icc->getData(), null_icc->getData(), def_icc->getLength()), 0);

      std::vector<uint8_t> hagc_out;
      EXPECT_FALSE(IccHelper::readIccHagc(def_icc->getData(), def_icc->getLength(), hagc_out));

      const uint8_t* prof = static_cast<const uint8_t*>(def_icc->getData()) + kICCIdentifierSize;
      if (tf == UHDR_CT_SRGB) {
        EXPECT_EQ(readBE32IccTest(prof + offsetof(ICCHeader, version)), 0x04300000u);
      }
    }
  }
}

TEST_F(IccHelperTest, WriteIccProfileWithHagcMatchesSkiaLayout) {
  smpte2094_50::DynamicMetadata rwtm;
  rwtm.baseline_hdr_headroom_log2 = 0.0f;
  smpte2094_50::populateUsingRwtm(rwtm);
  std::vector<uint8_t> rwtm_bytes;
  ASSERT_EQ(smpte2094_50::encodeSt2094_50(rwtm, rwtm_bytes).error_code, UHDR_CODEC_OK);

  std::vector<std::vector<uint8_t>> payloads = {
      rwtm_bytes,
      {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
       0x0F},
      {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
       0x1F, 0x20},
      {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
       0x30, 0x31, 0x32},
      {0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41,
       0x42, 0x43, 0x44, 0x45},
  };

  const uhdr_color_gamut_t gamuts[] = {UHDR_CG_BT_709, UHDR_CG_DISPLAY_P3, UHDR_CG_BT_2100};
  for (uhdr_color_gamut_t cg : gamuts) {
    for (size_t idx = 0; idx < payloads.size(); ++idx) {
      const auto& payload = payloads[idx];
      auto icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, cg, payload.data(), payload.size());
      ASSERT_NE(icc, nullptr);
      ASSERT_GT(icc->getLength(), kICCIdentifierSize + sizeof(ICCHeader));

      const uint8_t* raw_bytes = static_cast<const uint8_t*>(icc->getData());
      const uint8_t* prof = raw_bytes + kICCIdentifierSize;
      const size_t prof_len = icc->getLength() - kICCIdentifierSize;

      // Must upgrade header version to ICC v4.4 and never emit legacy 'ADGC'.
      EXPECT_EQ(readBE32IccTest(prof + offsetof(ICCHeader, version)), 0x04400000u);
      EXPECT_EQ(countTagOccurrences(prof, prof_len, SetFourByteTag('A', 'D', 'G', 'C')), 0u);
      EXPECT_EQ(countTagOccurrences(prof, prof_len, kTAG_HAGC), 1u);

      uint32_t hagc_off = 0, hagc_sz = 0;
      ASSERT_TRUE(findTagEntry(prof, prof_len, kTAG_HAGC, hagc_off, hagc_sz));
      EXPECT_EQ(hagc_off % 4u, 0u);
      const size_t expected_tag_sz = ALIGNM(kHagcTagHeaderSize + payload.size(), 4);
      ASSERT_EQ(hagc_sz, expected_tag_sz);
      ASSERT_LE(hagc_off + hagc_sz, prof_len);

      // Verify Skia HAGC_Layout: [type='hagc'(4), reserved=0(4), size=BE32(4), payload, zero-pad].
      const uint8_t* tag_ptr = prof + hagc_off;
      EXPECT_EQ(readBE32IccTest(tag_ptr), kTAG_HAGCType);
      EXPECT_EQ(readBE32IccTest(tag_ptr + 4), 0u);
      EXPECT_EQ(readBE32IccTest(tag_ptr + 8), static_cast<uint32_t>(payload.size()));
      EXPECT_EQ(std::memcmp(tag_ptr + kHagcTagHeaderSize, payload.data(), payload.size()), 0);
      for (size_t pad = kHagcTagHeaderSize + payload.size(); pad < hagc_sz; ++pad) {
        EXPECT_EQ(tag_ptr[pad], 0u);
      }

      EXPECT_EQ(IccHelper::readIccColorGamut(icc->getData(), icc->getLength()), cg);

      std::vector<uint8_t> extracted_app2, extracted_raw;
      ASSERT_TRUE(IccHelper::readIccHagc(icc->getData(), icc->getLength(), extracted_app2));
      ASSERT_TRUE(IccHelper::readIccHagc(prof, prof_len, extracted_raw));
      EXPECT_EQ(extracted_app2, payload);
      EXPECT_EQ(extracted_raw, payload);

      if (idx == 0) {
        smpte2094_50::DynamicMetadata parsed;
        ASSERT_EQ(smpte2094_50::parseSt2094_50(extracted_app2.data(), extracted_app2.size(), parsed)
                      .error_code,
                  UHDR_CODEC_OK);
        EXPECT_EQ(smpte2094_50::validateDynamicMetadata(parsed).error_code, UHDR_CODEC_OK);
      }
    }
  }
}

TEST_F(IccHelperTest, InjectHagcPreservesCustomAndSharedTagsAndReplacesExisting) {
  auto base_icc = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_DISPLAY_P3);
  ASSERT_NE(base_icc, nullptr);

  // Build a synthetic ICC profile (with APP2 identifier) featuring:
  // 1) shared TRC offsets (gTRC & bTRC aliased to rTRC),
  // 2) non-zero MD5 profile_id, and
  // 3) an unaligned 7-byte custom vendor tag ('cust').
  std::vector<uint8_t> src(
      static_cast<const uint8_t*>(base_icc->getData()),
      static_cast<const uint8_t*>(base_icc->getData()) + base_icc->getLength());
  uint8_t* prof = src.data() + kICCIdentifierSize;
  const size_t old_prof_len = src.size() - kICCIdentifierSize;
  std::memset(prof + offsetof(ICCHeader, profile_id), 0xAA, sizeof(ICCHeader::profile_id));

  uint32_t rtrc_off = 0, rtrc_sz = 0;
  ASSERT_TRUE(findTagEntry(prof, old_prof_len, kTAG_rTRC, rtrc_off, rtrc_sz));
  const size_t old_tag_cnt = readBE32IccTest(prof + offsetof(ICCHeader, tag_count));
  for (size_t i = 0; i < old_tag_cnt; ++i) {
    uint8_t* e = prof + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
    const uint32_t sig = readBE32IccTest(e);
    if (sig == kTAG_gTRC || sig == kTAG_bTRC) {
      writeBE32IccTest(e + 4, rtrc_off);
      writeBE32IccTest(e + 8, rtrc_sz);
    }
  }

  // Append custom 7-byte 'cust' tag entry to src.
  const std::vector<uint8_t> kVendorPayload = {'v', 'e', 'n', 'd', 0x11, 0x22, 0x33};
  const size_t new_tag_cnt = old_tag_cnt + 1;
  const size_t old_table_end = sizeof(ICCHeader) + old_tag_cnt * kICCTagTableEntrySize;
  const size_t delta = kICCTagTableEntrySize;
  const size_t cust_off = ALIGNM(old_prof_len + delta, 4);
  const size_t custom_prof_len = ALIGNM(cust_off + kVendorPayload.size(), 4);
  std::vector<uint8_t> custom_app2(kICCIdentifierSize + custom_prof_len, 0);
  std::memcpy(custom_app2.data(), src.data(), kICCIdentifierSize + sizeof(ICCHeader));
  uint8_t* cprof = custom_app2.data() + kICCIdentifierSize;
  writeBE32IccTest(cprof + offsetof(ICCHeader, size), static_cast<uint32_t>(custom_prof_len));
  writeBE32IccTest(cprof + offsetof(ICCHeader, tag_count), static_cast<uint32_t>(new_tag_cnt));
  for (size_t i = 0; i < old_tag_cnt; ++i) {
    const uint8_t* oe = prof + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
    uint8_t* ne = cprof + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
    writeBE32IccTest(ne, readBE32IccTest(oe));
    writeBE32IccTest(ne + 4, readBE32IccTest(oe + 4) + static_cast<uint32_t>(delta));
    writeBE32IccTest(ne + 8, readBE32IccTest(oe + 8));
  }
  uint8_t* cust_e = cprof + sizeof(ICCHeader) + old_tag_cnt * kICCTagTableEntrySize;
  writeBE32IccTest(cust_e, SetFourByteTag('c', 'u', 's', 't'));
  writeBE32IccTest(cust_e + 4, static_cast<uint32_t>(cust_off));
  writeBE32IccTest(cust_e + 8, static_cast<uint32_t>(kVendorPayload.size()));
  std::memcpy(cprof + old_table_end + delta, prof + old_table_end, old_prof_len - old_table_end);
  std::memcpy(cprof + cust_off, kVendorPayload.data(), kVendorPayload.size());

  const std::vector<uint8_t> hagc_v1 = {0x00, 0x05, 0x10, 0x20, 0x30};
  auto injected_v1 = IccHelper::injectHagcIntoIccProfile(custom_app2.data(), custom_app2.size(),
                                                         hagc_v1.data(), hagc_v1.size());
  ASSERT_NE(injected_v1, nullptr);
  ASSERT_GT(injected_v1->getLength(), kICCIdentifierSize + sizeof(ICCHeader));
  EXPECT_EQ(IccHelper::readIccColorGamut(injected_v1->getData(), injected_v1->getLength()),
            UHDR_CG_DISPLAY_P3);

  const uint8_t* p1 = static_cast<const uint8_t*>(injected_v1->getData()) + kICCIdentifierSize;
  const size_t p1_len = injected_v1->getLength() - kICCIdentifierSize;
  EXPECT_EQ(readBE32IccTest(p1 + offsetof(ICCHeader, version)), 0x04400000u);
  for (size_t i = 0; i < sizeof(ICCHeader::profile_id); ++i) {
    EXPECT_EQ(p1[offsetof(ICCHeader, profile_id) + i], 0u);
  }

  // Shared TRC tags must remain aliased to a single shared offset rather than duplicated.
  uint32_t r1_off = 0, r1_sz = 0, g1_off = 0, g1_sz = 0, b1_off = 0, b1_sz = 0;
  ASSERT_TRUE(findTagEntry(p1, p1_len, kTAG_rTRC, r1_off, r1_sz));
  ASSERT_TRUE(findTagEntry(p1, p1_len, kTAG_gTRC, g1_off, g1_sz));
  ASSERT_TRUE(findTagEntry(p1, p1_len, kTAG_bTRC, b1_off, b1_sz));
  EXPECT_EQ(r1_off, g1_off);
  EXPECT_EQ(r1_off, b1_off);
  EXPECT_EQ(r1_sz, g1_sz);

  // Odd-sized custom 'cust' tag preserved and subsequent 'HAGC' tag remains 4-byte aligned.
  uint32_t c1_off = 0, c1_sz = 0, h1_off = 0, h1_sz = 0;
  ASSERT_TRUE(findTagEntry(p1, p1_len, SetFourByteTag('c', 'u', 's', 't'), c1_off, c1_sz));
  ASSERT_EQ(c1_sz, kVendorPayload.size());
  EXPECT_EQ(std::memcmp(p1 + c1_off, kVendorPayload.data(), kVendorPayload.size()), 0);
  ASSERT_TRUE(findTagEntry(p1, p1_len, kTAG_HAGC, h1_off, h1_sz));
  EXPECT_EQ(h1_off % 4u, 0u);

  std::vector<uint8_t> read_v1;
  ASSERT_TRUE(IccHelper::readIccHagc(injected_v1->getData(), injected_v1->getLength(), read_v1));
  EXPECT_EQ(read_v1, hagc_v1);

  // Second injection on raw (non-APP2) framing replaces existing 'HAGC' without duplicating it.
  const std::vector<uint8_t> hagc_v2 = {0x00, 0x09, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11};
  auto injected_v2_raw =
      IccHelper::injectHagcIntoIccProfile(p1, p1_len, hagc_v2.data(), hagc_v2.size());
  ASSERT_NE(injected_v2_raw, nullptr);
  const uint8_t* p2 = static_cast<const uint8_t*>(injected_v2_raw->getData());
  const size_t p2_len = injected_v2_raw->getLength();
  EXPECT_NE(std::memcmp(p2, kICCIdentifier, sizeof(kICCIdentifier)), 0);
  EXPECT_EQ(countTagOccurrences(p2, p2_len, kTAG_HAGC), 1u);

  std::vector<uint8_t> read_v2;
  ASSERT_TRUE(IccHelper::readIccHagc(p2, p2_len, read_v2));
  EXPECT_EQ(read_v2, hagc_v2);
}

TEST_F(IccHelperTest, RejectsMalformedHagcProfiles) {
  const std::vector<uint8_t> kSampleHagc = {0x00, 0x01, 0x02, 0x03};
  std::vector<uint8_t> out;

  EXPECT_EQ(IccHelper::injectHagcIntoIccProfile(nullptr, 0, kSampleHagc.data(), kSampleHagc.size()),
            nullptr);
  EXPECT_FALSE(IccHelper::readIccHagc(nullptr, 0, out));

  auto valid = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709, kSampleHagc.data(),
                                          kSampleHagc.size());
  ASSERT_NE(valid, nullptr);
  EXPECT_EQ(IccHelper::injectHagcIntoIccProfile(valid->getData(), valid->getLength(), nullptr, 4),
            nullptr);
  EXPECT_EQ(IccHelper::injectHagcIntoIccProfile(valid->getData(), valid->getLength(),
                                                kSampleHagc.data(), 0),
            nullptr);
  EXPECT_FALSE(IccHelper::readIccHagc(valid->getData(), 32, out));

  const uint8_t* valid_bytes = static_cast<const uint8_t*>(valid->getData());
  const size_t valid_len = valid->getLength();

  // Multi-chunk APP2 ICC profile (chunk_count > 1) must be rejected before unreassembled parsing.
  {
    std::vector<uint8_t> bad(valid_bytes, valid_bytes + valid_len);
    bad[13] = 2;
    EXPECT_EQ(IccHelper::injectHagcIntoIccProfile(bad.data(), bad.size(), kSampleHagc.data(),
                                                  kSampleHagc.size()),
              nullptr);
    EXPECT_FALSE(IccHelper::readIccHagc(bad.data(), bad.size(), out));
  }

  // Corrupted 'acsp' signature.
  {
    std::vector<uint8_t> bad(valid_bytes, valid_bytes + valid_len);
    bad[kICCIdentifierSize + offsetof(ICCHeader, signature)] ^= 0xFFu;
    EXPECT_EQ(IccHelper::injectHagcIntoIccProfile(bad.data(), bad.size(), kSampleHagc.data(),
                                                  kSampleHagc.size()),
              nullptr);
    EXPECT_FALSE(IccHelper::readIccHagc(bad.data(), bad.size(), out));
  }

  // Declared header size exceeds buffer size.
  {
    std::vector<uint8_t> bad(valid_bytes, valid_bytes + valid_len);
    writeBE32IccTest(bad.data() + kICCIdentifierSize, static_cast<uint32_t>(valid_len + 64));
    EXPECT_EQ(IccHelper::injectHagcIntoIccProfile(bad.data(), bad.size(), kSampleHagc.data(),
                                                  kSampleHagc.size()),
              nullptr);
    EXPECT_FALSE(IccHelper::readIccHagc(bad.data(), bad.size(), out));
  }

  // Mutate 'HAGC' tag type ('adgc'), non-zero reserved field, and overflowing payload length.
  uint32_t hagc_off = 0, hagc_sz = 0;
  ASSERT_TRUE(findTagEntry(valid_bytes + kICCIdentifierSize, valid_len - kICCIdentifierSize,
                           kTAG_HAGC, hagc_off, hagc_sz));
  {
    std::vector<uint8_t> bad(valid_bytes, valid_bytes + valid_len);
    writeBE32IccTest(bad.data() + kICCIdentifierSize + hagc_off,
                     SetFourByteTag('a', 'd', 'g', 'c'));
    EXPECT_FALSE(IccHelper::readIccHagc(bad.data(), bad.size(), out));
  }
  {
    std::vector<uint8_t> bad(valid_bytes, valid_bytes + valid_len);
    writeBE32IccTest(bad.data() + kICCIdentifierSize + hagc_off + 4, 1u);
    EXPECT_FALSE(IccHelper::readIccHagc(bad.data(), bad.size(), out));
  }
  {
    std::vector<uint8_t> bad(valid_bytes, valid_bytes + valid_len);
    writeBE32IccTest(bad.data() + kICCIdentifierSize + hagc_off + 8, hagc_sz);
    EXPECT_FALSE(IccHelper::readIccHagc(bad.data(), bad.size(), out));
  }

  // Duplicate 'HAGC' tag entries and out-of-bounds sibling tag entries must fail closed.
  {
    std::vector<uint8_t> dup(valid_bytes, valid_bytes + valid_len);
    uint8_t* prof = dup.data() + kICCIdentifierSize;
    const uint32_t tc = readBE32IccTest(prof + offsetof(ICCHeader, tag_count));
    ASSERT_GE(tc, 2u);
    for (uint32_t i = 0; i < tc; ++i) {
      uint8_t* entry = prof + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
      if (readBE32IccTest(entry) != kTAG_HAGC) {
        writeBE32IccTest(entry, kTAG_HAGC);
        writeBE32IccTest(entry + 4, hagc_off);
        writeBE32IccTest(entry + 8, hagc_sz);
        break;
      }
    }
    EXPECT_FALSE(IccHelper::readIccHagc(dup.data(), dup.size(), out));
  }
  {
    std::vector<uint8_t> corrupt_sibling(valid_bytes, valid_bytes + valid_len);
    uint8_t* prof = corrupt_sibling.data() + kICCIdentifierSize;
    const uint32_t tc = readBE32IccTest(prof + offsetof(ICCHeader, tag_count));
    for (uint32_t i = 0; i < tc; ++i) {
      uint8_t* entry = prof + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
      if (readBE32IccTest(entry) != kTAG_HAGC) {
        writeBE32IccTest(entry + 4, static_cast<uint32_t>(valid_len + 16));
        break;
      }
    }
    EXPECT_FALSE(IccHelper::readIccHagc(corrupt_sibling.data(), corrupt_sibling.size(), out));
  }
}

TEST_F(IccHelperTest, ReadIccColorTransferParsesCicpAndDefaultsUnspecified) {
  auto srgb = IccHelper::writeIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709);
  auto lin = IccHelper::writeIccProfile(UHDR_CT_LINEAR, UHDR_CG_BT_2100);
  auto pq = IccHelper::writeIccProfile(UHDR_CT_PQ, UHDR_CG_BT_2100);
  auto hlg = IccHelper::writeIccProfile(UHDR_CT_HLG, UHDR_CG_DISPLAY_P3);
  ASSERT_NE(srgb, nullptr);
  ASSERT_NE(lin, nullptr);
  ASSERT_NE(pq, nullptr);
  ASSERT_NE(hlg, nullptr);

  // sRGB profile generated by writeIccProfile uses parametric TRC without CICP -> UNSPECIFIED.
  EXPECT_EQ(readIccColorTransfer(srgb->getData(), srgb->getLength()), UHDR_CT_UNSPECIFIED);
  EXPECT_EQ(readIccColorTransfer(lin->getData(), lin->getLength()), UHDR_CT_LINEAR);
  EXPECT_EQ(readIccColorTransfer(pq->getData(), pq->getLength()), UHDR_CT_PQ);
  EXPECT_EQ(readIccColorTransfer(hlg->getData(), hlg->getLength()), UHDR_CT_HLG);

  // Raw ICC (without 14-byte APP2 identifier) also resolves CICP transfer.
  EXPECT_EQ(readIccColorTransfer(static_cast<const uint8_t*>(pq->getData()) + kICCIdentifierSize,
                                 pq->getLength() - kICCIdentifierSize),
            UHDR_CT_PQ);
  EXPECT_EQ(readIccColorTransfer(nullptr, 0), UHDR_CT_UNSPECIFIED);
}

TEST_F(IccHelperTest, WriteRawIccProfileMatchesStrippedApp2BitForBit) {
  smpte2094_50::DynamicMetadata rwtm{};
  rwtm.baseline_hdr_headroom_log2 = 1.5f;
  smpte2094_50::populateUsingRwtm(rwtm);
  std::vector<uint8_t> hagc_bytes;
  ASSERT_EQ(smpte2094_50::encodeSt2094_50(rwtm, hagc_bytes).error_code, UHDR_CODEC_OK);

  const uhdr_color_gamut_t gamuts[] = {UHDR_CG_BT_709, UHDR_CG_DISPLAY_P3, UHDR_CG_BT_2100};
  const uhdr_color_transfer_t transfers[] = {UHDR_CT_SRGB, UHDR_CT_LINEAR, UHDR_CT_HLG, UHDR_CT_PQ};

  for (uhdr_color_gamut_t cg : gamuts) {
    for (uhdr_color_transfer_t tf : transfers) {
      for (bool with_hagc : {false, true}) {
        const void* h_ptr = with_hagc ? hagc_bytes.data() : nullptr;
        const size_t h_sz = with_hagc ? hagc_bytes.size() : 0;

        auto app2_icc = IccHelper::writeIccProfile(tf, cg, h_ptr, h_sz);
        auto raw_icc = IccHelper::writeRawIccProfile(tf, cg, h_ptr, h_sz);
        ASSERT_NE(app2_icc, nullptr);
        ASSERT_NE(raw_icc, nullptr);
        ASSERT_EQ(app2_icc->getLength(), raw_icc->getLength() + kICCIdentifierSize);

        const uint8_t* raw_ptr = static_cast<const uint8_t*>(raw_icc->getData());
        const size_t raw_len = raw_icc->getLength();
        ASSERT_GE(raw_len, sizeof(ICCHeader));
        EXPECT_NE(std::memcmp(raw_ptr, kICCIdentifier, sizeof(kICCIdentifier)), 0);
        EXPECT_EQ(readBE32IccTest(raw_ptr), static_cast<uint32_t>(raw_len));
        EXPECT_EQ(readBE32IccTest(raw_ptr + offsetof(ICCHeader, signature)), kACSP_Signature);
        EXPECT_EQ(std::memcmp(raw_ptr,
                              static_cast<const uint8_t*>(app2_icc->getData()) + kICCIdentifierSize,
                              raw_len),
                  0);

        EXPECT_EQ(IccHelper::readIccColorGamut(raw_icc->getData(), raw_len), cg);
        std::vector<uint8_t> extracted;
        if (with_hagc) {
          EXPECT_EQ(readBE32IccTest(raw_ptr + offsetof(ICCHeader, version)), 0x04400000u);
          ASSERT_TRUE(IccHelper::readIccHagc(raw_ptr, raw_len, extracted));
          EXPECT_EQ(extracted, hagc_bytes);
        } else {
          EXPECT_FALSE(IccHelper::readIccHagc(raw_ptr, raw_len, extracted));
        }
      }
    }
  }

  // Invalid enums and mismatched pointer/size pairs must fail closed with nullptr.
  EXPECT_EQ(IccHelper::writeRawIccProfile(UHDR_CT_UNSPECIFIED, UHDR_CG_BT_709), nullptr);
  EXPECT_EQ(IccHelper::writeRawIccProfile(static_cast<uhdr_color_transfer_t>(-2), UHDR_CG_BT_709),
            nullptr);
  EXPECT_EQ(IccHelper::writeRawIccProfile(static_cast<uhdr_color_transfer_t>(999), UHDR_CG_BT_709),
            nullptr);
  EXPECT_EQ(IccHelper::writeRawIccProfile(UHDR_CT_SRGB, UHDR_CG_UNSPECIFIED), nullptr);
  EXPECT_EQ(IccHelper::writeRawIccProfile(UHDR_CT_SRGB, static_cast<uhdr_color_gamut_t>(-2)),
            nullptr);
  EXPECT_EQ(IccHelper::writeRawIccProfile(UHDR_CT_SRGB, static_cast<uhdr_color_gamut_t>(999)),
            nullptr);
  EXPECT_EQ(IccHelper::writeRawIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709, nullptr, 4), nullptr);
  EXPECT_EQ(IccHelper::writeRawIccProfile(UHDR_CT_SRGB, UHDR_CG_BT_709, hagc_bytes.data(), 0),
            nullptr);
  EXPECT_EQ(IccHelper::writeIccProfile(static_cast<uhdr_color_transfer_t>(-2), UHDR_CG_BT_709),
            nullptr);
  EXPECT_EQ(IccHelper::writeIccProfile(static_cast<uhdr_color_transfer_t>(999), UHDR_CG_BT_709),
            nullptr);
}

TEST_F(IccHelperTest, ReadIccColorGamutHandlesUnalignedBuffersAndTagOffsets) {
  for (uhdr_color_gamut_t cg : {UHDR_CG_BT_709, UHDR_CG_DISPLAY_P3, UHDR_CG_BT_2100}) {
    auto raw_icc = IccHelper::writeRawIccProfile(UHDR_CT_SRGB, cg);
    ASSERT_NE(raw_icc, nullptr);
    const uint8_t* src = static_cast<const uint8_t*>(raw_icc->getData());
    const size_t len = raw_icc->getLength();

    // 1. Unaligned base buffer address (+1, +2, +3 byte offsets).
    for (size_t misalign = 1; misalign <= 3; ++misalign) {
      std::vector<uint8_t> shifted(misalign + len, 0u);
      std::memcpy(shifted.data() + misalign, src, len);
      EXPECT_EQ(IccHelper::readIccColorGamut(shifted.data() + misalign, len), cg);
    }

    // 2. Non-4-byte-aligned rXYZ/gXYZ/bXYZ tag offsets inside the profile itself.
    std::vector<uint8_t> odd_tags(len + 3u, 0u);
    std::memcpy(odd_tags.data(), src, sizeof(ICCHeader));
    const size_t new_size = odd_tags.size();
    writeBE32IccTest(odd_tags.data() + offsetof(ICCHeader, size), static_cast<uint32_t>(new_size));
    const uint32_t tc = readBE32IccTest(src + offsetof(ICCHeader, tag_count));
    const size_t table_end = sizeof(ICCHeader) + tc * kICCTagTableEntrySize;
    std::memcpy(odd_tags.data() + table_end + 1u, src + table_end, len - table_end);
    for (uint32_t i = 0; i < tc; ++i) {
      const uint8_t* oe = src + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
      uint8_t* ne = odd_tags.data() + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
      writeBE32IccTest(ne, readBE32IccTest(oe));
      writeBE32IccTest(ne + 4, readBE32IccTest(oe + 4) + 1u);
      writeBE32IccTest(ne + 8, readBE32IccTest(oe + 8));
    }
    EXPECT_EQ(IccHelper::readIccColorGamut(odd_tags.data(), odd_tags.size()), cg);
  }
}

TEST_F(IccHelperTest, InjectHagcUpgradesV2DescAndCprtTagsToV4Mluc) {
  // Build a valid ICC v2.1 profile containing:
  //  - 'desc' with v2 textDescriptionType ('desc')
  //  - 'dmnd' with v2 textDescriptionType ('desc')
  //  - 'cprt' with v2 textType ('text')
  //  - 'targ' sharing the same 'text' payload as 'cprt' (must remain 'text' in v4!)
  //  - Display P3 rXYZ/gXYZ/bXYZ/wtpt tags to verify gamut & tag preservation.
  auto p3_v4 = IccHelper::writeRawIccProfile(UHDR_CT_SRGB, UHDR_CG_DISPLAY_P3);
  ASSERT_NE(p3_v4, nullptr);
  const uint8_t* p3_bytes = static_cast<const uint8_t*>(p3_v4->getData());
  const size_t p3_len = p3_v4->getLength();

  uint32_t r_off = 0, r_sz = 0, g_off = 0, g_sz = 0, b_off = 0, b_sz = 0, w_off = 0, w_sz = 0;
  ASSERT_TRUE(findTagEntry(p3_bytes, p3_len, kTAG_rXYZ, r_off, r_sz));
  ASSERT_TRUE(findTagEntry(p3_bytes, p3_len, kTAG_gXYZ, g_off, g_sz));
  ASSERT_TRUE(findTagEntry(p3_bytes, p3_len, kTAG_bXYZ, b_off, b_sz));
  ASSERT_TRUE(findTagEntry(p3_bytes, p3_len, kTAG_wtpt, w_off, w_sz));

  auto makeV2DescPayload = [](const std::string& ascii) {
    // 4 ('desc') + 4 (0) + 4 (ascii_count incl. NUL) + ascii + '\0' + 8 (unicode) + 70 (script).
    const uint32_t count = static_cast<uint32_t>(ascii.size() + 1u);
    std::vector<uint8_t> out(12u + count + 8u, 0u);
    writeBE32IccTest(out.data(), kTAG_desc);
    writeBE32IccTest(out.data() + 4, 0u);
    writeBE32IccTest(out.data() + 8, count);
    std::memcpy(out.data() + 12, ascii.data(), ascii.size());
    out[12 + ascii.size()] = 0u;
    return out;
  };
  auto makeV2TextPayload = [](const std::string& ascii) {
    std::vector<uint8_t> out(8u + ascii.size() + 1u, 0u);
    writeBE32IccTest(out.data(), SetFourByteTag('t', 'e', 'x', 't'));
    writeBE32IccTest(out.data() + 4, 0u);
    std::memcpy(out.data() + 8, ascii.data(), ascii.size());
    out[8 + ascii.size()] = 0u;
    return out;
  };

  const std::string kDescStr = "Display P3 v2";  // odd length (13) exercises 4-byte padding
  const std::string kDmndStr = "Vendor";
  const std::string kCprtStr = "Copyright 2026 Example";
  const std::vector<uint8_t> desc_payload = makeV2DescPayload(kDescStr);
  const std::vector<uint8_t> dmnd_payload = makeV2DescPayload(kDmndStr);
  const std::vector<uint8_t> shared_text_payload = makeV2TextPayload(kCprtStr);

  struct RawTagSpec {
    uint32_t sig;
    std::vector<uint8_t> data;
    int alias_idx = -1;
  };
  std::vector<RawTagSpec> specs = {
      {kTAG_desc, desc_payload, -1},
      {SetFourByteTag('d', 'm', 'n', 'd'), dmnd_payload, -1},
      {kTAG_cprt, shared_text_payload, -1},
      {SetFourByteTag('t', 'a', 'r', 'g'), {}, 2},  // aliased to 'cprt' slice!
      {kTAG_rXYZ, std::vector<uint8_t>(p3_bytes + r_off, p3_bytes + r_off + r_sz), -1},
      {kTAG_gXYZ, std::vector<uint8_t>(p3_bytes + g_off, p3_bytes + g_off + g_sz), -1},
      {kTAG_bXYZ, std::vector<uint8_t>(p3_bytes + b_off, p3_bytes + b_off + b_sz), -1},
      {kTAG_wtpt, std::vector<uint8_t>(p3_bytes + w_off, p3_bytes + w_off + w_sz), -1},
  };

  auto buildV2Profile = [&](const std::vector<RawTagSpec>& tag_specs) {
    const size_t table_end = sizeof(ICCHeader) + tag_specs.size() * kICCTagTableEntrySize;
    std::vector<uint32_t> offs(tag_specs.size(), 0);
    std::vector<uint32_t> szs(tag_specs.size(), 0);
    size_t cur = table_end;
    for (size_t i = 0; i < tag_specs.size(); ++i) {
      if (tag_specs[i].alias_idx >= 0) {
        offs[i] = offs[static_cast<size_t>(tag_specs[i].alias_idx)];
        szs[i] = szs[static_cast<size_t>(tag_specs[i].alias_idx)];
      } else {
        offs[i] = static_cast<uint32_t>(cur);
        szs[i] = static_cast<uint32_t>(tag_specs[i].data.size());
        cur += ALIGNM(tag_specs[i].data.size(), 4u);
      }
    }
    std::vector<uint8_t> prof(cur, 0u);
    std::memcpy(prof.data(), p3_bytes, sizeof(ICCHeader));
    writeBE32IccTest(prof.data() + offsetof(ICCHeader, size), static_cast<uint32_t>(cur));
    writeBE32IccTest(prof.data() + offsetof(ICCHeader, version), 0x02100000u);  // ICC v2.1
    std::memset(prof.data() + offsetof(ICCHeader, profile_id), 0xAB, sizeof(ICCHeader::profile_id));
    writeBE32IccTest(prof.data() + offsetof(ICCHeader, tag_count),
                     static_cast<uint32_t>(tag_specs.size()));
    for (size_t i = 0; i < tag_specs.size(); ++i) {
      uint8_t* entry = prof.data() + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
      writeBE32IccTest(entry, tag_specs[i].sig);
      writeBE32IccTest(entry + 4, offs[i]);
      writeBE32IccTest(entry + 8, szs[i]);
      if (tag_specs[i].alias_idx < 0) {
        std::memcpy(prof.data() + offs[i], tag_specs[i].data.data(), tag_specs[i].data.size());
      }
    }
    return prof;
  };

  auto extractMlucAscii = [](const uint8_t* tag, uint32_t sz, std::string& out) -> bool {
    if (sz < 28u) return false;
    if (readBE32IccTest(tag) != kTAG_TextType) return false;
    if (readBE32IccTest(tag + 4) != 0u) return false;
    if (readBE32IccTest(tag + 8) != 1u || readBE32IccTest(tag + 12) != 12u) return false;
    const uint32_t str_bytes = readBE32IccTest(tag + 20);
    const uint32_t str_off = readBE32IccTest(tag + 24);
    if ((str_bytes % 2u) != 0u || str_off > sz || str_bytes > sz - str_off) return false;
    out.clear();
    for (uint32_t i = 0; i < str_bytes; i += 2u) {
      if (tag[str_off + i] != 0u) return false;
      out.push_back(static_cast<char>(tag[str_off + i + 1u]));
    }
    return true;
  };

  const std::vector<uint8_t> v2_prof = buildV2Profile(specs);
  const std::vector<uint8_t> sample_hagc = {0x00u, 0x00u};
  auto upgraded = IccHelper::injectHagcIntoIccProfile(v2_prof.data(), v2_prof.size(),
                                                      sample_hagc.data(), sample_hagc.size());
  ASSERT_NE(upgraded, nullptr);
  const uint8_t* out_bytes = static_cast<const uint8_t*>(upgraded->getData());
  const size_t out_len = upgraded->getLength();

  EXPECT_EQ(readBE32IccTest(out_bytes + offsetof(ICCHeader, size)),
            static_cast<uint32_t>(out_len));
  EXPECT_EQ(readBE32IccTest(out_bytes + offsetof(ICCHeader, version)), 0x04400000u);
  const std::array<uint8_t, 16> zero_md5{};
  EXPECT_EQ(std::memcmp(out_bytes + offsetof(ICCHeader, profile_id), zero_md5.data(), 16), 0);
  EXPECT_EQ(IccHelper::readIccColorGamut(upgraded->getData(), out_len), UHDR_CG_DISPLAY_P3);

  std::vector<uint8_t> read_hagc;
  ASSERT_TRUE(IccHelper::readIccHagc(out_bytes, out_len, read_hagc));
  EXPECT_EQ(read_hagc, sample_hagc);

  // 'desc', 'dmnd', and 'cprt' must all be converted to valid v4 'mluc' tags with exact strings.
  for (const auto& [sig, expected_text] : std::array<std::pair<uint32_t, std::string>, 3>{
           {{kTAG_desc, kDescStr},
            {SetFourByteTag('d', 'm', 'n', 'd'), kDmndStr},
            {kTAG_cprt, kCprtStr}}}) {
    uint32_t off = 0, sz = 0;
    ASSERT_TRUE(findTagEntry(out_bytes, out_len, sig, off, sz));
    EXPECT_EQ(off % 4u, 0u);
    EXPECT_EQ(sz % 4u, 0u);
    std::string decoded;
    ASSERT_TRUE(extractMlucAscii(out_bytes + off, sz, decoded));
    EXPECT_EQ(decoded, expected_text);
  }

  // 'targ' (aliased to 'cprt' in v2) must NOT be converted; it stays valid 'text' in v4.
  {
    uint32_t targ_off = 0, targ_sz = 0, cprt_off = 0, cprt_sz = 0;
    ASSERT_TRUE(
        findTagEntry(out_bytes, out_len, SetFourByteTag('t', 'a', 'r', 'g'), targ_off, targ_sz));
    ASSERT_TRUE(findTagEntry(out_bytes, out_len, kTAG_cprt, cprt_off, cprt_sz));
    EXPECT_NE(targ_off, cprt_off);
    EXPECT_EQ(readBE32IccTest(out_bytes + targ_off), SetFourByteTag('t', 'e', 'x', 't'));
    EXPECT_EQ(targ_sz, shared_text_payload.size());
  }

  // Malformed v2 'desc' (truncated / ascii_count past tag end / non-zero reserved) must fail
  // closed.
  {
    auto bad_specs = specs;
    bad_specs[0].data.resize(10);  // < 12 bytes
    auto bad_prof = buildV2Profile(bad_specs);
    EXPECT_EQ(IccHelper::injectHagcIntoIccProfile(bad_prof.data(), bad_prof.size(),
                                                  sample_hagc.data(), sample_hagc.size()),
              nullptr);
  }
  {
    auto bad_specs = specs;
    writeBE32IccTest(bad_specs[0].data.data() + 8,
                     static_cast<uint32_t>(bad_specs[0].data.size()));  // > sz - 12
    auto bad_prof = buildV2Profile(bad_specs);
    EXPECT_EQ(IccHelper::injectHagcIntoIccProfile(bad_prof.data(), bad_prof.size(),
                                                  sample_hagc.data(), sample_hagc.size()),
              nullptr);
  }
  {
    auto bad_specs = specs;
    writeBE32IccTest(bad_specs[2].data.data() + 4, 1u);  // non-zero reserved in 'cprt' textType
    auto bad_prof = buildV2Profile(bad_specs);
    EXPECT_EQ(IccHelper::injectHagcIntoIccProfile(bad_prof.data(), bad_prof.size(),
                                                  sample_hagc.data(), sample_hagc.size()),
              nullptr);
  }
}

TEST_F(IccHelperTest, ReadIccColorTransferOnlyMapsCicp13ToSrgb) {
  auto pq = IccHelper::writeRawIccProfile(UHDR_CT_PQ, UHDR_CG_BT_2100);
  ASSERT_NE(pq, nullptr);
  const uint8_t* base_bytes = static_cast<const uint8_t*>(pq->getData());
  const size_t base_len = pq->getLength();
  uint32_t cicp_off = 0, cicp_sz = 0;
  ASSERT_TRUE(findTagEntry(base_bytes, base_len, kTAG_cicp, cicp_off, cicp_sz));
  ASSERT_EQ(cicp_sz, kCicpTagSize);

  auto evalCicpTransfer = [&](uint8_t tc, bool& out_unsupported) {
    std::vector<uint8_t> prof(base_bytes, base_bytes + base_len);
    prof[cicp_off + 9] = tc;
    return readIccColorTransfer(prof.data(), prof.size(), &out_unsupported);
  };

  bool unsupported = true;
  EXPECT_EQ(evalCicpTransfer(13u, unsupported), UHDR_CT_SRGB);
  EXPECT_FALSE(unsupported);

  EXPECT_EQ(evalCicpTransfer(8u, unsupported), UHDR_CT_LINEAR);
  EXPECT_FALSE(unsupported);

  EXPECT_EQ(evalCicpTransfer(16u, unsupported), UHDR_CT_PQ);
  EXPECT_FALSE(unsupported);

  EXPECT_EQ(evalCicpTransfer(18u, unsupported), UHDR_CT_HLG);
  EXPECT_FALSE(unsupported);

  // Unspecified (2) returns UNSPECIFIED without flagging an unsupported explicit transfer.
  EXPECT_EQ(evalCicpTransfer(2u, unsupported), UHDR_CT_UNSPECIFIED);
  EXPECT_FALSE(unsupported);

  // BT.709 (1) and BT.601 (6) must NOT silently map to sRGB.
  for (uint8_t non_srgb_tc : {uint8_t{1u}, uint8_t{6u}, uint8_t{4u}}) {
    EXPECT_EQ(evalCicpTransfer(non_srgb_tc, unsupported), UHDR_CT_UNSPECIFIED);
    EXPECT_TRUE(unsupported);
  }
}

TEST_F(IccHelperTest, InjectHagcUpgradesV2DisplayD65WtptAndSynthesizesBradfordChad) {
  static constexpr uint32_t kTAG_chad = SetFourByteTag('c', 'h', 'a', 'd');
  static constexpr uint32_t kTAG_sf32 = SetFourByteTag('s', 'f', '3', '2');
  static constexpr uint32_t kTAG_XYZType = SetFourByteTag('X', 'Y', 'Z', ' ');
  static constexpr uint32_t kTAG_scnr = SetFourByteTag('s', 'c', 'n', 'r');
  static constexpr uint32_t kTAG_mft2 = SetFourByteTag('m', 'f', 't', '2');

  auto makeXyzTag = [](int32_t x, int32_t y, int32_t z) {
    std::vector<uint8_t> d(20, 0u);
    writeBE32IccTest(d.data() + 0, kTAG_XYZType);
    writeBE32IccTest(d.data() + 4, 0u);
    writeBE32IccTest(d.data() + 8, static_cast<uint32_t>(x));
    writeBE32IccTest(d.data() + 12, static_cast<uint32_t>(y));
    writeBE32IccTest(d.data() + 16, static_cast<uint32_t>(z));
    return d;
  };

  auto buildV2Profile = [&](uint32_t profile_class, uint32_t pcs,
                            const std::vector<std::pair<uint32_t, std::vector<uint8_t>>>& tags) {
    const size_t table_end = sizeof(ICCHeader) + tags.size() * kICCTagTableEntrySize;
    size_t cur = table_end;
    std::vector<uint32_t> offs;
    for (const auto& t : tags) {
      offs.push_back(static_cast<uint32_t>(cur));
      cur += ALIGNM(t.second.size(), 4);
    }
    std::vector<uint8_t> prof(cur, 0u);
    ICCHeader hdr{};
    hdr.size = Endian_SwapBE32(static_cast<uint32_t>(cur));
    hdr.version = Endian_SwapBE32(0x02100000u);
    hdr.profile_class = Endian_SwapBE32(profile_class);
    hdr.pcs = Endian_SwapBE32(pcs);
    hdr.tag_count = Endian_SwapBE32(static_cast<uint32_t>(tags.size()));
    std::memcpy(prof.data(), &hdr, sizeof(hdr));
    for (size_t i = 0; i < tags.size(); ++i) {
      uint8_t* entry = prof.data() + sizeof(ICCHeader) + i * kICCTagTableEntrySize;
      writeBE32IccTest(entry + 0, tags[i].first);
      writeBE32IccTest(entry + 4, offs[i]);
      writeBE32IccTest(entry + 8, static_cast<uint32_t>(tags[i].second.size()));
      std::memcpy(prof.data() + offs[i], tags[i].second.data(), tags[i].second.size());
    }
    return prof;
  };

  const int32_t kD65X = float_round_to_fixed(0.95045471f);
  const int32_t kD65Y = float_round_to_fixed(1.0f);
  const int32_t kD65Z = float_round_to_fixed(1.08905029f);
  const int32_t kD50X = float_round_to_fixed(kD50_x);
  const int32_t kD50Y = float_round_to_fixed(kD50_y);
  const int32_t kD50Z = float_round_to_fixed(kD50_z);
  const std::vector<uint8_t> sample_hagc = {0x00u, 0x00u};

  // 1. macOS-style v2.1 display ('mntr') sRGB profile with D65 'wtpt' and no 'chad'.
  {
    std::vector<std::pair<uint32_t, std::vector<uint8_t>>> tags = {
        {kTAG_wtpt, makeXyzTag(kD65X, kD65Y, kD65Z)},
        {kTAG_rXYZ, makeXyzTag(0x6FA2, 0x38F5, 0x0390)},
        {kTAG_gXYZ, makeXyzTag(0x6299, 0xB785, 0x18DA)},
        {kTAG_bXYZ, makeXyzTag(0x24A0, 0x0F84, 0xB6CF)},
    };
    auto v2_prof = buildV2Profile(kDisplay_Profile, kXYZ_PCSSpace, tags);
    std::vector<uint8_t> out;
    ASSERT_TRUE(detail::injectHagcIntoRawIccProfile(v2_prof.data(), v2_prof.size(),
                                                       sample_hagc.data(), sample_hagc.size(), out));
    ASSERT_GE(out.size(), sizeof(ICCHeader));
    EXPECT_EQ(readBE32IccTest(out.data() + offsetof(ICCHeader, version)), 0x04400000u);

    // 'wtpt' must now be PCS-adapted D50.
    uint32_t wtpt_off = 0, wtpt_sz = 0;
    ASSERT_TRUE(findTagEntry(out.data(), out.size(), kTAG_wtpt, wtpt_off, wtpt_sz));
    ASSERT_EQ(wtpt_sz, kColorantTagSize);
    EXPECT_EQ(readBE32IccTest(out.data() + wtpt_off), kTAG_XYZType);
    EXPECT_EQ(static_cast<int32_t>(readBE32IccTest(out.data() + wtpt_off + 8)), kD50X);
    EXPECT_EQ(static_cast<int32_t>(readBE32IccTest(out.data() + wtpt_off + 12)), kD50Y);
    EXPECT_EQ(static_cast<int32_t>(readBE32IccTest(out.data() + wtpt_off + 16)), kD50Z);

    // 'chad' must be synthesized as a 44-byte 'sf32' Bradford D65->D50 matrix.
    uint32_t chad_off = 0, chad_sz = 0;
    ASSERT_TRUE(findTagEntry(out.data(), out.size(), kTAG_chad, chad_off, chad_sz));
    ASSERT_EQ(chad_sz, 44u);
    EXPECT_EQ(readBE32IccTest(out.data() + chad_off), kTAG_sf32);
    EXPECT_EQ(readBE32IccTest(out.data() + chad_off + 4), 0u);
    // Verify chad * D65 == D50 within fixed-point precision.
    double m[3][3] = {};
    for (int r = 0; r < 3; ++r) {
      for (int c = 0; c < 3; ++c) {
        m[r][c] = static_cast<double>(static_cast<int32_t>(
                      readBE32IccTest(out.data() + chad_off + 8 + (r * 3 + c) * 4))) /
                  65536.0;
      }
    }
    const double d65[3] = {static_cast<double>(kD65X) / 65536.0, 1.0,
                           static_cast<double>(kD65Z) / 65536.0};
    EXPECT_NEAR(m[0][0] * d65[0] + m[0][1] * d65[1] + m[0][2] * d65[2], kD50_x, 1e-4);
    EXPECT_NEAR(m[1][0] * d65[0] + m[1][1] * d65[1] + m[1][2] * d65[2], kD50_y, 1e-4);
    EXPECT_NEAR(m[2][0] * d65[0] + m[2][1] * d65[1] + m[2][2] * d65[2], kD50_z, 1e-4);
    EXPECT_EQ(IccHelper::readIccColorGamut(out.data(), out.size()), UHDR_CG_BT_709);
  }

  // 2. v2.1 display profile already carrying 'chad' upgrades 'wtpt' to D50 without duplicating 'chad'.
  {
    std::vector<uint8_t> existing_chad(44, 0u);
    writeBE32IccTest(existing_chad.data(), kTAG_sf32);
    writeBE32IccTest(existing_chad.data() + 8, 0x00010000u);
    writeBE32IccTest(existing_chad.data() + 24, 0x00010000u);
    writeBE32IccTest(existing_chad.data() + 40, 0x00010000u);
    auto v2_prof = buildV2Profile(
        kDisplay_Profile, kXYZ_PCSSpace,
        {{kTAG_wtpt, makeXyzTag(kD65X, kD65Y, kD65Z)}, {kTAG_chad, existing_chad}});
    std::vector<uint8_t> out;
    ASSERT_TRUE(detail::injectHagcIntoRawIccProfile(v2_prof.data(), v2_prof.size(),
                                                       sample_hagc.data(), sample_hagc.size(), out));
    // Tag count: wtpt + existing chad + HAGC = 3 (no duplicate chad).
    EXPECT_EQ(readBE32IccTest(out.data() + offsetof(ICCHeader, tag_count)), 3u);
    uint32_t wtpt_off = 0, wtpt_sz = 0;
    ASSERT_TRUE(findTagEntry(out.data(), out.size(), kTAG_wtpt, wtpt_off, wtpt_sz));
    EXPECT_EQ(static_cast<int32_t>(readBE32IccTest(out.data() + wtpt_off + 8)), kD50X);
  }

  // 3. v2.1 display profile already at D50 'wtpt' does not synthesize a redundant 'chad'.
  {
    auto v2_d50 = buildV2Profile(kDisplay_Profile, kXYZ_PCSSpace,
                                 {{kTAG_wtpt, makeXyzTag(kD50X, kD50Y, kD50Z)}});
    std::vector<uint8_t> out;
    ASSERT_TRUE(detail::injectHagcIntoRawIccProfile(v2_d50.data(), v2_d50.size(),
                                                       sample_hagc.data(), sample_hagc.size(), out));
    uint32_t off = 0, sz = 0;
    EXPECT_FALSE(findTagEntry(out.data(), out.size(), kTAG_chad, off, sz));
  }

  // 4. Non-display ('scnr') v2 profile preserves non-D50 'wtpt' without synthesizing 'chad'.
  {
    auto v2_scnr =
        buildV2Profile(kTAG_scnr, kXYZ_PCSSpace, {{kTAG_wtpt, makeXyzTag(kD65X, kD65Y, kD65Z)}});
    std::vector<uint8_t> out;
    ASSERT_TRUE(detail::injectHagcIntoRawIccProfile(
        v2_scnr.data(), v2_scnr.size(), sample_hagc.data(), sample_hagc.size(), out));
    uint32_t wtpt_off = 0, wtpt_sz = 0;
    ASSERT_TRUE(findTagEntry(out.data(), out.size(), kTAG_wtpt, wtpt_off, wtpt_sz));
    EXPECT_EQ(static_cast<int32_t>(readBE32IccTest(out.data() + wtpt_off + 8)), kD65X);
    uint32_t chad_off = 0, chad_sz = 0;
    EXPECT_FALSE(findTagEntry(out.data(), out.size(), kTAG_chad, chad_off, chad_sz));
  }

  // 5. Malformed v2 display 'wtpt' (non-positive XYZ) and v2 Lab-PCS 'mft2' LUT reject safely.
  {
    auto bad_wtpt =
        buildV2Profile(kDisplay_Profile, kXYZ_PCSSpace, {{kTAG_wtpt, makeXyzTag(0, kD65Y, kD65Z)}});
    std::vector<uint8_t> out;
    EXPECT_FALSE(detail::injectHagcIntoRawIccProfile(
        bad_wtpt.data(), bad_wtpt.size(), sample_hagc.data(), sample_hagc.size(), out));

    std::vector<uint8_t> dummy_mft2(48, 0u);
    writeBE32IccTest(dummy_mft2.data(), kTAG_mft2);
    auto v2_lab_lut = buildV2Profile(kDisplay_Profile, Signature_Lab,
                                     {{kTAG_A2B0, dummy_mft2}});
    EXPECT_FALSE(detail::injectHagcIntoRawIccProfile(
        v2_lab_lut.data(), v2_lab_lut.size(), sample_hagc.data(), sample_hagc.size(), out));
  }
}

TEST_F(IccHelperTest, iccPqA2B0AndB2A0Populated) {
  std::shared_ptr<DataStruct> icc = IccHelper::writeIccProfile(UHDR_CT_PQ, UHDR_CG_BT_2100);
  ASSERT_NE(icc, nullptr);
  ASSERT_GT(icc->getLength(), kICCIdentifierSize + sizeof(ICCHeader));
  EXPECT_EQ(IccHelper::readIccColorGamut(icc->getData(), icc->getLength()), UHDR_CG_BT_2100);

  const uint8_t* prof = static_cast<const uint8_t*>(icc->getData()) + kICCIdentifierSize;
  const size_t prof_len = icc->getLength() - kICCIdentifierSize;

  uint32_t a2b0_off = 0, a2b0_sz = 0;
  ASSERT_TRUE(findTagEntry(prof, prof_len, kTAG_A2B0, a2b0_off, a2b0_sz));
  ASSERT_LE(a2b0_off, prof_len);
  ASSERT_LE(a2b0_sz, prof_len - a2b0_off);
  ASSERT_GE(a2b0_sz, 32u);
  const uint8_t* a2b0 = prof + a2b0_off;
  const size_t b_off = readBE32IccTest(a2b0 + 12);
  const size_t clut_off = readBE32IccTest(a2b0 + 24);
  const size_t a_off = readBE32IccTest(a2b0 + 28);

  constexpr size_t kCurvesBytes = 3u * 16u;
  constexpr size_t kClutHeaderBytes = 20u;
  constexpr size_t kClutTableBytes = 17u * 17u * 17u * 6u;
  ASSERT_LE(b_off, a2b0_sz);
  ASSERT_LE(kCurvesBytes, a2b0_sz - b_off);
  ASSERT_LE(clut_off, a2b0_sz);
  ASSERT_LE(kClutHeaderBytes + kClutTableBytes, a2b0_sz - clut_off);
  ASSERT_LE(a_off, a2b0_sz);
  ASSERT_LE(kCurvesBytes, a2b0_sz - a_off);

  for (size_t c = 0; c < 3; ++c) {
    EXPECT_EQ(readBE32IccTest(a2b0 + b_off + c * 16), kTAG_ParaCurveType);
    EXPECT_EQ(readBE32IccTest(a2b0 + a_off + c * 16), kTAG_ParaCurveType);
  }
  EXPECT_EQ(a2b0[clut_off + 0], 17u);
  EXPECT_EQ(a2b0[clut_off + 1], 17u);
  EXPECT_EQ(a2b0[clut_off + 2], 17u);
  EXPECT_EQ(a2b0[clut_off + 16], 2u);

  const size_t clut_data_off = clut_off + kClutHeaderBytes;
  auto read_lab_at = [&](size_t r, size_t g, size_t b, float& L_out, float& a_out, float& b_out) {
    const size_t entry_off = clut_data_off + ((r * 17u + g) * 17u + b) * 6u;
    const uint16_t l_u16 = (static_cast<uint16_t>(a2b0[entry_off + 0]) << 8) | a2b0[entry_off + 1];
    const uint16_t a_u16 = (static_cast<uint16_t>(a2b0[entry_off + 2]) << 8) | a2b0[entry_off + 3];
    const uint16_t b_u16 = (static_cast<uint16_t>(a2b0[entry_off + 4]) << 8) | a2b0[entry_off + 5];
    L_out = (l_u16 / 65535.0f) * 100.0f;
    a_out = (a_u16 / 65535.0f) * 255.0f - 128.0f;
    b_out = (b_u16 / 65535.0f) * 255.0f - 128.0f;
  };

  // Mid-gray PQ (0.5, 0.5, 0.5) at (8, 8, 8) decodes via pqInvOetf and tone-maps to ~L* 62.7.
  float L_mid = 0.0f, a_mid = 0.0f, b_mid = 0.0f;
  read_lab_at(8, 8, 8, L_mid, a_mid, b_mid);
  EXPECT_NEAR(L_mid, 62.7f, 0.5f);
  EXPECT_NEAR(a_mid, 0.0f, 1.0f);
  EXPECT_NEAR(b_mid, 0.0f, 1.0f);

  float L_black = 0.0f, a_black = 0.0f, b_black = 0.0f;
  read_lab_at(0, 0, 0, L_black, a_black, b_black);
  EXPECT_NEAR(L_black, 0.0f, 0.5f);

  float L_white = 0.0f, a_white = 0.0f, b_white = 0.0f;
  read_lab_at(16, 16, 16, L_white, a_white, b_white);
  EXPECT_NEAR(L_white, 100.0f, 0.5f);

  uint32_t b2a0_off = 0, b2a0_sz = 0;
  ASSERT_TRUE(findTagEntry(prof, prof_len, kTAG_B2A0, b2a0_off, b2a0_sz));
  ASSERT_LE(b2a0_off, prof_len);
  ASSERT_LE(b2a0_sz, prof_len - b2a0_off);
  ASSERT_GE(b2a0_sz, 32u + kCurvesBytes);
  const uint8_t* b2a0 = prof + b2a0_off;
  const size_t b2a0_b_off = readBE32IccTest(b2a0 + 12);
  ASSERT_LE(b2a0_b_off, b2a0_sz);
  ASSERT_LE(kCurvesBytes, b2a0_sz - b2a0_b_off);
  for (size_t c = 0; c < 3; ++c) {
    EXPECT_EQ(readBE32IccTest(b2a0 + b2a0_b_off + c * 16), kTAG_ParaCurveType);
  }
}

TEST_F(IccHelperTest, iccHlgTrcUsesInverseOetf) {
  const std::vector<uint8_t> sample_hagc = {0x00, 0x01, 0x02, 0x03};
  for (uhdr_color_gamut_t cg : {UHDR_CG_BT_709, UHDR_CG_DISPLAY_P3, UHDR_CG_BT_2100}) {
    for (bool with_hagc : {false, true}) {
      std::shared_ptr<DataStruct> icc =
          with_hagc
              ? IccHelper::writeIccProfile(UHDR_CT_HLG, cg, sample_hagc.data(), sample_hagc.size())
              : IccHelper::writeIccProfile(UHDR_CT_HLG, cg);
      ASSERT_NE(icc, nullptr);
      ASSERT_GT(icc->getLength(), kICCIdentifierSize + sizeof(ICCHeader));
      const uint8_t* prof = static_cast<const uint8_t*>(icc->getData()) + kICCIdentifierSize;
      const size_t prof_len = icc->getLength() - kICCIdentifierSize;

      for (uint32_t trc_sig : {kTAG_rTRC, kTAG_gTRC, kTAG_bTRC}) {
        uint32_t off = 0, sz = 0;
        ASSERT_TRUE(findTagEntry(prof, prof_len, trc_sig, off, sz));
        ASSERT_LE(off, prof_len);
        ASSERT_LE(sz, prof_len - off);
        constexpr uint32_t kExpectedTrcTableSize = 65u;
        ASSERT_GE(sz, 12u + kExpectedTrcTableSize * 2u);
        const uint8_t* tag = prof + off;
        EXPECT_EQ(readBE32IccTest(tag), kTAG_CurveType);
        EXPECT_EQ(readBE32IccTest(tag + 8), kExpectedTrcTableSize);

        auto entryAt = [&](uint32_t idx) {
          const uint16_t raw =
              (static_cast<uint16_t>(tag[12u + 2u * idx]) << 8) | tag[12u + 2u * idx + 1u];
          return static_cast<float>(raw) / 65535.0f;
        };
        EXPECT_NEAR(entryAt(0), 0.0f, 1e-4f);
        EXPECT_NEAR(entryAt(kExpectedTrcTableSize - 1u), 1.0f, 1e-4f);

        // Midpoint x = 0.5 (index 32 of 65): hlgInvOetf(0.5) = 1/12, tone-mapped for Lw=203 nits
        // -> ~0.1044 (not ~0.883 from the inverted hlgOetf direction).
        EXPECT_NEAR(entryAt((kExpectedTrcTableSize - 1u) / 2u), 0.1044f, 0.002f);

        float prev = -1.0f;
        for (uint32_t i = 0; i < kExpectedTrcTableSize; ++i) {
          const float cur = entryAt(i);
          EXPECT_GE(cur, prev);
          prev = cur;
        }
      }
    }
  }
}

}  // namespace ultrahdr
