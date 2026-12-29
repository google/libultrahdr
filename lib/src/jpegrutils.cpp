/*
 * Copyright 2022 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
 * https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
 * <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
 * option. This file may not be copied, modified, or distributed
 * except according to those terms.
 */

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

#include "ultrahdr/ultrahdrcommon.h"
#include "ultrahdr/jpegr.h"
#include "ultrahdr/jpegrutils.h"

#include "image_io/xml/xml_reader.h"
#include "image_io/xml/xml_writer.h"
#include "image_io/base/message_handler.h"
#include "image_io/xml/xml_element_rules.h"
#include "image_io/xml/xml_handler.h"
#include "image_io/xml/xml_rule.h"

using namespace photos_editing_formats::image_io;
using namespace std;

namespace ultrahdr {
/*
 * Helper function used for generating XMP metadata.
 *
 * @param prefix The prefix part of the name.
 * @param suffix The suffix part of the name.
 * @return A name of the form "prefix:suffix".
 */
static inline string Name(const string& prefix, const string& suffix) {
  std::stringstream ss;
  ss << prefix << ":" << suffix;
  return ss.str();
}

DataStruct::DataStruct(size_t s) {
  data = malloc(s);
  length = s;
  memset(data, 0, s);
  writePos = 0;
}

DataStruct::~DataStruct() {
  if (data != nullptr) {
    free(data);
  }
}

void* DataStruct::getData() { return data; }

size_t DataStruct::getLength() { return length; }

size_t DataStruct::getBytesWritten() { return writePos; }

bool DataStruct::write8(uint8_t value) {
  uint8_t v = value;
  return write(&v, 1);
}

bool DataStruct::write16(uint16_t value) {
  uint16_t v = value;
  return write(&v, 2);
}

bool DataStruct::write32(uint32_t value) {
  uint32_t v = value;
  return write(&v, 4);
}

bool DataStruct::write(const void* src, size_t size) {
  if (writePos + size > length) {
    ALOGE("Writing out of boundary: write position: %zd, size: %zd, capacity: %zd", writePos, size,
          length);
    return false;
  }
  memcpy((uint8_t*)data + writePos, src, size);
  writePos += size;
  return true;
}

/*
 * Helper function used for writing data to destination.
 */
uhdr_error_info_t Write(uhdr_compressed_image_t* destination, const void* source, size_t length,
                        size_t& position) {
  if (position + length > destination->capacity) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_MEM_ERROR;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "output buffer to store compressed data is too small: write position: %zd, size: %zd, "
             "capacity: %zd",
             position, length, destination->capacity);
    return status;
  }

  memcpy((uint8_t*)destination->data + sizeof(uint8_t) * position, source, length);
  position += length;
  return g_no_error;
}

// Extremely simple XML Handler - just searches for interesting elements
class XMPXmlHandler : public XmlHandler {
 public:
  XMPXmlHandler() : XmlHandler() {
    state = NotStrarted;
    versionFound = false;
    minContentBoostFound = false;
    maxContentBoostFound = false;
    gammaFound = false;
    offsetSdrFound = false;
    offsetHdrFound = false;
    hdrCapacityMinFound = false;
    hdrCapacityMaxFound = false;
    baseRenditionIsHdrFound = false;
    isApple = false;
  }

  enum ParseState { NotStrarted, Started, Done };

  virtual DataMatchResult StartElement(const XmlTokenContext& context) {
    string val;
    if (context.BuildTokenValue(&val)) {
      if (!val.compare(containerName)) {
        state = Started;
      } else if (state == Started) {
        if (val.find(kAppleMapVersion) != string::npos) {
          lastElementName = kAppleMapVersion;
        } else if (val.find(kAppleMapHeadroom) != string::npos) {
          lastElementName = kAppleMapHeadroom;
        } else {
          lastElementName = "Unknown";
        }
      } else {
        if (state != Done) {
          state = NotStrarted;
        }
      }
    }
    return context.GetResult();
  }

  virtual DataMatchResult FinishElement(const XmlTokenContext& context) {
    if (state == Started) {
      if (lastElementName.empty()) {
        state = Done;
        lastAttributeName = "";
      } else {
        lastElementName = "";
      }
    }
    return context.GetResult();
  }

  virtual DataMatchResult ElementContent(const XmlTokenContext& context) {
    string val;
    if (state == Started && !lastElementName.empty()) {
      if (context.BuildTokenValue(&val)) {
        if (!lastElementName.compare(kAppleMapVersion)) {
          versionStr = val;
          versionFound = true;
          isApple = true;
        } else if (!lastElementName.compare(kAppleMapHeadroom)) {
          maxContentBoostStr = val;
          maxContentBoostFound = true;
        }
      }
    }
    return context.GetResult();
  }

  virtual DataMatchResult AttributeName(const XmlTokenContext& context) {
    string val;
    if (state == Started) {
      if (context.BuildTokenValue(&val)) {
        if (!val.compare(versionAttrName)) {
          lastAttributeName = versionAttrName;
        } else if (!val.compare(maxContentBoostAttrName)) {
          lastAttributeName = maxContentBoostAttrName;
        } else if (!val.compare(minContentBoostAttrName)) {
          lastAttributeName = minContentBoostAttrName;
        } else if (!val.compare(gammaAttrName)) {
          lastAttributeName = gammaAttrName;
        } else if (!val.compare(offsetSdrAttrName)) {
          lastAttributeName = offsetSdrAttrName;
        } else if (!val.compare(offsetHdrAttrName)) {
          lastAttributeName = offsetHdrAttrName;
        } else if (!val.compare(hdrCapacityMinAttrName)) {
          lastAttributeName = hdrCapacityMinAttrName;
        } else if (!val.compare(hdrCapacityMaxAttrName)) {
          lastAttributeName = hdrCapacityMaxAttrName;
        } else if (!val.compare(baseRenditionIsHdrAttrName)) {
          lastAttributeName = baseRenditionIsHdrAttrName;
        } else {
          lastAttributeName = "";
        }
      }
    }
    return context.GetResult();
  }

  virtual DataMatchResult AttributeValue(const XmlTokenContext& context) {
    string val;
    if (state == Started) {
      if (context.BuildTokenValue(&val, true)) {
        if (!lastAttributeName.compare(versionAttrName)) {
          versionStr = val;
          versionFound = true;
        } else if (!lastAttributeName.compare(maxContentBoostAttrName)) {
          maxContentBoostStr = val;
          maxContentBoostFound = true;
        } else if (!lastAttributeName.compare(minContentBoostAttrName)) {
          minContentBoostStr = val;
          minContentBoostFound = true;
        } else if (!lastAttributeName.compare(gammaAttrName)) {
          gammaStr = val;
          gammaFound = true;
        } else if (!lastAttributeName.compare(offsetSdrAttrName)) {
          offsetSdrStr = val;
          offsetSdrFound = true;
        } else if (!lastAttributeName.compare(offsetHdrAttrName)) {
          offsetHdrStr = val;
          offsetHdrFound = true;
        } else if (!lastAttributeName.compare(hdrCapacityMinAttrName)) {
          hdrCapacityMinStr = val;
          hdrCapacityMinFound = true;
        } else if (!lastAttributeName.compare(hdrCapacityMaxAttrName)) {
          hdrCapacityMaxStr = val;
          hdrCapacityMaxFound = true;
        } else if (!lastAttributeName.compare(baseRenditionIsHdrAttrName)) {
          baseRenditionIsHdrStr = val;
          baseRenditionIsHdrFound = true;
        }
      }
    }
    return context.GetResult();
  }

  bool getVersion(string* version, bool* present) {
    if (state == Done) {
      *version = versionStr;
      *present = versionFound;
      return true;
    } else {
      return false;
    }
  }

  bool getMaxContentBoost(float* max_content_boost, bool* present) {
    if (state == Done) {
      *present = maxContentBoostFound;
      stringstream ss(maxContentBoostStr);
      float val;
      if (ss >> val) {
        *max_content_boost = exp2(val);
        return true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  }

  bool getMinContentBoost(float* min_content_boost, bool* present) {
    if (state == Done) {
      *present = minContentBoostFound;
      stringstream ss(minContentBoostStr);
      float val;
      if (ss >> val) {
        *min_content_boost = exp2(val);
        return true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  }

  bool getGamma(float* gamma, bool* present) {
    if (state == Done) {
      *present = gammaFound;
      stringstream ss(gammaStr);
      float val;
      if (ss >> val) {
        *gamma = val;
        return true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  }

  bool getOffsetSdr(float* offset_sdr, bool* present) {
    if (state == Done) {
      *present = offsetSdrFound;
      stringstream ss(offsetSdrStr);
      float val;
      if (ss >> val) {
        *offset_sdr = val;
        return true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  }

  bool getOffsetHdr(float* offset_hdr, bool* present) {
    if (state == Done) {
      *present = offsetHdrFound;
      stringstream ss(offsetHdrStr);
      float val;
      if (ss >> val) {
        *offset_hdr = val;
        return true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  }

  bool getHdrCapacityMin(float* hdr_capacity_min, bool* present) {
    if (state == Done) {
      *present = hdrCapacityMinFound;
      stringstream ss(hdrCapacityMinStr);
      float val;
      if (ss >> val) {
        *hdr_capacity_min = exp2(val);
        return true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  }

  bool getHdrCapacityMax(float* hdr_capacity_max, bool* present) {
    if (state == Done) {
      *present = hdrCapacityMaxFound;
      stringstream ss(hdrCapacityMaxStr);
      float val;
      if (ss >> val) {
        *hdr_capacity_max = exp2(val);
        return true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  }

  bool getBaseRenditionIsHdr(bool* base_rendition_is_hdr, bool* present) {
    if (state == Done) {
      *present = baseRenditionIsHdrFound;
      if (!baseRenditionIsHdrStr.compare("False")) {
        *base_rendition_is_hdr = false;
        return true;
      } else if (!baseRenditionIsHdrStr.compare("True")) {
        *base_rendition_is_hdr = true;
        return true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  }

  bool getIsApple() const { return isApple; }

 private:
  static const string containerName;

  static const string versionAttrName;
  string versionStr;
  bool versionFound;
  static const string maxContentBoostAttrName;
  string maxContentBoostStr;
  bool maxContentBoostFound;
  static const string minContentBoostAttrName;
  string minContentBoostStr;
  bool minContentBoostFound;
  static const string gammaAttrName;
  string gammaStr;
  bool gammaFound;
  static const string offsetSdrAttrName;
  string offsetSdrStr;
  bool offsetSdrFound;
  static const string offsetHdrAttrName;
  string offsetHdrStr;
  bool offsetHdrFound;
  static const string hdrCapacityMinAttrName;
  string hdrCapacityMinStr;
  bool hdrCapacityMinFound;
  static const string hdrCapacityMaxAttrName;
  string hdrCapacityMaxStr;
  bool hdrCapacityMaxFound;
  static const string baseRenditionIsHdrAttrName;
  string baseRenditionIsHdrStr;
  bool baseRenditionIsHdrFound;

  string lastAttributeName;
  string lastElementName;
  ParseState state;
  bool isApple;

  static const string kAppleMapVersion;
  static const string kAppleMapHeadroom;
};

// GContainer XMP constants - URI and namespace prefix
const string kRdfUri = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const string kAppleGainMapUri = "http://ns.apple.com/HDRGainMap/1.0/";
const string kApplePixelDataInfoUri = "http://ns.apple.com/pixeldatainfo/1.0/";
const string kContainerUri = "http://ns.google.com/photos/1.0/container/";
const string kContainerPrefix = "Container";

// GContainer XMP constants - element and attribute names
const string kConDirectory = Name(kContainerPrefix, "Directory");
const string kConItem = Name(kContainerPrefix, "Item");

// GContainer XMP constants - names for XMP handlers
const string XMPXmlHandler::containerName = "rdf:Description";
// Item XMP constants - URI and namespace prefix
const string kItemUri = "http://ns.google.com/photos/1.0/container/item/";
const string kItemPrefix = "Item";

// Item XMP constants - element and attribute names
const string kItemLength = Name(kItemPrefix, "Length");
const string kItemMime = Name(kItemPrefix, "Mime");
const string kItemSemantic = Name(kItemPrefix, "Semantic");

// Item XMP constants - element and attribute values
const string kSemanticPrimary = "Primary";
const string kSemanticGainMap = "GainMap";
const string kMimeImageJpeg = "image/jpeg";

// GainMap XMP constants - URI and namespace prefix
const string kGainMapUri = "http://ns.adobe.com/hdr-gain-map/1.0/";
const string kGainMapPrefix = "hdrgm";

// GainMap XMP constants - element and attribute names
const string kMapVersion = Name(kGainMapPrefix, "Version");
const string kMapGainMapMin = Name(kGainMapPrefix, "GainMapMin");
const string kMapGainMapMax = Name(kGainMapPrefix, "GainMapMax");
const string kMapGamma = Name(kGainMapPrefix, "Gamma");
const string kMapOffsetSdr = Name(kGainMapPrefix, "OffsetSDR");
const string kMapOffsetHdr = Name(kGainMapPrefix, "OffsetHDR");
const string kMapHDRCapacityMin = Name(kGainMapPrefix, "HDRCapacityMin");
const string kMapHDRCapacityMax = Name(kGainMapPrefix, "HDRCapacityMax");
const string kMapBaseRenditionIsHDR = Name(kGainMapPrefix, "BaseRenditionIsHDR");

// GainMap XMP constants - names for XMP handlers
const string XMPXmlHandler::versionAttrName = kMapVersion;
const string XMPXmlHandler::minContentBoostAttrName = kMapGainMapMin;
const string XMPXmlHandler::maxContentBoostAttrName = kMapGainMapMax;
const string XMPXmlHandler::gammaAttrName = kMapGamma;
const string XMPXmlHandler::offsetSdrAttrName = kMapOffsetSdr;
const string XMPXmlHandler::offsetHdrAttrName = kMapOffsetHdr;
const string XMPXmlHandler::hdrCapacityMinAttrName = kMapHDRCapacityMin;
const string XMPXmlHandler::hdrCapacityMaxAttrName = kMapHDRCapacityMax;
const string XMPXmlHandler::baseRenditionIsHdrAttrName = kMapBaseRenditionIsHDR;
const string XMPXmlHandler::kAppleMapVersion = "HDRGainMapVersion";
const string XMPXmlHandler::kAppleMapHeadroom = "HDRGainMapHeadroom";

static bool readU16(const uint8_t* data, size_t size, uint16_t* value, size_t* offset,
                    bool isBigEndian) {
  if (*offset > size || size - *offset < 2) return false;
  if (isBigEndian) {
    *value = (data[*offset] << 8) | data[*offset + 1];
  } else {
    *value = data[*offset] | (data[*offset + 1] << 8);
  }
  *offset += 2;
  return true;
}

static bool readU32(const uint8_t* data, size_t size, uint32_t* value, size_t* offset,
                    bool isBigEndian) {
  if (*offset > size || size - *offset < 4) return false;
  if (isBigEndian) {
    *value = (data[*offset] << 24) | (data[*offset + 1] << 16) | (data[*offset + 2] << 8) |
             data[*offset + 3];
  } else {
    *value = data[*offset] | (data[*offset + 1] << 8) | (data[*offset + 2] << 16) |
             (data[*offset + 3] << 24);
  }
  *offset += 4;
  return true;
}

static bool readS32(const uint8_t* data, size_t size, int32_t* value, size_t* offset,
                    bool isBigEndian) {
  uint32_t u;
  if (!readU32(data, size, &u, offset, isBigEndian)) return false;
  *value = (int32_t)u;
  return true;
}

// Resolves an offset stored in the EXIF data, relative to base, to an offset in
// the buffer. Fails if the result lies past the end of the buffer. Every offset
// read from the EXIF data must go through this, so that the sum never wraps.
static bool resolveOffset(size_t base, uint32_t relOffset, size_t size, size_t* offset) {
  if (base > size || relOffset > size - base) return false;
  *offset = base + relOffset;
  return true;
}

static bool matchBytes(const uint8_t* data, size_t size, size_t offset, const uint8_t* expected,
                       size_t expectedSize) {
  if (offset > size || size - offset < expectedSize) return false;
  return !memcmp(&data[offset], expected, expectedSize);
}

static bool getExifAppleHeadroom(const uint8_t* exif, size_t size, float* altHeadroom) {
  *altHeadroom = 0.0f;
  size_t offset = 0;

  // Find TIFF header offset
  if (size < 6 || memcmp(exif, "Exif\0\0", 6) != 0) {
    // Some EXIF blobs might not have the APP1 EXIF marker depending on where it
    // was extracted. Try to find the TIFF header by looking for II*\0 or MM\0*
    bool found = false;
    for (size_t i = 0; i + 4 <= size; i++) {
      if ((exif[i] == 'I' && exif[i + 1] == 'I' && exif[i + 2] == 0x2A && exif[i + 3] == 0) ||
          (exif[i] == 'M' && exif[i + 1] == 'M' && exif[i + 2] == 0 && exif[i + 3] == 0x2A)) {
        offset = i;
        found = true;
        break;
      }
    }
    if (!found) return false;
  } else {
    offset = 6;
  }

  if (offset + 4 > size) return false;
  bool isBigEndian = (exif[offset] == 'M');
  offset += 4;  // Skip the TIFF header.

  uint32_t offsetToIfd;
  if (!readU32(exif, size, &offsetToIfd, &offset, isBigEndian)) return false;

  const uint8_t appleMakerNotesHeader[] = {'A', 'p', 'p',  'l',  'e',  ' ', 'i',
                                           'O', 'S', 0x00, 0x00, 0x01, 'M', 'M'};
  const size_t appleMakerNotesHeaderSize = sizeof(appleMakerNotesHeader);
  bool inAppleMakerNotes = false;

  bool hasMaker33Or48 = false;
  double maker33 = 0.0;
  double maker48 = 0.0;

  int numIfds = 0;
  const int maxIfds = 3;  // Prevent infinite looping caused by malformed data.

  // Exif offset is relative to TIFF header
  const size_t tiffHeaderOffset = offset - 8;

  while (offsetToIfd != 0 && numIfds++ < maxIfds) {
    size_t ifdOffset;
    if (!resolveOffset(tiffHeaderOffset, offsetToIfd, size, &ifdOffset)) return false;
    offset = ifdOffset;
    bool offsetToNextIfdAlreadySet = false;

    uint16_t fieldCount;
    if (!readU16(exif, size, &fieldCount, &offset, isBigEndian)) return false;

    for (uint16_t field = 0; field < fieldCount; ++field) {
      uint16_t tagId;
      uint16_t dataFormat;
      uint32_t numComponents;
      uint32_t tagData;
      if (!readU16(exif, size, &tagId, &offset, isBigEndian)) return false;
      if (!readU16(exif, size, &dataFormat, &offset, isBigEndian)) return false;
      if (!readU32(exif, size, &numComponents, &offset, isBigEndian)) return false;
      if (!readU32(exif, size, &tagData, &offset, isBigEndian)) return false;

      if (tagId == 0x8769) {  // Exif Offset (offset to a sub IFD)
        offsetToIfd = tagData;
        offsetToNextIfdAlreadySet = true;
        break;
      } else if (tagId == 0x927c) {  // Maker Notes
        size_t makerNotesOffset;
        // The first IFD follows the header; its offset must fit in 32 bits too.
        if (tagData <= UINT32_MAX - appleMakerNotesHeaderSize &&
            resolveOffset(tiffHeaderOffset, tagData, size, &makerNotesOffset) &&
            matchBytes(exif, size, makerNotesOffset, appleMakerNotesHeader,
                       appleMakerNotesHeaderSize)) {
          offsetToIfd = tagData + (uint32_t)appleMakerNotesHeaderSize;
          inAppleMakerNotes = true;
          offsetToNextIfdAlreadySet = true;
          isBigEndian = true;  // Apple Maker Notes are always big endian.
          break;
        }
      } else if (inAppleMakerNotes && (tagId == 33 || tagId == 48) && dataFormat == 10) {
        // Offsets in the Apple Maker Notes are relative to the Maker Notes
        // header, which precedes their first IFD.
        if (ifdOffset < appleMakerNotesHeaderSize) return false;
        size_t tmpOffset;
        if (!resolveOffset(ifdOffset - appleMakerNotesHeaderSize, tagData, size, &tmpOffset)) {
          return false;
        }
        int32_t numerator;
        uint32_t denominator;
        if (!readS32(exif, size, &numerator, &tmpOffset, isBigEndian)) return false;
        if (!readU32(exif, size, &denominator, &tmpOffset, isBigEndian)) return false;
        if (denominator != 0) {
          const double v = (double)numerator / denominator;
          if (tagId == 33) {
            maker33 = v;
          } else {
            maker48 = v;
          }
          hasMaker33Or48 = true;
        }
      }
    }

    if (!offsetToNextIfdAlreadySet) {
      if (!readU32(exif, size, &offsetToIfd, &offset, isBigEndian)) return false;
    }
  }

  if (!hasMaker33Or48) {
    return false;
  }

  double stops;
  if (maker33 < 1.0) {
    if (maker48 <= 0.01) {
      stops = -20.0 * maker48 + 1.8;
    } else {
      stops = -0.101 * maker48 + 1.601;
    }
  } else {
    if (maker48 <= 0.01) {
      stops = -70.0 * maker48 + 3.0;
    } else {
      stops = -0.303 * maker48 + 2.303;
    }
  }

  *altHeadroom = pow(2.0, stops);
  return true;
}

uhdr_error_info_t getMetadataFromXMP(uint8_t* xmp_data, size_t xmp_size, uint8_t* exif_data,
                                     int exif_size, uhdr_gainmap_metadata_ext_t* metadata) {
  string nameSpace = "http://ns.adobe.com/xap/1.0/\0";

  if (xmp_size < nameSpace.size() + 2) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_ERROR;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "size of xmp block is expected to be atleast %zd bytes, received only %zd bytes",
             nameSpace.size() + 2, xmp_size);
    return status;
  }

  if (strncmp(reinterpret_cast<char*>(xmp_data), nameSpace.c_str(), nameSpace.size())) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_ERROR;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "mismatch in namespace of xmp block. Expected %s, Got %.*s", nameSpace.c_str(),
             (int)nameSpace.size(), reinterpret_cast<char*>(xmp_data));
    return status;
  }

  // Position the pointers to the start of XMP XML portion
  xmp_data += nameSpace.size() + 1;
  xmp_size -= nameSpace.size() + 1;
  XMPXmlHandler handler;

  // xml parser fails to parse packet header, wrapper. remove them before handing the data to
  // parser. if there is no packet header, do nothing otherwise go to the position of '<' without
  // '?' after it.
  size_t offset = 0;
  for (size_t i = 0; i < xmp_size - 1; ++i) {
    if (xmp_data[i] == '<') {
      if (xmp_data[i + 1] != '?') {
        offset = i;
        break;
      }
    }
  }
  xmp_data += offset;
  xmp_size -= offset;

  // If there is no packet wrapper, do nothing other wise go to the position of last '>' without '?'
  // before it.
  offset = 0;
  for (size_t i = xmp_size - 1; i >= 1; --i) {
    if (xmp_data[i] == '>') {
      if (xmp_data[i - 1] != '?') {
        offset = xmp_size - (i + 1);
        break;
      }
    }
  }
  xmp_size -= offset;

  // remove padding
  while (xmp_data[xmp_size - 1] != '>' && xmp_size > 1) {
    xmp_size--;
  }

  string str(reinterpret_cast<const char*>(xmp_data), xmp_size);
  MessageHandler msg_handler;
  unique_ptr<XmlRule> rule(new XmlElementRule);
  XmlReader reader(&handler, &msg_handler);
  reader.StartParse(std::move(rule));
  reader.Parse(str);
  reader.FinishParse();
  if (reader.HasErrors()) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_UNKNOWN_ERROR;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "xml parser returned with error");
    return status;
  }

  if (handler.getIsApple()) {
    metadata->version = kJpegrVersion;
    for (int c = 0; c < 3; ++c) {
      metadata->gamma[c] = 1.0f;
      metadata->min_content_boost[c] = 1.0f;
      metadata->offset_sdr[c] = 0.0f;
      metadata->offset_hdr[c] = 0.0f;
    }
    metadata->hdr_capacity_min = 1.0f;

    float max_content_boost;
    bool present = false;
    if (handler.getMaxContentBoost(&max_content_boost, &present) && present) {
      for (int c = 0; c < 3; ++c) {
        metadata->max_content_boost[c] = max_content_boost;
      }
      metadata->hdr_capacity_max = max_content_boost;
    } else if (exif_data != nullptr && exif_size > 0 &&
               getExifAppleHeadroom(exif_data, exif_size, &max_content_boost)) {
      for (int c = 0; c < 3; ++c) {
        metadata->max_content_boost[c] = max_content_boost;
      }
      metadata->hdr_capacity_max = max_content_boost;
    } else {
      uhdr_error_info_t status;
      status.error_code = UHDR_CODEC_ERROR;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail,
               "xml parse error, could not find attribute HDRGainMapHeadroom "
               "and Exif Headroom missing");
      return status;
    }

    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_OK;
    status.has_detail = 0;
    return status;
  }

  // Apply default values to any not-present fields, except for Version,
  // maxContentBoost, and hdrCapacityMax, which are required. Return false if
  // we encounter a present field that couldn't be parsed, since this
  // indicates it is invalid (eg. string where there should be a float).
  bool present = false;
  if (!handler.getVersion(&metadata->version, &present) || !present) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_ERROR;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "xml parse error, could not find attribute %s",
             kMapVersion.c_str());
    return status;
  }
  if (!handler.getMaxContentBoost(&metadata->max_content_boost[0], &present) || !present) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_ERROR;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "xml parse error, could not find attribute %s",
             kMapGainMapMax.c_str());
    return status;
  }
  if (!handler.getHdrCapacityMax(&metadata->hdr_capacity_max, &present) || !present) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_ERROR;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "xml parse error, could not find attribute %s",
             kMapHDRCapacityMax.c_str());
    return status;
  }
  if (!handler.getMinContentBoost(&metadata->min_content_boost[0], &present)) {
    if (present) {
      uhdr_error_info_t status;
      status.error_code = UHDR_CODEC_ERROR;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail, "xml parse error, unable to parse attribute %s",
               kMapGainMapMin.c_str());
      return status;
    }
    metadata->min_content_boost[0] = 1.0f;
  }
  if (!handler.getGamma(&metadata->gamma[0], &present)) {
    if (present) {
      uhdr_error_info_t status;
      status.error_code = UHDR_CODEC_ERROR;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail, "xml parse error, unable to parse attribute %s",
               kMapGamma.c_str());
      return status;
    }
    metadata->gamma[0] = 1.0f;
  }
  if (!handler.getOffsetSdr(&metadata->offset_sdr[0], &present)) {
    if (present) {
      uhdr_error_info_t status;
      status.error_code = UHDR_CODEC_ERROR;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail, "xml parse error, unable to parse attribute %s",
               kMapOffsetSdr.c_str());
      return status;
    }
    metadata->offset_sdr[0] = 1.0f / 64.0f;
  }
  if (!handler.getOffsetHdr(&metadata->offset_hdr[0], &present)) {
    if (present) {
      uhdr_error_info_t status;
      status.error_code = UHDR_CODEC_ERROR;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail, "xml parse error, unable to parse attribute %s",
               kMapOffsetHdr.c_str());
      return status;
    }
    metadata->offset_hdr[0] = 1.0f / 64.0f;
  }
  if (!handler.getHdrCapacityMin(&metadata->hdr_capacity_min, &present)) {
    if (present) {
      uhdr_error_info_t status;
      status.error_code = UHDR_CODEC_ERROR;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail, "xml parse error, unable to parse attribute %s",
               kMapHDRCapacityMin.c_str());
      return status;
    }
    metadata->hdr_capacity_min = 1.0f;
  }

  bool base_rendition_is_hdr;
  if (!handler.getBaseRenditionIsHdr(&base_rendition_is_hdr, &present)) {
    if (present) {
      uhdr_error_info_t status;
      status.error_code = UHDR_CODEC_ERROR;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail, "xml parse error, unable to parse attribute %s",
               kMapBaseRenditionIsHDR.c_str());
      return status;
    }
    base_rendition_is_hdr = false;
  }
  if (base_rendition_is_hdr) {
    uhdr_error_info_t status;
    status.error_code = UHDR_CODEC_ERROR;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "hdr intent as base rendition is not supported");
    return status;
  }
  metadata->use_base_cg = true;
  std::fill_n(metadata->min_content_boost + 1, 2, metadata->min_content_boost[0]);
  std::fill_n(metadata->max_content_boost + 1, 2, metadata->max_content_boost[0]);
  std::fill_n(metadata->gamma + 1, 2, metadata->gamma[0]);
  std::fill_n(metadata->offset_hdr + 1, 2, metadata->offset_hdr[0]);
  std::fill_n(metadata->offset_sdr + 1, 2, metadata->offset_sdr[0]);

  return uhdr_validate_gainmap_metadata_descriptor(metadata);
}


/*
 * Computes 128-bit MD5 digest formatted as a 32-character uppercase hexadecimal GUID.
 *
 * Specification References:
 * 1. Adobe XMP Specification Part 3 (Storage in Files - ExtendedXMP in JPEG):
 *    https://developer.adobe.com/xmp/docs/XMPSpecifications/
 *    Mandates linking Extended XMP segments to Standard XMP using a 128-bit GUID computed
 *    as the MD5 message digest of the serialized Extended XMP payload.
 *
 * 2. IETF RFC 1321 (The MD5 Message-Digest Algorithm):
 *    https://www.ietf.org/rfc/rfc1321.txt
 */
std::string computeMd5Guid(const uint8_t* data, size_t len) {
  // Initial 128-bit chaining state registers (RFC 1321, Section 3.3)
  uint32_t h0 = 0x67452301;
  uint32_t h1 = 0xEFCDAB89;
  uint32_t h2 = 0x98BADCFE;
  uint32_t h3 = 0x10325476;

  // Additive constant table T[1..64] computed as floor(2^32 * abs(sin(i + 1))) (RFC 1321, Section 3.4 / Appendix A.3)
  static const uint32_t k[64] = {
      // Round 1
      0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
      0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
      // Round 2
      0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
      0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
      // Round 3
      0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
      0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
      // Round 4
      0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
      0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};

  // Per-round bitwise left rotation shift amounts S[1..64] (RFC 1321, Section 3.4)
  static const uint32_t r[64] = {
      // Round 1 shifts: 7, 12, 17, 22
      7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      // Round 2 shifts: 5, 9, 14, 20
      5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
      // Round 3 shifts: 4, 11, 16, 23
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      // Round 4 shifts: 6, 10, 15, 21
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};

  uint64_t bit_len = static_cast<uint64_t>(len) * 8;
  size_t padded_len = ((len + 8) / 64 + 1) * 64;
  std::vector<uint8_t> msg(padded_len, 0);
  if (len > 0) {
    memcpy(msg.data(), data, len);
  }
  msg[len] = 0x80;
  for (int i = 0; i < 8; ++i) {
    msg[padded_len - 8 + i] = static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFF);
  }

  for (size_t chunk = 0; chunk < padded_len; chunk += 64) {
    uint32_t w[16];
    for (int i = 0; i < 16; ++i) {
      w[i] = static_cast<uint32_t>(msg[chunk + i * 4]) |
             (static_cast<uint32_t>(msg[chunk + i * 4 + 1]) << 8) |
             (static_cast<uint32_t>(msg[chunk + i * 4 + 2]) << 16) |
             (static_cast<uint32_t>(msg[chunk + i * 4 + 3]) << 24);
    }

    uint32_t a = h0;
    uint32_t b = h1;
    uint32_t c = h2;
    uint32_t d = h3;

    for (int i = 0; i < 64; ++i) {
      uint32_t f, g;
      if (i < 16) {
        f = (b & c) | ((~b) & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | ((~d) & c);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) % 16;
      } else {
        f = c ^ (b | (~d));
        g = (7 * i) % 16;
      }
      uint32_t temp = d;
      d = c;
      c = b;
      uint32_t sum = a + f + k[i] + w[g];
      uint32_t rot = (sum << r[i]) | (sum >> (32 - r[i]));
      b = b + rot;
      a = temp;
    }

    h0 += a;
    h1 += b;
    h2 += c;
    h3 += d;
  }

  uint8_t digest[16];
  for (int i = 0; i < 4; ++i) {
    digest[i] = (h0 >> (i * 8)) & 0xFF;
    digest[4 + i] = (h1 >> (i * 8)) & 0xFF;
    digest[8 + i] = (h2 >> (i * 8)) & 0xFF;
    digest[12 + i] = (h3 >> (i * 8)) & 0xFF;
  }

  char hex[33];
  for (int i = 0; i < 16; ++i) {
    snprintf(hex + i * 2, 3, "%02X", digest[i]);
  }
  return std::string(hex, 32);
}

std::string generateStandardXmpWithExtendedGuid(const std::string& guid) {
  std::stringstream ss;
  photos_editing_formats::image_io::XmlWriter writer(ss);
  writer.StartWritingElement("x:xmpmeta");
  writer.WriteXmlns("x", "adobe:ns:meta/");
  writer.WriteAttributeNameAndValue("x:xmptk", "Adobe XMP Core 5.1.2");
  writer.StartWritingElement("rdf:RDF");
  writer.WriteXmlns("rdf", "http://www.w3.org/1999/02/22-rdf-syntax-ns#");
  writer.StartWritingElement("rdf:Description");
  writer.WriteXmlns("xmpNote", "http://ns.adobe.com/xmp/note/");
  writer.WriteAttributeNameAndValue("xmpNote:HasExtendedXMP", guid);
  writer.FinishWriting();
  return ss.str();
}
namespace {

constexpr size_t kNoXmpElement = (std::numeric_limits<size_t>::max)();
constexpr char kSyntheticOpen[] = "<XmpMergeRoot>";
constexpr char kSyntheticClose[] = "</XmpMergeRoot>";
constexpr size_t kSyntheticOffset = sizeof(kSyntheticOpen) - 1;
constexpr char kXmpNoteUri[] = "http://ns.adobe.com/xmp/note/";
constexpr char kXmlNamespaceUri[] = "http://www.w3.org/XML/1998/namespace";

bool IsXmlWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view TrimTrailingNulls(std::string_view xmp) {
  while (!xmp.empty() && xmp.back() == '\0') xmp.remove_suffix(1);
  return xmp;
}

bool FindXmlMarkupEnd(const string& xml, size_t begin, size_t* end) {
  char quote = 0;
  for (size_t pos = begin; pos < xml.size(); ++pos) {
    const char c = xml[pos];
    if (quote != 0) {
      if (c == quote) quote = 0;
    } else if (c == '\'' || c == '"') {
      quote = c;
    } else if (c == '>') {
      *end = pos + 1;
      return true;
    }
  }
  return false;
}

struct XmpAttributeSpan {
  string qualified_name;
  string value;
  string uri;
  string local_name;
  size_t name_begin = 0;
  size_t value_begin = 0;
  size_t value_end = 0;
  bool namespace_declaration = false;
};

struct XmpNamespaceDeclaration {
  string prefix;
  string uri;
};

struct XmpElementSpan {
  string qualified_name;
  string uri;
  string local_name;
  vector<XmpNamespaceDeclaration> namespace_declarations;
  vector<XmpAttributeSpan> attributes;
  size_t parent = kNoXmpElement;
  size_t start_begin = 0;
  size_t end_begin = 0;
  size_t end_end = 0;
  bool self_closing = false;
};

class XmpMergeXmlHandler : public XmlHandler {
 public:
  explicit XmpMergeXmlHandler(const string& xml) : xml_(xml) {}

  DataMatchResult StartElement(const XmlTokenContext& context) override {
    if (!FinalizePendingElement()) valid_ = false;
    pending_name_.clear();
    pending_attributes_.clear();
    pending_attribute_index_ = kNoXmpElement;
    pending_name_begin_ = context.GetTokenRange().GetBegin();
    if (!context.BuildTokenValue(&pending_name_)) valid_ = false;
    pending_element_ = true;
    return context.GetResult();
  }

  DataMatchResult AttributeName(const XmlTokenContext& context) override {
    if (!pending_element_ || pending_attribute_index_ != kNoXmpElement) {
      valid_ = false;
      return context.GetResult();
    }
    XmpAttributeSpan attribute;
    attribute.name_begin = context.GetTokenRange().GetBegin();
    if (!context.BuildTokenValue(&attribute.qualified_name)) valid_ = false;
    pending_attributes_.push_back(std::move(attribute));
    pending_attribute_index_ = pending_attributes_.size() - 1;
    return context.GetResult();
  }

  DataMatchResult AttributeValue(const XmlTokenContext& context) override {
    if (!pending_element_ || pending_attribute_index_ == kNoXmpElement) {
      valid_ = false;
      return context.GetResult();
    }
    XmpAttributeSpan& attribute = pending_attributes_[pending_attribute_index_];
    if (!context.BuildTokenValue(&attribute.value, true)) valid_ = false;
    attribute.value_begin = context.GetTokenRange().GetBegin() + 1;
    attribute.value_end = context.GetTokenRange().GetEnd();
    pending_attribute_index_ = kNoXmpElement;
    return context.GetResult();
  }

  DataMatchResult FinishElement(const XmlTokenContext& context) override {
    const bool had_pending_element = pending_element_;
    if (!FinalizePendingElement()) valid_ = false;
    if (!context.GetTokenRange().IsValid()) {
      if (!had_pending_element || !last_element_was_self_closing_) valid_ = false;
      last_element_was_self_closing_ = false;
      return context.GetResult();
    }

    string closing_name;
    if (!context.BuildTokenValue(&closing_name)) valid_ = false;
    if (stack_.empty()) {
      valid_ = false;
      return context.GetResult();
    }
    XmpElementSpan& element = elements_[stack_.back()];
    const size_t close_name_begin = context.GetTokenRange().GetBegin();
    const size_t close_begin = xml_.rfind('<', close_name_begin);
    size_t close_end = 0;
    if (close_begin == string::npos || !FindXmlMarkupEnd(xml_, close_begin, &close_end) ||
        closing_name != element.qualified_name) {
      valid_ = false;
    } else {
      element.end_begin = close_begin;
      element.end_end = close_end;
      stack_.pop_back();
      if (stack_.empty()) root_closed_ = true;
    }
    return context.GetResult();
  }

  DataMatchResult ElementContent(const XmlTokenContext& context) override {
    if (!FinalizePendingElement()) valid_ = false;
    if (!stack_.empty() && stack_.back() == root_index_) {
      string value;
      if (!context.BuildTokenValue(&value) || !IsOuterWhitespace(value)) valid_ = false;
    }
    return context.GetResult();
  }

  DataMatchResult Comment(const XmlTokenContext& context) override {
    if (!FinalizePendingElement()) valid_ = false;
    return context.GetResult();
  }

  DataMatchResult Cdata(const XmlTokenContext& context) override {
    if (!FinalizePendingElement()) valid_ = false;
    if (!stack_.empty() && stack_.back() == root_index_) valid_ = false;
    return context.GetResult();
  }

  DataMatchResult Pi(const XmlTokenContext& context) override {
    if (!FinalizePendingElement()) valid_ = false;
    return context.GetResult();
  }

  bool IsComplete() const {
    return valid_ && !pending_element_ && stack_.empty() && root_closed_ &&
           root_index_ != kNoXmpElement;
  }

  const vector<XmpElementSpan>& elements() const { return elements_; }
  size_t root_index() const { return root_index_; }

 private:
  bool LookupNamespace(size_t parent, const vector<XmpNamespaceDeclaration>& local,
                       const string& prefix, string* uri) const {
    for (auto it = local.rbegin(); it != local.rend(); ++it) {
      if (it->prefix == prefix) {
        *uri = it->uri;
        return true;
      }
    }
    for (size_t index = parent; index != kNoXmpElement; index = elements_[index].parent) {
      const vector<XmpNamespaceDeclaration>& declarations = elements_[index].namespace_declarations;
      for (auto it = declarations.rbegin(); it != declarations.rend(); ++it) {
        if (it->prefix == prefix) {
          *uri = it->uri;
          return true;
        }
      }
    }
    if (prefix == "xml") {
      *uri = kXmlNamespaceUri;
      return true;
    }
    if (prefix == "xmlns") {
      *uri = "http://www.w3.org/2000/xmlns/";
      return true;
    }
    return false;
  }

  bool IsOuterWhitespace(const string& value) const {
    size_t begin = 0;
    if (value.compare(0, 3, "\xef\xbb\xbf") == 0) begin = 3;
    for (; begin < value.size(); ++begin) {
      if (!IsXmlWhitespace(value[begin])) return false;
    }
    return true;
  }

  bool ResolveName(const string& qualified_name, size_t parent,
                   const vector<XmpNamespaceDeclaration>& local, bool attribute,
                   string* uri, string* local_name) const {
    const size_t colon = qualified_name.find(':');
    if (colon == string::npos) {
      *local_name = qualified_name;
      if (attribute) {
        uri->clear();
        return true;
      }
      if (!LookupNamespace(parent, local, "", uri)) uri->clear();
      return true;
    }
    if (colon == 0 || colon + 1 >= qualified_name.size() ||
        qualified_name.find(':', colon + 1) != string::npos) {
      return false;
    }
    const string prefix = qualified_name.substr(0, colon);
    if (!LookupNamespace(parent, local, prefix, uri)) return false;
    *local_name = qualified_name.substr(colon + 1);
    return true;
  }

  bool FinalizePendingElement() {
    if (!pending_element_) return true;
    if (pending_name_.empty() || pending_attribute_index_ != kNoXmpElement) {
      pending_element_ = false;
      return false;
    }
    const size_t start_begin = xml_.rfind('<', pending_name_begin_);
    size_t start_end = 0;
    if (start_begin == string::npos || !FindXmlMarkupEnd(xml_, start_begin, &start_end)) {
      pending_element_ = false;
      return false;
    }
    const size_t parent = stack_.empty() ? kNoXmpElement : stack_.back();
    vector<XmpNamespaceDeclaration> namespace_declarations;
    for (auto& attribute : pending_attributes_) {
      string prefix;
      if (attribute.qualified_name == "xmlns") {
        attribute.namespace_declaration = true;
      } else if (attribute.qualified_name.compare(0, 6, "xmlns:") == 0) {
        prefix = attribute.qualified_name.substr(6);
        if (prefix.empty() || prefix.find(':') != string::npos) {
          pending_element_ = false;
          return false;
        }
        attribute.namespace_declaration = true;
      } else {
        continue;
      }
      if (attribute.value.find('&') != string::npos) {
        pending_element_ = false;
        return false;
      }
      for (const XmpNamespaceDeclaration& declaration : namespace_declarations) {
        if (declaration.prefix == prefix) {
          pending_element_ = false;
          return false;
        }
      }
      namespace_declarations.push_back({prefix, attribute.value});
    }

    XmpElementSpan element;
    element.qualified_name = pending_name_;
    element.parent = parent;
    element.start_begin = start_begin;
    element.namespace_declarations = namespace_declarations;
    if (!ResolveName(element.qualified_name, parent, namespace_declarations, false, &element.uri,
                     &element.local_name)) {
      pending_element_ = false;
      return false;
    }
    for (auto& attribute : pending_attributes_) {
      if (!attribute.namespace_declaration &&
          !ResolveName(attribute.qualified_name, parent, namespace_declarations, true,
                       &attribute.uri, &attribute.local_name)) {
        pending_element_ = false;
        return false;
      }
      element.attributes.push_back(std::move(attribute));
    }
    size_t last = start_end - 1;
    while (last > start_begin && IsXmlWhitespace(xml_[last - 1])) --last;
    element.self_closing = last > start_begin && xml_[last - 1] == '/';
    element.end_begin = element.self_closing ? start_begin : 0;
    element.end_end = element.self_closing ? start_end : 0;
    elements_.push_back(std::move(element));
    const size_t index = elements_.size() - 1;
    if (parent == kNoXmpElement) {
      if (root_index_ != kNoXmpElement) {
        pending_element_ = false;
        return false;
      }
      root_index_ = index;
    }
    last_element_was_self_closing_ = elements_[index].self_closing;
    if (!elements_[index].self_closing) stack_.push_back(index);
    else if (stack_.empty()) root_closed_ = true;
    pending_element_ = false;
    return true;
  }

  const string& xml_;
  vector<XmpElementSpan> elements_;
  vector<size_t> stack_;
  size_t root_index_ = kNoXmpElement;
  bool root_closed_ = false;
  bool valid_ = true;
  bool pending_element_ = false;
  string pending_name_;
  size_t pending_name_begin_ = 0;
  vector<XmpAttributeSpan> pending_attributes_;
  size_t pending_attribute_index_ = kNoXmpElement;
  bool last_element_was_self_closing_ = false;
};

bool IsGainMapPropertyUri(const string& uri) {
  return uri == kContainerUri || uri == kItemUri || uri == kGainMapUri ||
         uri == kAppleGainMapUri || uri == kApplePixelDataInfoUri;
}

void WritePrimaryDescriptionElement(photos_editing_formats::image_io::XmlWriter* writer,
                                    bool write_rdf_xmlns, size_t secondary_image_length,
                                    uhdr_gainmap_metadata_ext_t& metadata,
                                    const string& extended_xmp_guid) {
  const vector<string> con_dir_seq({kConDirectory, string("rdf:Seq")});
  writer->StartWritingElement("rdf:Description");
  if (write_rdf_xmlns) writer->WriteXmlns("rdf", kRdfUri);
  writer->WriteXmlns(kContainerPrefix, kContainerUri);
  writer->WriteXmlns(kItemPrefix, kItemUri);
  writer->WriteXmlns(kGainMapPrefix, kGainMapUri);
  if (!extended_xmp_guid.empty()) {
    writer->WriteXmlns("xmpNote", kXmpNoteUri);
    writer->WriteAttributeNameAndValue("xmpNote:HasExtendedXMP", extended_xmp_guid);
  }
  writer->WriteAttributeNameAndValue(kMapVersion, metadata.version);
  writer->StartWritingElements(con_dir_seq);

  const size_t item_depth = writer->StartWritingElement("rdf:li");
  writer->WriteAttributeNameAndValue("rdf:parseType", "Resource");
  writer->StartWritingElement(kConItem);
  writer->WriteAttributeNameAndValue(kItemSemantic, kSemanticPrimary);
  writer->WriteAttributeNameAndValue(kItemMime, kMimeImageJpeg);
  writer->FinishWritingElementsToDepth(item_depth);

  writer->StartWritingElement("rdf:li");
  writer->WriteAttributeNameAndValue("rdf:parseType", "Resource");
  writer->StartWritingElement(kConItem);
  writer->WriteAttributeNameAndValue(kItemSemantic, kSemanticGainMap);
  writer->WriteAttributeNameAndValue(kItemMime, kMimeImageJpeg);
  writer->WriteAttributeNameAndValue(kItemLength, secondary_image_length);
  writer->FinishWriting();
}

struct ParsedXmpPacket {
  string parse_xml;
  unique_ptr<XmpMergeXmlHandler> handler;
  size_t rdf_root = kNoXmpElement;
  vector<size_t> all_descriptions;
  vector<size_t> primary_descriptions;
  const vector<XmpElementSpan>& elements() const { return handler->elements(); }
  size_t root_index() const { return handler->root_index(); }
};

bool ParseXmpPacket(std::string_view clean_xmp, ParsedXmpPacket* packet) {
  constexpr size_t kSyntheticCloseLen = sizeof(kSyntheticClose) - 1;
  if (clean_xmp.size() >
      (std::numeric_limits<size_t>::max)() - kSyntheticOffset - kSyntheticCloseLen) {
    return false;
  }
  packet->parse_xml.clear();
  packet->parse_xml.reserve(kSyntheticOffset + clean_xmp.size() + kSyntheticCloseLen);
  packet->parse_xml.append(kSyntheticOpen, kSyntheticOffset);
  packet->parse_xml.append(clean_xmp.data(), clean_xmp.size());
  packet->parse_xml.append(kSyntheticClose, kSyntheticCloseLen);
  packet->handler = std::make_unique<XmpMergeXmlHandler>(packet->parse_xml);
  MessageHandler message_handler;
  message_handler.SetMessageWriter(nullptr);
  unique_ptr<XmlRule> rule(new XmlElementRule);
  XmlReader reader(packet->handler.get(), &message_handler);
  if (!reader.StartParse(std::move(rule)) || !reader.Parse(packet->parse_xml) ||
      !reader.FinishParse() || reader.HasErrors() || !packet->handler->IsComplete()) {
    return false;
  }

  const vector<XmpElementSpan>& elements = packet->elements();
  const size_t synthetic_root = packet->root_index();
  size_t packet_root = kNoXmpElement;
  for (size_t index = 0; index < elements.size(); ++index) {
    if (elements[index].parent == synthetic_root) {
      if (packet_root != kNoXmpElement) return false;
      packet_root = index;
    }
  }
  if (packet_root == kNoXmpElement) return false;

  size_t rdf_root = kNoXmpElement;
  if (elements[packet_root].uri == kRdfUri && elements[packet_root].local_name == "RDF") {
    rdf_root = packet_root;
  } else if (elements[packet_root].local_name == "xmpmeta" &&
             elements[packet_root].uri == "adobe:ns:meta/") {
    for (size_t index = 0; index < elements.size(); ++index) {
      if (elements[index].parent == packet_root && elements[index].uri == kRdfUri &&
          elements[index].local_name == "RDF") {
        if (rdf_root != kNoXmpElement) return false;
        rdf_root = index;
      }
    }
  } else {
    return false;
  }
  if (rdf_root == kNoXmpElement) return false;

  packet->all_descriptions.clear();
  packet->primary_descriptions.clear();
  for (size_t index = 0; index < elements.size(); ++index) {
    const XmpElementSpan& element = elements[index];
    if (element.parent != rdf_root || element.uri != kRdfUri ||
        element.local_name != "Description") {
      continue;
    }
    packet->all_descriptions.push_back(index);
    bool has_about = false;
    bool about_empty = true;
    bool has_non_primary_id = false;
    for (const XmpAttributeSpan& attribute : element.attributes) {
      if (attribute.uri == kRdfUri && attribute.local_name == "about") {
        has_about = true;
        about_empty = attribute.value.empty();
      } else if (attribute.uri == kRdfUri &&
                 (attribute.local_name == "ID" || attribute.local_name == "nodeID")) {
        has_non_primary_id = true;
      }
    }
    if (!has_non_primary_id && (!has_about || about_empty)) {
      packet->primary_descriptions.push_back(index);
    }
  }
  packet->rdf_root = rdf_root;
  return true;
}

void ClassifyPrimaryDescription(const vector<XmpElementSpan>& elements, size_t desc_idx,
                                bool* has_removable, bool* has_user) {
  *has_removable = false;
  *has_user = false;
  for (const XmpAttributeSpan& attribute : elements[desc_idx].attributes) {
    if (attribute.namespace_declaration) continue;
    if (attribute.uri == kRdfUri && attribute.local_name == "about" && attribute.value.empty()) {
      continue;
    }
    if (IsGainMapPropertyUri(attribute.uri)) *has_removable = true;
    else *has_user = true;
  }
  for (const XmpElementSpan& child : elements) {
    if (child.parent != desc_idx) continue;
    if (IsGainMapPropertyUri(child.uri)) *has_removable = true;
    else *has_user = true;
  }
}

enum class PrimaryXmpKind { kStructural, kDescriptive, kOther };

PrimaryXmpKind ClassifyPrimaryXmp(const string& xml, bool moving_descriptions = false) {
  ParsedXmpPacket packet;
  if (!ParseXmpPacket(xml, &packet)) return PrimaryXmpKind::kOther;
  bool structural = false;
  bool descriptive = packet.all_descriptions.size() != packet.primary_descriptions.size();
  for (const auto& node : packet.elements()) {
    if (node.parent == packet.rdf_root &&
        (node.uri != kRdfUri || node.local_name != "Description")) {
      if (moving_descriptions) return PrimaryXmpKind::kOther;
      descriptive = true;
    }
  }
  for (size_t index : packet.primary_descriptions) {
    bool has_structure, has_properties;
    ClassifyPrimaryDescription(packet.elements(), index, &has_structure, &has_properties);
    structural = structural || has_structure;
    descriptive = descriptive || has_properties;
  }
  if (structural == descriptive) return PrimaryXmpKind::kOther;
  return structural ? PrimaryXmpKind::kStructural : PrimaryXmpKind::kDescriptive;
}

bool IsExtendedXmpGuid(const string& guid) {
  if (guid.size() != 32) return false;
  for (char value : guid) {
    if (!((value >= '0' && value <= '9') || (value >= 'A' && value <= 'F'))) return false;
  }
  return true;
}

bool ProcessExtendedXmpGuid(const string& xmp_data, const string* replacement_guid,
                            string* guid_out, string* rewritten_xmp) {
  if (guid_out != nullptr) guid_out->clear();
  if (replacement_guid != nullptr && rewritten_xmp == nullptr) return false;
  if (replacement_guid != nullptr && !replacement_guid->empty() &&
      !IsExtendedXmpGuid(*replacement_guid)) {
    return false;
  }

  const std::string_view clean_xmp = TrimTrailingNulls(xmp_data);
  if (clean_xmp.empty()) {
    if (rewritten_xmp != nullptr) rewritten_xmp->clear();
    return true;
  }

  ParsedXmpPacket pkt;
  if (!ParseXmpPacket(clean_xmp, &pkt)) return false;

  const vector<XmpElementSpan>& elements = pkt.elements();
  vector<pair<size_t, size_t>> edits;
  string found_guid;
  for (size_t description : pkt.primary_descriptions) {
    const XmpElementSpan& primary = elements[description];
    for (const XmpAttributeSpan& attribute : primary.attributes) {
      if (attribute.uri != kXmpNoteUri || attribute.local_name != "HasExtendedXMP") continue;
      if (!IsExtendedXmpGuid(attribute.value) ||
          (!found_guid.empty() && found_guid != attribute.value)) {
        return false;
      }
      found_guid = attribute.value;
      size_t remove_begin = attribute.name_begin;
      while (remove_begin > primary.start_begin &&
             IsXmlWhitespace(pkt.parse_xml[remove_begin - 1])) {
        --remove_begin;
      }
      if (replacement_guid != nullptr) {
        edits.emplace_back(
            replacement_guid->empty() ? remove_begin : attribute.value_begin,
            replacement_guid->empty() ? attribute.value_end : attribute.value_end - 1);
      }
    }

    for (size_t index = 0; index < elements.size(); ++index) {
      const XmpElementSpan& element = elements[index];
      if (element.parent != description || element.uri != kXmpNoteUri ||
          element.local_name != "HasExtendedXMP") {
        continue;
      }
      if (element.self_closing) return false;
      for (const XmpElementSpan& child : elements) {
        if (child.parent == index) return false;
      }
      size_t value_begin = 0;
      if (!FindXmlMarkupEnd(pkt.parse_xml, element.start_begin, &value_begin) ||
          element.end_begin < value_begin) {
        return false;
      }
      size_t value_end = element.end_begin;
      while (value_begin < value_end && IsXmlWhitespace(pkt.parse_xml[value_begin])) ++value_begin;
      while (value_end > value_begin && IsXmlWhitespace(pkt.parse_xml[value_end - 1])) --value_end;
      const string guid = pkt.parse_xml.substr(value_begin, value_end - value_begin);
      if (!IsExtendedXmpGuid(guid) || (!found_guid.empty() && found_guid != guid)) return false;
      found_guid = guid;
      size_t remove_begin = element.start_begin;
      while (remove_begin > primary.start_begin &&
             IsXmlWhitespace(pkt.parse_xml[remove_begin - 1])) {
        --remove_begin;
      }
      if (replacement_guid != nullptr) {
        edits.emplace_back(replacement_guid->empty() ? remove_begin : value_begin,
                           replacement_guid->empty() ? element.end_end : value_end);
      }
    }
  }

  if (guid_out != nullptr) *guid_out = found_guid;
  if (rewritten_xmp == nullptr || edits.empty() || *replacement_guid == found_guid) {
    if (rewritten_xmp != nullptr) rewritten_xmp->assign(clean_xmp.data(), clean_xmp.size());
    return true;
  }

  for (auto& [begin, end] : edits) {
    if (begin < kSyntheticOffset || end < begin || end - kSyntheticOffset > clean_xmp.size()) {
      return false;
    }
    begin -= kSyntheticOffset;
    end -= kSyntheticOffset;
  }
  sort(edits.begin(), edits.end());
  for (size_t index = 1; index < edits.size(); ++index) {
    if (edits[index].first < edits[index - 1].second) return false;
  }

  string rewritten;
  size_t cursor = 0;
  for (const auto& [begin, end] : edits) {
    rewritten.append(clean_xmp.data() + cursor, begin - cursor);
    if (!replacement_guid->empty()) rewritten.append(*replacement_guid);
    cursor = end;
  }
  rewritten.append(clean_xmp.data() + cursor, clean_xmp.size() - cursor);
  *rewritten_xmp = std::move(rewritten);
  return true;
}

bool CollectGainMapRemovals(const ParsedXmpPacket& pkt, size_t clean_size,
                            vector<pair<size_t, size_t>>* coalesced,
                            size_t* removed_descriptions) {
  coalesced->clear();
  *removed_descriptions = 0;

  const vector<XmpElementSpan>& elements = pkt.elements();
  vector<pair<size_t, size_t>> removals;
  for (const size_t description : pkt.primary_descriptions) {
    const XmpElementSpan& primary = elements[description];
    bool has_removable = false;
    bool has_user = false;
    ClassifyPrimaryDescription(elements, description, &has_removable, &has_user);
    if (!has_removable) continue;

    if (!has_user) {
      ++(*removed_descriptions);
      size_t remove_end = primary.end_end;
      while (remove_end < pkt.parse_xml.size() &&
             (pkt.parse_xml[remove_end] == '\n' || pkt.parse_xml[remove_end] == '\r')) {
        ++remove_end;
      }
      removals.emplace_back(primary.start_begin, remove_end);
      continue;
    }

    for (const XmpAttributeSpan& attribute : primary.attributes) {
      // Namespace bindings may still be used by retained descendants in a mixed description.
      if (!attribute.namespace_declaration && IsGainMapPropertyUri(attribute.uri)) {
        size_t attr_begin = attribute.name_begin;
        while (attr_begin > primary.start_begin &&
               IsXmlWhitespace(pkt.parse_xml[attr_begin - 1])) {
          --attr_begin;
        }
        removals.emplace_back(attr_begin, attribute.value_end);
      }
    }

    for (const XmpElementSpan& child : elements) {
      if (child.parent == description && IsGainMapPropertyUri(child.uri)) {
        size_t child_begin = child.start_begin;
        while (child_begin > primary.start_begin &&
               (pkt.parse_xml[child_begin - 1] == ' ' || pkt.parse_xml[child_begin - 1] == '\t')) {
          --child_begin;
        }
        size_t child_end = child.end_end;
        if (child_end + 1 < pkt.parse_xml.size() && pkt.parse_xml[child_end] == '\r' &&
            pkt.parse_xml[child_end + 1] == '\n') {
          child_end += 2;
        } else if (child_end < pkt.parse_xml.size() && pkt.parse_xml[child_end] == '\n') {
          child_end += 1;
        }
        removals.emplace_back(child_begin, child_end);
      }
    }
  }

  for (auto& [begin, end] : removals) {
    if (begin < kSyntheticOffset || end < begin) return false;
    begin -= kSyntheticOffset;
    end -= kSyntheticOffset;
    if (end > clean_size) return false;
  }
  sort(removals.begin(), removals.end());
  for (const auto& [begin, end] : removals) {
    if (!coalesced->empty() && begin <= coalesced->back().second) {
      coalesced->back().second = (std::max)(coalesced->back().second, end);
    } else {
      coalesced->emplace_back(begin, end);
    }
  }
  return true;
}

string MergePrimaryXmp(std::string_view existing_xmp, size_t secondary_image_length,
                       uhdr_gainmap_metadata_ext_t& metadata,
                       const string& extended_xmp_guid) {
  const std::string_view clean_xmp = TrimTrailingNulls(existing_xmp);
  ParsedXmpPacket pkt;
  if (!ParseXmpPacket(clean_xmp, &pkt)) return string();

  const vector<XmpElementSpan>& elements = pkt.elements();
  if (elements[pkt.rdf_root].self_closing ||
      elements[pkt.rdf_root].end_begin <= elements[pkt.rdf_root].start_begin ||
      elements[pkt.rdf_root].end_begin < kSyntheticOffset ||
      elements[pkt.rdf_root].end_begin - kSyntheticOffset > clean_xmp.size()) {
    return string();
  }

  vector<pair<size_t, size_t>> coalesced;
  size_t removed_descriptions = 0;
  if (!CollectGainMapRemovals(pkt, clean_xmp.size(), &coalesced, &removed_descriptions)) {
    return string();
  }

  const size_t insertion = elements[pkt.rdf_root].end_begin - kSyntheticOffset;
  for (const auto& [begin, end] : coalesced) {
    if (end > insertion) return string();
  }

  stringstream ss;
  photos_editing_formats::image_io::XmlWriter writer(ss);
  WritePrimaryDescriptionElement(&writer, true, secondary_image_length, metadata,
                                 extended_xmp_guid);
  string merged;
  size_t cursor = 0;
  for (const auto& [begin, end] : coalesced) {
    if (begin < cursor || end > insertion || end > clean_xmp.size()) return string();
    merged.append(clean_xmp.data() + cursor, begin - cursor);
    cursor = end;
  }
  merged.append(clean_xmp.data() + cursor, insertion - cursor);
  merged.append(ss.str());
  merged.push_back('\n');
  merged.append(clean_xmp.data() + insertion, clean_xmp.size() - insertion);
  return merged;
}

}  // namespace

bool getExtendedXmpGuidFromXmp(const string& xmp_data, string* guid) {
  if (guid == nullptr) return false;
  return ProcessExtendedXmpGuid(xmp_data, nullptr, guid, nullptr);
}

bool replaceExtendedXmpGuidInXmp(const string& xmp_data, const string& new_guid,
                                 string* rewritten_xmp) {
  if (rewritten_xmp == nullptr) return false;
  return ProcessExtendedXmpGuid(xmp_data, &new_guid, nullptr, rewritten_xmp);
}

std::string_view stripXmpApp1HeaderView(const void* data, size_t size, bool trim_trailing_nulls) {
  if (data == nullptr || size == 0) return {};
  constexpr std::string_view kXmpHeader = "http://ns.adobe.com/xap/1.0/";
  std::string_view view(static_cast<const char*>(data), size);
  if (view.size() >= kXmpHeader.size() && view.substr(0, kXmpHeader.size()) == kXmpHeader) {
    view.remove_prefix(kXmpHeader.size());
    if (!view.empty() && view.front() == '\0') {
      view.remove_prefix(1);
    }
  }
  return trim_trailing_nulls ? TrimTrailingNulls(view) : view;
}

uhdr_error_info_t prepareXmpForEncoding(const uhdr_mem_block_t* xmp, std::string* cleaned_xmp,
                                        size_t max_size) {
  uhdr_error_info_t status = g_no_error;
  if (cleaned_xmp == nullptr) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail, "cleaned_xmp output pointer is null");
    return status;
  }
  cleaned_xmp->clear();
  if (xmp == nullptr) return status;
  if (xmp->data == nullptr) {
    if (xmp->data_sz > 0) {
      status.error_code = UHDR_CODEC_INVALID_PARAM;
      status.has_detail = 1;
      snprintf(status.detail, sizeof status.detail, "received nullptr for xmp->data");
    }
    return status;
  }
  const std::string_view xml_view =
      stripXmpApp1HeaderView(xmp->data, xmp->data_sz, /*trim_trailing_nulls=*/true);
  if (xml_view.size() > max_size) {
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "xmp size %zu exceeds maximum supported size %zu", xml_view.size(), max_size);
    return status;
  }
  if (xml_view.empty()) return status;
  if (!stripGainMapFromXmp(xml_view, cleaned_xmp)) {
    cleaned_xmp->clear();
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "unable to parse or strip gain map metadata from XMP packet");
    return status;
  }
  if (cleaned_xmp->size() > max_size) {
    cleaned_xmp->clear();
    status.error_code = UHDR_CODEC_INVALID_PARAM;
    status.has_detail = 1;
    snprintf(status.detail, sizeof status.detail,
             "cleaned xmp size %zu exceeds maximum supported size %zu", cleaned_xmp->size(),
             max_size);
    return status;
  }
  return status;
}

bool stripGainMapFromXmp(std::string_view xmp_data, std::string* stripped_xmp) {
  if (stripped_xmp == nullptr) return false;
  const std::string_view clean_xmp = TrimTrailingNulls(xmp_data);
  if (clean_xmp.empty()) {
    stripped_xmp->clear();
    return true;
  }

  ParsedXmpPacket pkt;
  if (!ParseXmpPacket(clean_xmp, &pkt)) return false;

  vector<pair<size_t, size_t>> coalesced;
  size_t removed_descriptions = 0;
  if (!CollectGainMapRemovals(pkt, clean_xmp.size(), &coalesced, &removed_descriptions)) {
    return false;
  }

  if (!pkt.all_descriptions.empty() && removed_descriptions == pkt.all_descriptions.size()) {
    stripped_xmp->clear();
    return true;
  }
  if (coalesced.empty()) {
    stripped_xmp->assign(clean_xmp.data(), clean_xmp.size());
    return true;
  }

  string result;
  result.reserve(clean_xmp.size());
  size_t cursor = 0;
  for (const auto& [begin, end] : coalesced) {
    if (begin < cursor || end > clean_xmp.size()) return false;
    result.append(clean_xmp.data() + cursor, begin - cursor);
    cursor = end;
  }
  result.append(clean_xmp.data() + cursor, clean_xmp.size() - cursor);
  *stripped_xmp = std::move(result);
  return true;
}

static bool MergeXmpDescriptions(const std::string& standard_xmp, const std::string& extended_xmp,
                                 std::string* merged_xmp, bool retain_structure) {
  if (merged_xmp == nullptr) return false;
  const std::string_view clean_ext = TrimTrailingNulls(extended_xmp);

  string std_without_guid;
  string std_user_only;
  if (!replaceExtendedXmpGuidInXmp(standard_xmp, "", &std_without_guid)) return false;
  if (retain_structure) {
    std_user_only = std::move(std_without_guid);
  } else if (!stripGainMapFromXmp(std_without_guid, &std_user_only)) {
    return false;
  }
  if (std_user_only.empty()) {
    merged_xmp->assign(clean_ext.data(), clean_ext.size());
    return true;
  }

  ParsedXmpPacket std_pkt;
  if (!ParseXmpPacket(std_user_only, &std_pkt)) return false;

  const vector<XmpElementSpan>& std_elements = std_pkt.elements();
  vector<size_t> retained_descriptions;
  for (size_t desc_idx : std_pkt.all_descriptions) {
    const bool is_primary =
        std::find(std_pkt.primary_descriptions.begin(), std_pkt.primary_descriptions.end(),
                  desc_idx) != std_pkt.primary_descriptions.end();
    bool has_removable = false;
    bool has_user = false;
    if (is_primary) {
      ClassifyPrimaryDescription(std_elements, desc_idx, &has_removable, &has_user);
    }
    if (!is_primary || has_user || (retain_structure && has_removable))
      retained_descriptions.push_back(desc_idx);
  }

  if (retained_descriptions.empty()) {
    merged_xmp->assign(clean_ext.data(), clean_ext.size());
    return true;
  }
  if (clean_ext.empty()) {
    *merged_xmp = std_user_only;
    return true;
  }

  ParsedXmpPacket ext_pkt;
  if (!ParseXmpPacket(clean_ext, &ext_pkt)) return false;
  const vector<XmpElementSpan>& ext_elements = ext_pkt.elements();
  if (ext_elements[ext_pkt.rdf_root].self_closing ||
      ext_elements[ext_pkt.rdf_root].end_begin <= ext_elements[ext_pkt.rdf_root].start_begin) {
    return false;
  }
  size_t ext_rdf_open_end = 0;
  if (!FindXmlMarkupEnd(ext_pkt.parse_xml, ext_elements[ext_pkt.rdf_root].start_begin,
                        &ext_rdf_open_end) ||
      ext_rdf_open_end < kSyntheticOffset ||
      ext_rdf_open_end - kSyntheticOffset > clean_ext.size()) {
    return false;
  }

  // Collect ancestor namespace declarations and xml:* scoped attributes (e.g. xml:lang) in both
  // packets so moved <rdf:Description> elements retain their original XML context.
  auto find_ns = [](const vector<XmpNamespaceDeclaration>& list,
                    const string& prefix) -> const string* {
    for (const auto& d : list) {
      if (d.prefix == prefix) return &d.uri;
    }
    return nullptr;
  };
  auto collect_ancestor_ns = [&](const ParsedXmpPacket& pkt) {
    vector<XmpNamespaceDeclaration> result;
    for (size_t anc = pkt.rdf_root; anc != kNoXmpElement && anc != pkt.root_index();
         anc = pkt.elements()[anc].parent) {
      for (const auto& decl : pkt.elements()[anc].namespace_declarations) {
        if (!find_ns(result, decl.prefix)) result.push_back(decl);
      }
    }
    return result;
  };
  auto find_xml_attr = [](const vector<XmpAttributeSpan>& list,
                          const string& local_name) -> const string* {
    for (const auto& a : list) {
      if (!a.namespace_declaration && a.uri == kXmlNamespaceUri && a.local_name == local_name) {
        return &a.value;
      }
    }
    return nullptr;
  };
  auto collect_ancestor_xml_attrs = [&](const ParsedXmpPacket& pkt) {
    vector<XmpAttributeSpan> result;
    for (size_t anc = pkt.rdf_root; anc != kNoXmpElement && anc != pkt.root_index();
         anc = pkt.elements()[anc].parent) {
      for (const auto& attr : pkt.elements()[anc].attributes) {
        if (!attr.namespace_declaration && attr.uri == kXmlNamespaceUri &&
            !find_xml_attr(result, attr.local_name)) {
          result.push_back(attr);
        }
      }
    }
    return result;
  };
  auto format_xml_attr = [](const string& name, const string& value) {
    const char quote = (value.find('"') == string::npos) ? '"' : '\'';
    return string(" ") + name + "=" + quote + value + quote;
  };

  const vector<XmpNamespaceDeclaration> std_ancestor_ns = collect_ancestor_ns(std_pkt);
  const vector<XmpNamespaceDeclaration> ext_ancestor_ns = collect_ancestor_ns(ext_pkt);
  const vector<XmpAttributeSpan> std_ancestor_xml_attrs = collect_ancestor_xml_attrs(std_pkt);
  const vector<XmpAttributeSpan> ext_ancestor_xml_attrs = collect_ancestor_xml_attrs(ext_pkt);

  string descriptions_to_insert;
  for (size_t desc_idx : retained_descriptions) {
    const XmpElementSpan& desc = std_elements[desc_idx];
    size_t desc_open_end = 0;
    if (!FindXmlMarkupEnd(std_pkt.parse_xml, desc.start_begin, &desc_open_end) ||
        desc.end_end < desc.start_begin) {
      return false;
    }
    string extra_attrs;
    for (const auto& decl : std_ancestor_ns) {
      if (find_ns(desc.namespace_declarations, decl.prefix)) continue;
      const string* ext_uri = find_ns(ext_ancestor_ns, decl.prefix);
      if (!ext_uri || *ext_uri != decl.uri) {
        extra_attrs +=
            format_xml_attr(decl.prefix.empty() ? "xmlns" : "xmlns:" + decl.prefix, decl.uri);
      }
    }
    if (!find_ns(desc.namespace_declarations, "") && !find_ns(std_ancestor_ns, "")) {
      if (const string* ext_def = find_ns(ext_ancestor_ns, ""); ext_def && !ext_def->empty()) {
        extra_attrs += format_xml_attr("xmlns", "");
      }
    }
    for (const auto& xml_attr : std_ancestor_xml_attrs) {
      if (find_xml_attr(desc.attributes, xml_attr.local_name)) continue;
      const string* ext_val = find_xml_attr(ext_ancestor_xml_attrs, xml_attr.local_name);
      if (!ext_val || *ext_val != xml_attr.value) {
        extra_attrs += format_xml_attr("xml:" + xml_attr.local_name, xml_attr.value);
      }
    }
    if (!find_xml_attr(desc.attributes, "lang") && !find_xml_attr(std_ancestor_xml_attrs, "lang")) {
      if (const string* ext_lang = find_xml_attr(ext_ancestor_xml_attrs, "lang");
          ext_lang && !ext_lang->empty()) {
        extra_attrs += format_xml_attr("xml:lang", "");
      }
    }

    // Each moved description may inherit namespace declarations from the same ancestor.
    if (retain_structure && static_cast<uint64_t>(descriptions_to_insert.size()) +
                                    extra_attrs.size() + (desc.end_end - desc.start_begin) >
                                static_cast<uint64_t>(standard_xmp.size()) + extended_xmp.size()) {
      return false;
    }
    if (extra_attrs.empty()) {
      descriptions_to_insert.append(std_pkt.parse_xml, desc.start_begin,
                                    desc.end_end - desc.start_begin);
    } else {
      size_t insert_at = desc_open_end - 1;
      while (insert_at > desc.start_begin && IsXmlWhitespace(std_pkt.parse_xml[insert_at - 1])) {
        --insert_at;
      }
      if (insert_at > desc.start_begin && std_pkt.parse_xml[insert_at - 1] == '/') {
        --insert_at;
      }
      descriptions_to_insert.append(std_pkt.parse_xml, desc.start_begin,
                                    insert_at - desc.start_begin);
      descriptions_to_insert.append(extra_attrs);
      descriptions_to_insert.append(std_pkt.parse_xml, insert_at, desc.end_end - insert_at);
    }
  }

  const size_t insert_pos = ext_rdf_open_end - kSyntheticOffset;
  string result;
  result.reserve(clean_ext.size() + descriptions_to_insert.size());
  result.append(clean_ext.data(), insert_pos);
  result.append(descriptions_to_insert);
  result.append(clean_ext.data() + insert_pos, clean_ext.size() - insert_pos);
  *merged_xmp = std::move(result);
  return true;
}

bool mergeStandardAndExtendedXmp(const std::string& standard_xmp, const std::string& extended_xmp,
                                 std::string* merged_xmp) {
  return MergeXmpDescriptions(standard_xmp, extended_xmp, merged_xmp, false);
}

bool resolveLinkedPrimaryXmp(const std::string& standard, const std::string& extension,
                             std::string* resolved) {
  return ClassifyPrimaryXmp(standard, /*moving_descriptions=*/true) == PrimaryXmpKind::kDescriptive &&
         mergeStandardAndExtendedXmp(standard, extension, resolved) &&
         ClassifyPrimaryXmp(*resolved) == PrimaryXmpKind::kDescriptive;
}

bool mergePrimaryXmpPair(const std::string& first, const std::string& second, std::string* output) {
  const auto first_kind = ClassifyPrimaryXmp(first);
  const auto second_kind = ClassifyPrimaryXmp(second);
  if (first_kind == PrimaryXmpKind::kStructural && second_kind == PrimaryXmpKind::kDescriptive) {
    return MergeXmpDescriptions(first, second, output, true);
  }
  if (second_kind == PrimaryXmpKind::kStructural && first_kind == PrimaryXmpKind::kDescriptive) {
    return MergeXmpDescriptions(second, first, output, true);
  }
  return false;
}

string generateXmpForPrimaryImage(size_t secondary_image_length,
                                  uhdr_gainmap_metadata_ext_t& metadata,
                                  uhdr_mem_block_t* user_xmp,
                                  const std::string& extended_xmp_guid) {
  if (user_xmp != nullptr && user_xmp->data != nullptr && user_xmp->data_sz > 0) {
    const std::string_view existing_xmp =
        stripXmpApp1HeaderView(user_xmp->data, user_xmp->data_sz, /*trim_trailing_nulls=*/true);
    if (!existing_xmp.empty()) {
      return MergePrimaryXmp(existing_xmp, secondary_image_length, metadata, extended_xmp_guid);
    }
  }

  std::stringstream ss;
  photos_editing_formats::image_io::XmlWriter writer(ss);
  writer.StartWritingElement("x:xmpmeta");
  writer.WriteXmlns("x", "adobe:ns:meta/");
  writer.WriteAttributeNameAndValue("x:xmptk", "Adobe XMP Core 5.1.2");
  writer.StartWritingElement("rdf:RDF");
  writer.WriteXmlns("rdf", kRdfUri);
  WritePrimaryDescriptionElement(&writer, false, secondary_image_length, metadata,
                                 extended_xmp_guid);
  return ss.str();
}

string generateXmpForSecondaryImage(uhdr_gainmap_metadata_ext_t& metadata) {
  const vector<string> kConDirSeq({kConDirectory, string("rdf:Seq")});

  std::stringstream ss;
  photos_editing_formats::image_io::XmlWriter writer(ss);
  writer.StartWritingElement("x:xmpmeta");
  writer.WriteXmlns("x", "adobe:ns:meta/");
  writer.WriteAttributeNameAndValue("x:xmptk", "Adobe XMP Core 5.1.2");
  writer.StartWritingElement("rdf:RDF");
  writer.WriteXmlns("rdf", "http://www.w3.org/1999/02/22-rdf-syntax-ns#");
  writer.StartWritingElement("rdf:Description");
  writer.WriteAttributeNameAndValue("rdf:about", "");
  writer.WriteXmlns(kGainMapPrefix, kGainMapUri);
  writer.WriteAttributeNameAndValue(kMapVersion, metadata.version);
  writer.WriteAttributeNameAndValue(kMapGainMapMin, log2(metadata.min_content_boost[0]));
  writer.WriteAttributeNameAndValue(kMapGainMapMax, log2(metadata.max_content_boost[0]));
  writer.WriteAttributeNameAndValue(kMapGamma, metadata.gamma[0]);
  writer.WriteAttributeNameAndValue(kMapOffsetSdr, metadata.offset_sdr[0]);
  writer.WriteAttributeNameAndValue(kMapOffsetHdr, metadata.offset_hdr[0]);
  writer.WriteAttributeNameAndValue(kMapHDRCapacityMin, log2(metadata.hdr_capacity_min));
  writer.WriteAttributeNameAndValue(kMapHDRCapacityMax, log2(metadata.hdr_capacity_max));
  writer.WriteAttributeNameAndValue(kMapBaseRenditionIsHDR, "False");
  writer.FinishWriting();

  return ss.str();
}

}  // namespace ultrahdr
