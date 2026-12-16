#!/usr/bin/env python3
# Copyright 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""Structured seed generator for ultrahdr_container_fuzzer.

Emits structurally-valid ISOBMFF skeletons of Ultra HDR HEIF/AVIF files
(brand 'tmap', meta box, base + gain map image items, 'tmap' item carrying an
ISO 21496-1 gain map metadata blob, 'dimg' reference from tmap to
[primary, gainmap]) so that mutation-based fuzzing can reach libultrahdr's
container parsing paths. Random bytes cannot produce this hierarchy, which is
why the corpus is generated here (run from ossfuzz.sh) instead of relied upon
from mutation alone.

Codestream notes:
- avif_valid_gainmap_pq carries real AV1 codestreams (embedded below), making
  it a fully decodable Ultra HDR AVIF image: base decode, gain map decode,
  ISO 21496-1 metadata parsing and gain map application all succeed. Its
  trailer requests PQ output so the gain map gets applied; increasing the
  trailer's display-boost byte visibly brightens the decoded pixels.
- Every other seed carries placeholder codestreams (valid temporal delimiter +
  sequence header OBU prefix, dummy payload). These skeletons are structurally
  valid at the container level but fail codestream decoding, which is fine for
  exercising the parsing paths ahead of the codec.

Each seed ends with a three-byte trailer consumed by the harness from the END
of the buffer (FuzzedDataProvider consumes integrals from the back): the last
byte selects decode mode, the one before it the output colour transfer
(UHDR_CT_* value), and the one before that the max display boost.

Usage: generate_container_seeds.py <output-dir>
"""

import os
import struct
import sys

# UHDR_CT_* values the harness' pickDecodeControls() maps into
# uhdr_color_transfer_t; only the two values used by the seeds are listed.
CT_PQ = 2
CT_SRGB = 3

# Real AV1 codestreams (low-overhead bitstream format), 64x64, encoded with
# aomenc --obu. The base is a 4:2:0 luma gradient; the gain map is a monochrome
# left-to-right gradient with values >= 128, i.e. only positive log2 content
# boosts, so applying it with a display boost > 1.0 brightens the image.
BASE_CODESTREAM = bytes.fromhex(
    "12000a0618157ffdb0083220180000005165c00028b27c5a9e5486d17e0d7fe5"
    "27134b2e19024e2a2e636b40")
GAINMAP_CODESTREAM = bytes.fromhex(
    "12000a0618157ffdb44032131800000140003ad7439cbac18e75a2641b40d3")

# Placeholder codestreams: temporal delimiter + sequence header OBUs followed
# by a truncated, all-zero frame payload. Parsers reject them late enough to
# have walked the whole container structure first.
DUMMY_BASE_CODESTREAM = (b"\x12\x00\x0a\x0a\x00\x00\x00\x24\xaa\xfb\x00\x00\x00\x3d\x13\x00"
                         + bytes(64))
DUMMY_GAINMAP_CODESTREAM = (b"\x12\x00\x0a\x0a\x00\x00\x00\x24\xaa\xfc\x00\x00\x00\x3d\x13\x00"
                            + bytes(48))


def box(btype: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + btype + payload


def fullbox(btype: bytes, version: int, flags: int, payload: bytes) -> bytes:
    return box(btype, struct.pack(">B", version) + struct.pack(">I", flags)[1:] + payload)


def fourcc(s: str) -> bytes:
    return s.encode("ascii")


def iso21496_metadata(multichannel: bool, use_base_cg: bool, backward: bool,
                      common_denominator: bool) -> bytes:
    """ISO/IEC 21496-1 gain map metadata blob, layout per
    uhdr_gainmap_metadata_frac::decodeGainmapMetadata().

    Flag bits (see gainmapmetadata.h):
      bit 7 = multichannel, bit 6 = use base colour space,
      bit 2 = backward, bit 3 = common denominator (legacy layout).
    """
    channels = 3 if multichannel else 1
    flags = ((1 << 7) if multichannel else 0) | ((1 << 6) if use_base_cg else 0) \
        | ((1 << 2) if backward else 0) | ((1 << 3) if common_denominator else 0)
    out = struct.pack(">HHB", 0, 0, flags)  # min_version, writer_version, flags
    if common_denominator:
        # Legacy layout: one common D, then numerators only.
        out += struct.pack(">I", 1 << 8)  # common denominator
        out += struct.pack(">I", 1 << 8)  # base hdr headroom N
        out += struct.pack(">I", 16 << 8)  # alternate hdr headroom N
        for _ in range(channels):
            out += struct.pack(">i", -1 << 8)  # gain map min N
            out += struct.pack(">i", 1 << 12)  # gain map max N
            out += struct.pack(">I", 1 << 8)  # gamma N
            out += struct.pack(">i", 1 << 8)  # base offset N
            out += struct.pack(">i", 0)  # alternate offset N
    else:
        out += struct.pack(">I", 1 << 8) + struct.pack(">I", 1 << 8)  # base headroom N/D
        out += struct.pack(">I", 16 << 8) + struct.pack(">I", 1 << 8)  # alt headroom N/D
        for _ in range(channels):
            out += struct.pack(">iI", -1 << 8, 1 << 8)
            out += struct.pack(">iI", 1 << 12, 1 << 8)
            out += struct.pack(">iI", 1 << 8, 1 << 8)
            out += struct.pack(">iI", 1 << 8, 1 << 8)
            out += struct.pack(">iI", 0, 1 << 8)
    return out


def nclx_colr(primaries: int, transfer: int, matrix: int, full_range: bool) -> bytes:
    return box(b"colr", fourcc("nclx") + struct.pack(">HHHB", primaries, transfer,
                                                     matrix, 0x80 if full_range else 0))


def av1c(monochrome: bool = False) -> bytes:
    # minimal AV1DecoderConfigurationRecord (marker=1, version=1, seq_profile=0,
    # seq_level_idx=0, 8-bit). byte 2 encodes the chroma signalling:
    # 4:2:0 -> chroma_subsampling_x/y = 1; monochrome -> the monochrome flag
    # with the subsampling bits kept at 1 (0x1c), as FFmpeg writes it.
    subsampling = 0x1C if monochrome else 0x0C
    return box(b"av1C", bytes([0x81, 0x00, subsampling, 0x00]))


def hvcc() -> bytes:
    # minimal, spec-sized HEVCDecoderConfigurationRecord (23 bytes, the minimum
    # libheif accepts; the 13-byte variant previously emitted here is rejected
    # as malformed). configurationVersion=1, Main profile, level 1, 4:2:0
    # 8-bit, no parameter-set arrays.
    return box(b"hvcC", bytes([0x01,  # configurationVersion
                               0x01,  # profile_space/tier/profile_idc = Main
                               0x60, 0x00, 0x00, 0x00,  # compatibility flags
                               0x90, 0x00, 0x00, 0x00, 0x00, 0x00,  # constraint flags
                               0x1E,  # level_idc (level 1)
                               0xF0, 0x00,  # min_spatial_segmentation_idc
                               0xFC,  # parallelismType
                               0xFD,  # chromaFormat = 4:2:0
                               0xF8, 0xF8,  # bitDepthLuma / bitDepthChroma = 8
                               0x00, 0x00,  # avgFrameRate
                               0x0F,  # constantFrameRate/numLayers/nested/lengthSize-1
                               0x00]))  # numOfArrays


def build_iloc(locs: list) -> bytes:
    # offset_size=4, length_size=4, base_offset_size=0, index_size=0
    return fullbox(b"iloc", 0, 0,
                   bytes([0x44, 0x00]) + struct.pack(">H", len(locs)) + b"".join(locs))


def iloc_entry(item_id: int, offset: int, length: int) -> bytes:
    # construction_method=0 (file), data_reference_index=0, extent_count=1
    return struct.pack(">HHH", item_id, 0, 1) + struct.pack(">II", offset, length)


def build_container(codec: str, multichannel: bool, use_base_cg: bool, backward: bool,
                    common_denominator: bool, with_gainmap: bool, base_data: bytes = None,
                    gainmap_data: bytes = None, width: int = 64, height: int = 64) -> bytes:
    item_type = fourcc("av01") if codec == "avif" else fourcc("hvc1")
    major = fourcc("avif") if codec == "avif" else fourcc("heic")
    compat = [fourcc("mif1"), fourcc("miaf"), major]
    if with_gainmap:
        compat.append(fourcc("tmap"))
    ftyp = box(b"ftyp", major + struct.pack(">I", 0) + b"".join(compat))

    codestream_a = base_data if base_data is not None else DUMMY_BASE_CODESTREAM
    codestream_b = gainmap_data if gainmap_data is not None else DUMMY_GAINMAP_CODESTREAM
    metadata = iso21496_metadata(multichannel, use_base_cg, backward, common_denominator)
    # The tmap item data carries a one-byte version that libheif consumes
    # before handing the rest to the ISO 21496-1 metadata parser.
    tmap_data = bytes([0]) + metadata

    mdat_payload = codestream_a
    if with_gainmap:
        mdat_payload += codestream_b + tmap_data
    rel_a = 0
    rel_b = len(codestream_a)
    rel_m = rel_b + len(codestream_b)

    # ---- properties (ipco) ----
    # property indices: ispe=1, codec_prop_a=2, colr_base=3, colr_tmap=4,
    # codec_prop_b=5 (avif gain map images only, mono av1C)
    ispe = fullbox(b"ispe", 0, 0, struct.pack(">II", width, height))
    colr_base = nclx_colr(1, 13, 5, True)  # BT.709 / sRGB / BT.601, full range
    colr_tmap = nclx_colr(9, 16, 9, False)  # BT.2100 PQ, limited range
    if codec == "avif":
        codec_prop_a = av1c(monochrome=False)  # 4:2:0 colour image
        codec_prop_b = av1c(monochrome=True)  # 4:0:0 gain map image
    else:
        codec_prop_a = hvcc()
        codec_prop_b = codec_prop_a

    ipco_payload = ispe + codec_prop_a + colr_base + colr_tmap
    if codec == "avif" and with_gainmap:
        ipco_payload += codec_prop_b
    ipco = box(b"ipco", ipco_payload)

    def assoc(item_id: int, indices):
        payload = struct.pack(">H", item_id) + bytes([len(indices)])
        payload += bytes([(1 << 7) | i for i in indices])
        return payload

    # ipma property indices are 1-based
    gainmap_prop_indices = [1, 5, 3] if codec == "avif" else [1, 2, 3]
    ipma_entries = [assoc(1, [1, 2, 3])]
    if with_gainmap:
        ipma_entries.append(assoc(2, gainmap_prop_indices))
        # the 'tmap' derived item carries ispe + PQ colour properties
        ipma_entries.append(assoc(3, [1, 4]))
    ipma = fullbox(b"ipma", 0, 0,
                   struct.pack(">I", len(ipma_entries)) + b"".join(ipma_entries))
    iprp = box(b"iprp", ipco + ipma)

    # ---- item info ----
    def infe(item_id: int, itype: bytes, name: bytes) -> bytes:
        return fullbox(b"infe", 2, 0,
                       struct.pack(">HH", item_id, 0) + itype + name + b"\x00")

    entries = [infe(1, item_type, b"Color")]
    if with_gainmap:
        entries.append(infe(2, item_type, b"GMap"))
        entries.append(infe(3, fourcc("tmap"), b"GMapData"))
    iinf = fullbox(b"iinf", 0, 0, struct.pack(">H", len(entries)) + b"".join(entries))

    hdlr = fullbox(b"hdlr", 0, 0,
                   struct.pack(">I", 0) + fourcc("pict") + struct.pack(">III", 0, 0, 0) + b"\x00")
    pitm = fullbox(b"pitm", 0, 0, struct.pack(">H", 1))

    iref = b""
    if with_gainmap:
        # iref contains a SingleItemTypeReferenceBox 'dimg':
        # tmap item (3) --dimg--> [primary (1), gain map (2)]; libheif requires
        # exactly two references with the primary image listed first
        dimg = box(b"dimg", struct.pack(">HHHH", 3, 2, 1, 2))
        iref = fullbox(b"iref", 0, 0, dimg)

    # Build meta once with placeholder file offsets (iloc size is fixed), then
    # rewrite iloc with absolute offsets into the file (mdat payload start).
    n_items = 3 if with_gainmap else 1
    placeholder_locs = [iloc_entry(i + 1, 0, 1) for i in range(n_items)]
    meta_prefix = hdlr + pitm + iinf + iref + iprp
    meta_with_placeholder = fullbox(b"meta", 0, 0,
                                    meta_prefix + build_iloc(placeholder_locs))
    mdat_data_off = len(ftyp) + len(meta_with_placeholder) + 8

    locs = [iloc_entry(1, mdat_data_off + rel_a, len(codestream_a))]
    if with_gainmap:
        locs.append(iloc_entry(2, mdat_data_off + rel_b, len(codestream_b)))
        locs.append(iloc_entry(3, mdat_data_off + rel_m, len(tmap_data)))
    meta = fullbox(b"meta", 0, 0, meta_prefix + build_iloc(locs))
    assert len(meta) == len(meta_with_placeholder)

    mdat = box(b"mdat", mdat_payload)
    return ftyp + meta + mdat


def decode_trailer(out_ct: int, boost_byte: int = 0) -> bytes:
    """Trailer the harness consumes from the end of the input.

    The last byte selects decode mode (0 = decode container), the one before
    it the output colour transfer (UHDR_CT_* value), and the one before that
    the max display boost (byte value + 1).  All three must be present so the
    container reaches the decoder at its full declared size.
    """
    return bytes([boost_byte, out_ct, 0])


def main() -> None:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out_dir, exist_ok=True)

    variants = [
        # fully decodable Ultra HDR AVIF requesting PQ (HDR) output
        ("avif_valid_gainmap_pq", dict(codec="avif", multichannel=False, use_base_cg=False,
                                       backward=False, common_denominator=False,
                                       with_gainmap=True, base_data=BASE_CODESTREAM,
                                       gainmap_data=GAINMAP_CODESTREAM, out_ct=CT_PQ)),
        ("avif_mono", dict(codec="avif", multichannel=False, use_base_cg=False,
                           backward=False, common_denominator=False, with_gainmap=True,
                           out_ct=CT_SRGB)),
        ("avif_multi", dict(codec="avif", multichannel=True, use_base_cg=False,
                            backward=False, common_denominator=False, with_gainmap=True,
                            out_ct=CT_SRGB)),
        ("avif_common_denom", dict(codec="avif", multichannel=False, use_base_cg=False,
                                   backward=False, common_denominator=True, with_gainmap=True,
                                   out_ct=CT_SRGB)),
        ("avif_use_base_cg", dict(codec="avif", multichannel=False, use_base_cg=True,
                                  backward=False, common_denominator=False, with_gainmap=True,
                                  out_ct=CT_SRGB)),
        ("avif_backward", dict(codec="avif", multichannel=False, use_base_cg=False,
                               backward=True, common_denominator=False, with_gainmap=True,
                               out_ct=CT_SRGB)),
        ("heic_mono", dict(codec="heic", multichannel=False, use_base_cg=False,
                           backward=False, common_denominator=False, with_gainmap=True,
                           out_ct=CT_SRGB)),
        ("heic_multi", dict(codec="heic", multichannel=True, use_base_cg=False,
                            backward=False, common_denominator=False, with_gainmap=True,
                            out_ct=CT_SRGB)),
        ("heic_common_denom", dict(codec="heic", multichannel=False, use_base_cg=True,
                                   backward=False, common_denominator=True, with_gainmap=True,
                                   out_ct=CT_SRGB)),
        # plain (single item) containers without any gain map structure
        ("avif_plain", dict(codec="avif", multichannel=False, use_base_cg=False,
                            backward=False, common_denominator=False, with_gainmap=False,
                            out_ct=CT_SRGB)),
        ("heic_plain", dict(codec="heic", multichannel=False, use_base_cg=False,
                            backward=False, common_denominator=False, with_gainmap=False,
                            out_ct=CT_SRGB)),
    ]

    for name, kwargs in variants:
        out_ct = kwargs.pop("out_ct")
        data = build_container(**kwargs) + decode_trailer(out_ct)
        with open(os.path.join(out_dir, f"ultrahdr_container_{name}.uhdr"), "wb") as fh:
            fh.write(data)
    print(f"wrote {len(variants)} seeds to {out_dir}")


if __name__ == "__main__":
    main()
