/*
 * Copyright 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
 * https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
 * <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
 * option. This file may not be copied, modified, or distributed
 * except according to those terms.
 */

#ifndef ULTRAHDR_BYTEBUFFER_H
#define ULTRAHDR_BYTEBUFFER_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#if defined(__clang__) && defined(__has_warning)
#if __has_warning("-Wunsafe-buffer-usage")
#if !defined(__apple_build_version__) && __clang_major__ >= 18
#define UHDR_UNSAFE_BUFFER_USAGE_BEGIN _Pragma("clang unsafe_buffer_usage begin")
#define UHDR_UNSAFE_BUFFER_USAGE_END _Pragma("clang unsafe_buffer_usage end")
#else
#define UHDR_UNSAFE_BUFFER_USAGE_BEGIN \
  _Pragma("clang diagnostic push") _Pragma("clang diagnostic ignored \"-Wunsafe-buffer-usage\"")
#define UHDR_UNSAFE_BUFFER_USAGE_END _Pragma("clang diagnostic pop")
#endif
#endif
#endif
#ifndef UHDR_UNSAFE_BUFFER_USAGE_BEGIN
#define UHDR_UNSAFE_BUFFER_USAGE_BEGIN
#define UHDR_UNSAFE_BUFFER_USAGE_END
#endif

namespace ultrahdr {

// Returns true iff [pos, pos + len) fits within [0, cap] without overflow.
inline constexpr bool checkedRangeFits(size_t pos, size_t len, size_t cap) noexcept {
  return pos <= cap && len <= cap - pos;
}

// Non-owning bounds-checked view over a fixed-size C array.
template <typename T, size_t N>
class FixedSpan {
 public:
  explicit constexpr FixedSpan(T (&arr)[N]) noexcept : data_(arr) {}

  constexpr size_t size() const noexcept { return N; }

  constexpr T& operator[](size_t index) const noexcept {
    if (index >= N) {
      std::abort();
    }
    UHDR_UNSAFE_BUFFER_USAGE_BEGIN
    return data_[index];
    UHDR_UNSAFE_BUFFER_USAGE_END
  }

 private:
  T* data_;
};

template <typename T, size_t N>
inline constexpr FixedSpan<T, N> asSpan(T (&arr)[N]) noexcept {
  return FixedSpan<T, N>(arr);
}

// Non-owning read-only view over a byte buffer with bounds-checked reads.
class ByteSpan {
 public:
  constexpr ByteSpan() noexcept : data_(nullptr), size_(0) {}

  constexpr ByteSpan(const uint8_t* data, size_t size) noexcept
      : data_(data), size_(data == nullptr ? 0 : size) {}

  ByteSpan(const std::vector<uint8_t>& vec) noexcept : ByteSpan(vec.data(), vec.size()) {}

  template <size_t N>
  constexpr ByteSpan(const std::array<uint8_t, N>& arr) noexcept : data_(arr.data()), size_(N) {}

  constexpr size_t size() const noexcept { return size_; }

  bool readU8At(size_t offset, uint8_t* out) const noexcept {
    if (out == nullptr || !checkedRangeFits(offset, 1, size_)) {
      return false;
    }
    UHDR_UNSAFE_BUFFER_USAGE_BEGIN
    *out = data_[offset];
    UHDR_UNSAFE_BUFFER_USAGE_END
    return true;
  }

  bool readU16BEAt(size_t offset, uint16_t* out) const noexcept {
    if (out == nullptr || !checkedRangeFits(offset, 2, size_)) {
      return false;
    }
    std::array<uint8_t, 2> b{};
    UHDR_UNSAFE_BUFFER_USAGE_BEGIN
    std::memcpy(b.data(), data_ + offset, b.size());
    UHDR_UNSAFE_BUFFER_USAGE_END
    *out = static_cast<uint16_t>((static_cast<unsigned>(b[0]) << 8) | static_cast<unsigned>(b[1]));
    return true;
  }

  bool readU32BEAt(size_t offset, uint32_t* out) const noexcept {
    if (out == nullptr || !checkedRangeFits(offset, 4, size_)) {
      return false;
    }
    std::array<uint8_t, 4> b{};
    UHDR_UNSAFE_BUFFER_USAGE_BEGIN
    std::memcpy(b.data(), data_ + offset, b.size());
    UHDR_UNSAFE_BUFFER_USAGE_END
    *out = (static_cast<uint32_t>(b[0]) << 24) | (static_cast<uint32_t>(b[1]) << 16) |
           (static_cast<uint32_t>(b[2]) << 8) | static_cast<uint32_t>(b[3]);
    return true;
  }

  bool readS32BEAt(size_t offset, int32_t* out) const noexcept {
    uint32_t u = 0;
    if (out == nullptr || !readU32BEAt(offset, &u)) {
      return false;
    }
    UHDR_UNSAFE_BUFFER_USAGE_BEGIN
    std::memcpy(out, &u, sizeof(u));
    UHDR_UNSAFE_BUFFER_USAGE_END
    return true;
  }

  bool readU8(size_t& pos, uint8_t* out) const noexcept {
    if (!readU8At(pos, out)) {
      return false;
    }
    pos += 1;
    return true;
  }

  bool readU16BE(size_t& pos, uint16_t* out) const noexcept {
    if (!readU16BEAt(pos, out)) {
      return false;
    }
    pos += 2;
    return true;
  }

  bool readU32BE(size_t& pos, uint32_t* out) const noexcept {
    if (!readU32BEAt(pos, out)) {
      return false;
    }
    pos += 4;
    return true;
  }

  bool readS32BE(size_t& pos, int32_t* out) const noexcept {
    if (!readS32BEAt(pos, out)) {
      return false;
    }
    pos += 4;
    return true;
  }

 private:
  const uint8_t* data_;
  size_t size_;
};

}  // namespace ultrahdr

#endif  // ULTRAHDR_BYTEBUFFER_H
