#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace chatterbox {

inline void secure_zero(void* p, size_t n)
{
  volatile uint8_t* vp = reinterpret_cast<volatile uint8_t*>(p);
  while (n--)
    *vp++ = 0;
}

inline void append_u32_le(std::vector<uint8_t>& out, uint32_t v)
{
  out.push_back(static_cast<uint8_t>(v & 0xFF));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
  out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
  out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

template <size_t N>
inline bool bytes_equal(std::array<uint8_t, N> const& a,
                        std::array<uint8_t, N> const& b)
{
  return std::memcmp(a.data(), b.data(), N) == 0;
}

} // namespace chatterbox
