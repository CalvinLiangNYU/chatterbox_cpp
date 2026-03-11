#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "chatterbox/aesgcm.hpp"

namespace chatterbox {

inline constexpr size_t PRIVATE_KEY_LENGTH = 32;
inline constexpr size_t FINGERPRINT_LENGTH = 16;

struct PublicKey {
  // Uncompressed EC point (0x04 || X || Y) for P-256: 65 bytes.
  std::vector<uint8_t> uncompressed;

  std::array<uint8_t, FINGERPRINT_LENGTH> Fingerprint() const;
  PublicKey Duplicate() const;
};

struct PrivateKey {
  std::array<uint8_t, PRIVATE_KEY_LENGTH> key{};

  void Zeroize();
  PrivateKey Duplicate() const;
};

struct KeyPair {
  PrivateKey priv;
  PublicKey pub;

  static KeyPair Generate();

  void Zeroize();
  KeyPair Duplicate() const;

  std::array<uint8_t, FINGERPRINT_LENGTH> Fingerprint() const;
};

SymmetricKey DHCombine(PublicKey const& publicKey,
                       PrivateKey const& privateKey);

struct PublicKeyLess {
  bool operator()(PublicKey const& a, PublicKey const& b) const;
};

} // namespace chatterbox
