#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace chatterbox {

inline constexpr size_t SYMMETRIC_KEY_LENGTH = 32; // 256-bit keys
inline constexpr size_t IV_LENGTH            = 12; // 96-bit GCM nonce
inline constexpr size_t HASH_OUTPUT_LENGTH   = 32; // SHA-256
inline constexpr size_t GCM_TAG_LENGTH       = 16;

void SetFixedRandomness(bool enabled);
bool FixedRandomnessEnabled();

std::vector<uint8_t> RandomBytes(size_t n);
std::vector<uint8_t> NewIV();

struct SymmetricKey {
  std::array<uint8_t, SYMMETRIC_KEY_LENGTH> key{};

  static SymmetricKey NewRandom();

  SymmetricKey Duplicate() const;
  void Zeroize();

  SymmetricKey DeriveKey(uint8_t label) const;
  static SymmetricKey CombineKeys(std::vector<SymmetricKey const*> const& keys);

  // Returns ciphertext||tag (tag is 16 bytes)
  std::vector<uint8_t> AuthenticatedEncrypt(
      std::string const& plaintext,
      std::vector<uint8_t> const& additionalData,
      std::vector<uint8_t> const& iv) const;

  // Expects ciphertext||tag
  std::string AuthenticatedDecrypt(std::vector<uint8_t> const& ciphertextAndTag,
                                   std::vector<uint8_t> const& additionalData,
                                   std::vector<uint8_t> const& iv) const;
};

} // namespace chatterbox
