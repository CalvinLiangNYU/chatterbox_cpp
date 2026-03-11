#include "chatterbox/aesgcm.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "chatterbox/bytes.hpp"

namespace chatterbox {

namespace {

// FixedRandom = SHA256-chain PRNG like the Go version.
struct FixedRandom {
  std::array<uint8_t, HASH_OUTPUT_LENGTH> state{};
  size_t index = 0;

  void Update()
  {
    std::array<uint8_t, HASH_OUTPUT_LENGTH> out{};
    SHA256(state.data(), state.size(), out.data());
    state = out;
  }

  void Read(uint8_t* p, size_t n)
  {
    for (size_t i = 0; i < n; i++) {
      if (index == 0)
        Update();
      p[i]  = state[index];
      index = (index + 1) % HASH_OUTPUT_LENGTH;
    }
  }
};

bool g_fixed_mode = false;
FixedRandom g_fixed_rng;
std::mutex g_rng_mu;

} // namespace

void SetFixedRandomness(bool enabled)
{
  std::lock_guard<std::mutex> lk(g_rng_mu);
  if (enabled && !g_fixed_mode) {
    g_fixed_rng = FixedRandom{};
  }
  g_fixed_mode = enabled;
}

bool FixedRandomnessEnabled()
{
  std::lock_guard<std::mutex> lk(g_rng_mu);
  return g_fixed_mode;
}

std::vector<uint8_t> RandomBytes(size_t n)
{
  std::vector<uint8_t> out(n);

  std::lock_guard<std::mutex> lk(g_rng_mu);
  if (g_fixed_mode) {
    g_fixed_rng.Read(out.data(), out.size());
    return out;
  }

  // Use OpenSSL RNG.
  // RAND_bytes is in libcrypto but including openssl/rand.h is optional;
  // EVP_RAND is newer. Simplest: use RAND_bytes via EVP interface is messy;
  // call RAND_bytes directly.
  if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
    throw std::runtime_error("RandomBytes: RAND_bytes failed");
  }
  return out;
}

std::vector<uint8_t> NewIV()
{
  {
    std::lock_guard<std::mutex> lk(g_rng_mu);
    if (g_fixed_mode) {
      std::vector<uint8_t> iv(IV_LENGTH);
      for (size_t i = 0; i < iv.size(); i++)
        iv[i] = static_cast<uint8_t>(i + 1);
      return iv;
    }
  }
  return RandomBytes(IV_LENGTH);
}

SymmetricKey SymmetricKey::NewRandom()
{
  SymmetricKey k;
  auto b = RandomBytes(SYMMETRIC_KEY_LENGTH);
  std::memcpy(k.key.data(), b.data(), SYMMETRIC_KEY_LENGTH);
  return k;
}

SymmetricKey SymmetricKey::Duplicate() const
{
  return *this;
}

void SymmetricKey::Zeroize()
{
  secure_zero(key.data(), key.size());
}

SymmetricKey SymmetricKey::DeriveKey(uint8_t label) const
{
  uint8_t in[1 + SYMMETRIC_KEY_LENGTH];
  in[0] = label;
  std::memcpy(in + 1, key.data(), SYMMETRIC_KEY_LENGTH);

  std::array<uint8_t, HASH_OUTPUT_LENGTH> digest{};
  SHA256(in, sizeof(in), digest.data());

  SymmetricKey out;
  std::memcpy(out.key.data(), digest.data(), SYMMETRIC_KEY_LENGTH);
  return out;
}

SymmetricKey SymmetricKey::CombineKeys(
    std::vector<SymmetricKey const*> const& keys)
{
  SHA256_CTX ctx;
  SHA256_Init(&ctx);
  for (auto* k : keys) {
    SHA256_Update(&ctx, k->key.data(), k->key.size());
  }
  std::array<uint8_t, HASH_OUTPUT_LENGTH> digest{};
  SHA256_Final(digest.data(), &ctx);

  SymmetricKey out;
  std::memcpy(out.key.data(), digest.data(), SYMMETRIC_KEY_LENGTH);
  return out;
}

std::vector<uint8_t> SymmetricKey::AuthenticatedEncrypt(
    std::string const& plaintext,
    std::vector<uint8_t> const& additionalData,
    std::vector<uint8_t> const& iv) const
{
  if (iv.size() != IV_LENGTH)
    throw std::runtime_error("AESGCM: IV wrong length");

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    throw std::runtime_error("AESGCM: ctx alloc failed");

  std::vector<uint8_t> out(plaintext.size() + GCM_TAG_LENGTH);
  int len = 0;

  try {
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr)
        != 1)
      throw std::runtime_error("AESGCM: EncryptInit cipher failed");

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(iv.size()), nullptr)
        != 1)
      throw std::runtime_error("AESGCM: set ivlen failed");

    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1)
      throw std::runtime_error("AESGCM: EncryptInit key/iv failed");

    if (!additionalData.empty()) {
      if (EVP_EncryptUpdate(ctx, nullptr, &len, additionalData.data(),
                            static_cast<int>(additionalData.size()))
          != 1)
        throw std::runtime_error("AESGCM: AAD update failed");
    }

    int outlen = 0;
    if (!plaintext.empty()) {
      if (EVP_EncryptUpdate(ctx, out.data(), &outlen,
                            reinterpret_cast<uint8_t const*>(plaintext.data()),
                            static_cast<int>(plaintext.size()))
          != 1)
        throw std::runtime_error("AESGCM: EncryptUpdate failed");
    }
    int total = outlen;

    if (EVP_EncryptFinal_ex(ctx, out.data() + total, &outlen) != 1)
      throw std::runtime_error("AESGCM: EncryptFinal failed");
    total += outlen;

    // tag
    uint8_t tag[GCM_TAG_LENGTH];
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_LENGTH, tag)
        != 1)
      throw std::runtime_error("AESGCM: get tag failed");

    // Ensure output layout: ciphertext then tag
    out.resize(total + GCM_TAG_LENGTH);
    std::memcpy(out.data() + total, tag, GCM_TAG_LENGTH);

    EVP_CIPHER_CTX_free(ctx);
    return out;
  } catch (...) {
    EVP_CIPHER_CTX_free(ctx);
    throw;
  }
}

std::string SymmetricKey::AuthenticatedDecrypt(
    std::vector<uint8_t> const& ciphertextAndTag,
    std::vector<uint8_t> const& additionalData,
    std::vector<uint8_t> const& iv) const
{
  if (iv.size() != IV_LENGTH)
    throw std::runtime_error("AESGCM: IV wrong length");
  if (ciphertextAndTag.size() < GCM_TAG_LENGTH)
    throw std::runtime_error("AESGCM: ciphertext too short");

  const size_t ct_len = ciphertextAndTag.size() - GCM_TAG_LENGTH;
  uint8_t const* tag  = ciphertextAndTag.data() + ct_len;

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    throw std::runtime_error("AESGCM: ctx alloc failed");

  std::vector<uint8_t> pt(ct_len);
  int len = 0;

  try {
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr)
        != 1)
      throw std::runtime_error("AESGCM: DecryptInit cipher failed");

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(iv.size()), nullptr)
        != 1)
      throw std::runtime_error("AESGCM: set ivlen failed");

    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1)
      throw std::runtime_error("AESGCM: DecryptInit key/iv failed");

    if (!additionalData.empty()) {
      if (EVP_DecryptUpdate(ctx, nullptr, &len, additionalData.data(),
                            static_cast<int>(additionalData.size()))
          != 1)
        throw std::runtime_error("AESGCM: AAD update failed");
    }

    int outlen = 0;
    if (ct_len > 0) {
      if (EVP_DecryptUpdate(ctx, pt.data(), &outlen, ciphertextAndTag.data(),
                            static_cast<int>(ct_len))
          != 1)
        throw std::runtime_error("AESGCM: DecryptUpdate failed");
    }
    int total = outlen;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_LENGTH,
                            const_cast<uint8_t*>(tag))
        != 1)
      throw std::runtime_error("AESGCM: set tag failed");

    int finallen = 0;
    int ok       = EVP_DecryptFinal_ex(ctx, pt.data() + total, &finallen);
    EVP_CIPHER_CTX_free(ctx);

    if (ok != 1) {
      throw std::runtime_error("AESGCM: authentication failed");
    }

    total += finallen;
    pt.resize(total);
    return std::string(reinterpret_cast<char const*>(pt.data()), pt.size());
  } catch (...) {
    EVP_CIPHER_CTX_free(ctx);
    throw;
  }
}

} // namespace chatterbox
