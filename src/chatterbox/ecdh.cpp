#include "chatterbox/ecdh.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>

#include "chatterbox/aesgcm.hpp"
#include "chatterbox/bytes.hpp"

namespace chatterbox {

namespace {

using ECKeyPtr = std::unique_ptr<EC_KEY, decltype(&EC_KEY_free)>;
using BNPtr    = std::unique_ptr<BIGNUM, decltype(&BN_free)>;
using PointPtr = std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)>;
using CtxPtr   = std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)>;

EC_GROUP* p256_group()
{
  static EC_GROUP* g = [] {
    EC_GROUP* grp = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    if (!grp)
      throw std::runtime_error("EC_GROUP_new_by_curve_name failed");
    EC_GROUP_set_asn1_flag(grp, OPENSSL_EC_NAMED_CURVE);
    return grp;
  }();
  return g;
}

std::vector<uint8_t> point_to_uncompressed(EC_GROUP const* group,
                                           EC_POINT const* pt)
{
  CtxPtr ctx(BN_CTX_new(), BN_CTX_free);
  if (!ctx)
    throw std::runtime_error("BN_CTX_new failed");

  size_t len = EC_POINT_point2oct(group, pt, POINT_CONVERSION_UNCOMPRESSED,
                                  nullptr, 0, ctx.get());
  if (len == 0)
    throw std::runtime_error("EC_POINT_point2oct size failed");
  std::vector<uint8_t> out(len);
  if (EC_POINT_point2oct(group, pt, POINT_CONVERSION_UNCOMPRESSED, out.data(),
                         out.size(), ctx.get())
      != len)
    throw std::runtime_error("EC_POINT_point2oct failed");
  return out;
}

PointPtr uncompressed_to_point(EC_GROUP const* group,
                               std::vector<uint8_t> const& buf)
{
  CtxPtr ctx(BN_CTX_new(), BN_CTX_free);
  if (!ctx)
    throw std::runtime_error("BN_CTX_new failed");

  PointPtr pt(EC_POINT_new(group), EC_POINT_free);
  if (!pt)
    throw std::runtime_error("EC_POINT_new failed");
  if (EC_POINT_oct2point(group, pt.get(), buf.data(), buf.size(), ctx.get())
      != 1)
    throw std::runtime_error("EC_POINT_oct2point failed");
  return pt;
}

BNPtr bn_from_32(std::array<uint8_t, 32> const& b)
{
  BNPtr bn(BN_bin2bn(b.data(), static_cast<int>(b.size()), nullptr), BN_free);
  if (!bn)
    throw std::runtime_error("BN_bin2bn failed");
  return bn;
}

} // namespace

bool PublicKeyLess::operator()(PublicKey const& a, PublicKey const& b) const
{
  // Lexicographic compare of serialized bytes
  auto const& A  = a.uncompressed;
  auto const& B  = b.uncompressed;
  const size_t n = (A.size() < B.size()) ? A.size() : B.size();
  int cmp        = std::memcmp(A.data(), B.data(), n);
  if (cmp != 0)
    return cmp < 0;
  return A.size() < B.size();
}

PublicKey PublicKey::Duplicate() const
{
  return *this;
}

std::array<uint8_t, FINGERPRINT_LENGTH> PublicKey::Fingerprint() const
{
  std::array<uint8_t, HASH_OUTPUT_LENGTH> digest{};
  SHA256(uncompressed.data(), uncompressed.size(), digest.data());
  std::array<uint8_t, FINGERPRINT_LENGTH> fp{};
  std::memcpy(fp.data(), digest.data(), FINGERPRINT_LENGTH);
  return fp;
}

void PrivateKey::Zeroize()
{
  secure_zero(key.data(), key.size());
}

PrivateKey PrivateKey::Duplicate() const
{
  return *this;
}

KeyPair KeyPair::Generate()
{
  // Deterministic behavior matches Go: we generate a random private scalar via
  // our RandomBytes, then compute pub = priv * G using OpenSSL group math.
  EC_GROUP* group = p256_group();

  CtxPtr ctx(BN_CTX_new(), BN_CTX_free);
  if (!ctx)
    throw std::runtime_error("BN_CTX_new failed");

  // Get group order n
  BNPtr order(BN_new(), BN_free);
  if (!order)
    throw std::runtime_error("BN_new failed");
  if (EC_GROUP_get_order(group, order.get(), ctx.get()) != 1)
    throw std::runtime_error("EC_GROUP_get_order failed");

  KeyPair kp;

  while (true) {
    auto rb = RandomBytes(PRIVATE_KEY_LENGTH);
    std::memcpy(kp.priv.key.data(), rb.data(), PRIVATE_KEY_LENGTH);

    BNPtr k(BN_bin2bn(kp.priv.key.data(), PRIVATE_KEY_LENGTH, nullptr),
            BN_free);
    if (!k)
      throw std::runtime_error("BN_bin2bn failed");

    // Ensure 1 <= k < order
    if (BN_is_zero(k.get()) || BN_is_negative(k.get()))
      continue;
    if (BN_cmp(k.get(), order.get()) >= 0)
      continue;

    PointPtr pubpt(EC_POINT_new(group), EC_POINT_free);
    if (!pubpt)
      throw std::runtime_error("EC_POINT_new failed");

    if (EC_POINT_mul(group, pubpt.get(), k.get(), nullptr, nullptr, ctx.get())
        != 1)
      throw std::runtime_error("EC_POINT_mul failed");

    kp.pub.uncompressed = point_to_uncompressed(group, pubpt.get());
    break;
  }

  return kp;
}

void KeyPair::Zeroize()
{
  priv.Zeroize();
}

KeyPair KeyPair::Duplicate() const
{
  return *this;
}

std::array<uint8_t, FINGERPRINT_LENGTH> KeyPair::Fingerprint() const
{
  return pub.Fingerprint();
}

SymmetricKey DHCombine(PublicKey const& publicKey, PrivateKey const& privateKey)
{
  EC_GROUP* group = p256_group();

  CtxPtr ctx(BN_CTX_new(), BN_CTX_free);
  if (!ctx)
    throw std::runtime_error("BN_CTX_new failed");

  auto pubpt  = uncompressed_to_point(group, publicKey.uncompressed);
  auto privbn = bn_from_32(privateKey.key);

  // Compute shared = priv * pub
  PointPtr shared(EC_POINT_new(group), EC_POINT_free);
  if (!shared)
    throw std::runtime_error("EC_POINT_new failed");

  if (EC_POINT_mul(group, shared.get(), nullptr, pubpt.get(), privbn.get(),
                   ctx.get())
      != 1)
    throw std::runtime_error("EC_POINT_mul (shared) failed");

  auto shared_bytes = point_to_uncompressed(group, shared.get());

  // Hash shared point like Go: SHA256(marshal(x,y)) (uncompressed encoding)
  std::array<uint8_t, HASH_OUTPUT_LENGTH> digest{};
  SHA256(shared_bytes.data(), shared_bytes.size(), digest.data());

  SymmetricKey out;
  std::memcpy(out.key.data(), digest.data(), SYMMETRIC_KEY_LENGTH);
  return out;
}

} // namespace chatterbox
