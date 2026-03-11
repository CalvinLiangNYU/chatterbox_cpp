#include "chatterbox/chatter.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <map>
#include <memory>
#include <utility>
#include <string>
#include <unordered_map>
#include <vector>

#include "chatterbox/bytes.hpp"
#include "chatterbox/aesgcm.hpp"
#include "chatterbox/ecdh.hpp"

namespace chatterbox {

std::vector<uint8_t> Message::EncodeAdditionalData() const
{
  std::vector<uint8_t> buf;
  buf.reserve(8 + 3 * FINGERPRINT_LENGTH);

  append_u32_le(buf, static_cast<uint32_t>(Counter));
  append_u32_le(buf, static_cast<uint32_t>(LastUpdate));

  std::array<uint8_t, FINGERPRINT_LENGTH> zero{};
  if (Sender) {
    auto fp = Sender->Fingerprint();
    buf.insert(buf.end(), fp.begin(), fp.end());
  } else {
    buf.insert(buf.end(), zero.begin(), zero.end());
  }

  if (Receiver) {
    auto fp = Receiver->Fingerprint();
    buf.insert(buf.end(), fp.begin(), fp.end());
  } else {
    buf.insert(buf.end(), zero.begin(), zero.end());
  }

  if (NextDHRatchet) {
    auto fp = NextDHRatchet->Fingerprint();
    buf.insert(buf.end(), fp.begin(), fp.end());
  } else {
    buf.insert(buf.end(), zero.begin(), zero.end());
  }

  return buf;
}

SymmetricKey HandshakeHelper(SymmetricKey Ab, SymmetricKey aB, SymmetricKey ab)
{
  // CombineKeys(Ab, aB, ab) then zeroize inputs
  std::vector<const SymmetricKey*> ks{&Ab, &aB, &ab};
  SymmetricKey out = SymmetricKey::CombineKeys(ks);
  Ab.Zeroize();
  aB.Zeroize();
  ab.Zeroize();
  return out;
}

std::unique_ptr<SymmetricKey> RatchetRoot(std::unique_ptr<SymmetricKey> rootKey)
{
  auto next = std::make_unique<SymmetricKey>(rootKey->DeriveKey(ROOT_LABEL));
  rootKey->Zeroize();
  return next;
}

std::pair<std::unique_ptr<SymmetricKey>, std::unique_ptr<SymmetricKey>>
DeriveRootKey(SymmetricKey const& rootKey, SymmetricKey const& dhOut)
{
  // nextRootKey := CombineKeys(rootKey, dhOut)
  SymmetricKey combined = SymmetricKey::CombineKeys({&rootKey, &dhOut});

  // nextChainKey := nextRootKey.DeriveKey(CHAIN_LABEL)
  auto nextChain
      = std::make_unique<SymmetricKey>(combined.DeriveKey(CHAIN_LABEL));

  // nextRootKey = nextRootKey.DeriveKey(ROOT_LABEL)
  auto nextRoot
      = std::make_unique<SymmetricKey>(combined.DeriveKey(ROOT_LABEL));

  // Zeroize intermediate like Go (defer)
  combined.Zeroize();
  return {std::move(nextRoot), std::move(nextChain)};
}

std::pair<std::unique_ptr<SymmetricKey>, std::unique_ptr<SymmetricKey>>
DeriveRootKeyFromDH(SymmetricKey const& rootKey,
                    KeyPair const& kp,
                    PublicKey const& pub)
{
  SymmetricKey dhOut = DHCombine(pub, kp.priv);
  auto res           = DeriveRootKey(rootKey, dhOut);
  dhOut.Zeroize();
  return res;
}

std::pair<std::unique_ptr<SymmetricKey>, std::unique_ptr<SymmetricKey>>
DeriveChainKey(SymmetricKey const& chainKey)
{
  auto nextMessage
      = std::make_unique<SymmetricKey>(chainKey.DeriveKey(KEY_LABEL));
  auto nextChain
      = std::make_unique<SymmetricKey>(chainKey.DeriveKey(CHAIN_LABEL));
  return {std::move(nextChain), std::move(nextMessage)};
}

std::string TryCachedKeys(
    Message const& m,
    std::unordered_map<int, std::unique_ptr<SymmetricKey>> const& cache)
{
  auto it = cache.find(m.Counter);
  if (it == cache.end())
    throw std::runtime_error("message key not cached");
  return it->second->AuthenticatedDecrypt(m.Ciphertext,
                                          m.EncodeAdditionalData(), m.IV);
}

// ---------------- Session ----------------

bool Session::IsAliceInitSend() const
{
  return !SendChain && !ReceiveChain && SendCounter == 0 && LastUpdate == 1;
}

bool Session::IsBobInitSend() const
{
  return ReceiveCounter == 0 && SendCounter == 0 && LastUpdate == 0;
}

void Session::RatchetAliceInitSend()
{
  SendChain = std::make_unique<SymmetricKey>(RootChain->DeriveKey(CHAIN_LABEL));
  RootChain = RatchetRoot(std::move(RootChain));
}

void Session::RatchetEncrypt(Message& m, std::string const& plaintext)
{
  if (!SendChain)
    throw std::runtime_error("SendChain is nil");
  auto [nextChain, messageKey] = DeriveChainKey(*SendChain);

  // mirror Go's defer: zeroize old chain and message key
  SendChain->Zeroize();
  SendChain = std::move(nextChain);

  m.NextDHRatchet = std::make_shared<PublicKey>(MyDHRatchet.pub);
  SendCounter += 1;
  m.Counter    = SendCounter;
  m.LastUpdate = LastUpdate;

  m.Ciphertext = messageKey->AuthenticatedEncrypt(
      plaintext, m.EncodeAdditionalData(), m.IV);
  messageKey->Zeroize();
}

bool Session::IsAliceInitReceive(std::shared_ptr<PublicKey> const& next) const
{
  return ReceiveCounter == 0 && SendCounter == 0 && LastUpdate == 1
         && IsUpdateCase(next);
}

bool Session::IsBobInitReceive() const
{
  return ReceiveCounter == 0 && LastUpdate == 0;
}

bool Session::IsUpdateCase(std::shared_ptr<PublicKey> const& next) const
{
  if (!next || !PartnerDHRatchet)
    return false;
  return !bytes_equal(next->Fingerprint(), PartnerDHRatchet->Fingerprint());
}

void Session::RatchetAliceInitReceive(
    std::shared_ptr<PublicKey> const& partnerDH)
{
  RootChain = RatchetRoot(std::move(RootChain));
  DHRatchet(partnerDH);
}

void Session::RatchetBobInit()
{
  LastUpdate = 1;

  ReceiveChain
      = std::make_unique<SymmetricKey>(RootChain->DeriveKey(CHAIN_LABEL));
  RootChain = RatchetRoot(std::move(RootChain));

  MyDHRatchet.Zeroize();
  MyDHRatchet = KeyPair::Generate();

  auto [nextRoot, nextSend]
      = DeriveRootKeyFromDH(*RootChain, MyDHRatchet, *PartnerDHRatchet);
  RootChain->Zeroize();
  RootChain = std::move(nextRoot);
  SendChain = std::move(nextSend);
}

std::string Session::RatchetDecrypt(Message const& m)
{
  if (!ReceiveChain)
    throw std::runtime_error("ReceiveChain is nil");

  SkipMessageKeys(m.Counter);

  auto [nextChain, messageKey] = DeriveChainKey(*ReceiveChain);

  ReceiveChain->Zeroize();
  ReceiveChain = std::move(nextChain);

  ReceiveCounter += 1;

  std::string pt = messageKey->AuthenticatedDecrypt(
      m.Ciphertext, m.EncodeAdditionalData(), m.IV);
  messageKey->Zeroize();
  return pt;
}

void Session::SkipMessageKeys(int untilCounter)
{
  if (!ReceiveChain)
    return;

  while (ReceiveCounter + 1 < untilCounter) {
    auto [nextChain, messageKey] = DeriveChainKey(*ReceiveChain);
    ReceiveChain->Zeroize();
    ReceiveChain = std::move(nextChain);

    ReceiveCounter += 1;
    CachedReceiveKeys[ReceiveCounter] = std::move(messageKey);
  }
}

void Session::DHRatchet(std::shared_ptr<PublicKey> const& partnerDH)
{
  LastUpdate       = SendCounter + 1;
  PartnerDHRatchet = partnerDH;

  if (ReceiveChain) {
    ReceiveChain->Zeroize();
    ReceiveChain.reset();
  }

  {
    auto [nextRoot, nextRecv]
        = DeriveRootKeyFromDH(*RootChain, MyDHRatchet, *PartnerDHRatchet);
    RootChain->Zeroize();
    RootChain    = std::move(nextRoot);
    ReceiveChain = std::move(nextRecv);
  }

  MyDHRatchet.Zeroize();
  MyDHRatchet = KeyPair::Generate();

  if (SendChain) {
    SendChain->Zeroize();
    SendChain.reset();
  }

  {
    auto [nextRoot, nextSend]
        = DeriveRootKeyFromDH(*RootChain, MyDHRatchet, *PartnerDHRatchet);
    RootChain->Zeroize();
    RootChain = std::move(nextRoot);
    SendChain = std::move(nextSend);
  }
}

Session Session::Duplicate() const
{
  Session tmp;
  tmp.MyDHRatchet = MyDHRatchet.Duplicate();
  tmp.PartnerDHRatchet
      = PartnerDHRatchet
            ? std::make_shared<PublicKey>(PartnerDHRatchet->Duplicate())
            : nullptr;

  tmp.RootChain = RootChain
                      ? std::make_unique<SymmetricKey>(RootChain->Duplicate())
                      : nullptr;
  tmp.SendChain = SendChain
                      ? std::make_unique<SymmetricKey>(SendChain->Duplicate())
                      : nullptr;
  tmp.ReceiveChain
      = ReceiveChain ? std::make_unique<SymmetricKey>(ReceiveChain->Duplicate())
                     : nullptr;

  tmp.SendCounter    = SendCounter;
  tmp.LastUpdate     = LastUpdate;
  tmp.ReceiveCounter = ReceiveCounter;

  for (const auto& [idx, k] : CachedReceiveKeys) {
    tmp.CachedReceiveKeys[idx] = std::make_unique<SymmetricKey>(k->Duplicate());
  }
  return tmp;
}

void Session::Zeroize()
{
  MyDHRatchet.Zeroize();
  if (RootChain)
    RootChain->Zeroize();
  if (SendChain)
    SendChain->Zeroize();
  if (ReceiveChain)
    ReceiveChain->Zeroize();

  for (auto& [idx, k] : CachedReceiveKeys) {
    if (k)
      k->Zeroize();
  }
  CachedReceiveKeys.clear();
}

// ---------------- Chatter ----------------

Chatter Chatter::NewChatter()
{
  Chatter c;
  c.Identity = KeyPair::Generate();
  return c;
}

void Chatter::EndSession(PublicKey const& partnerIdentity)
{
  auto it = Sessions.find(partnerIdentity);
  if (it == Sessions.end())
    throw std::runtime_error("don't have that session open to tear down");
  it->second->Zeroize();
  Sessions.erase(it);
}

std::shared_ptr<PublicKey> Chatter::InitiateHandshake(
    PublicKey const& partnerIdentity)
{
  if (Sessions.find(partnerIdentity) != Sessions.end())
    throw std::runtime_error("already have session open");

  auto s              = std::make_unique<Session>();
  s->MyDHRatchet      = KeyPair::Generate();
  s->PartnerDHRatchet = nullptr;
  s->RootChain        = nullptr;
  s->SendChain        = nullptr;
  s->ReceiveChain     = nullptr;
  s->CachedReceiveKeys.clear();
  s->SendCounter    = 0;
  s->LastUpdate     = 1;
  s->ReceiveCounter = 0;

  auto myEphemeral = std::make_shared<PublicKey>(s->MyDHRatchet.pub);
  Sessions.emplace(partnerIdentity, std::move(s));
  return myEphemeral;
}

std::pair<std::shared_ptr<PublicKey>, SymmetricKey> Chatter::ReturnHandshake(
    PublicKey const& partnerIdentity,
    PublicKey const& partnerEphemeral)
{
  if (Sessions.find(partnerIdentity) != Sessions.end())
    throw std::runtime_error("already have session open");

  auto s              = std::make_unique<Session>();
  s->MyDHRatchet      = KeyPair::Generate();
  s->PartnerDHRatchet = std::make_shared<PublicKey>(partnerEphemeral);
  s->RootChain        = nullptr;
  s->SendChain        = nullptr;
  s->ReceiveChain     = nullptr;
  s->CachedReceiveKeys.clear();
  s->SendCounter    = 0;
  s->LastUpdate     = 0;
  s->ReceiveCounter = 0;

  // RootChain = CombineKeys( DH(partnerIdentity, myEphemeralPriv),
  //                          DH(partnerEphemeral, identityPriv),
  //                          DH(partnerEphemeral, myEphemeralPriv) )
  SymmetricKey Ab = DHCombine(partnerIdentity, s->MyDHRatchet.priv);
  SymmetricKey aB = DHCombine(partnerEphemeral, Identity.priv);
  SymmetricKey ab = DHCombine(partnerEphemeral, s->MyDHRatchet.priv);

  SymmetricKey root = HandshakeHelper(Ab, aB, ab);
  s->RootChain      = std::make_unique<SymmetricKey>(root);

  SymmetricKey checkKey = s->RootChain->DeriveKey(HANDSHAKE_CHECK_LABEL);

  auto myEphemeral = std::make_shared<PublicKey>(s->MyDHRatchet.pub);
  Sessions.emplace(partnerIdentity, std::move(s));
  return {myEphemeral, checkKey};
}

SymmetricKey Chatter::FinalizeHandshake(PublicKey const& partnerIdentity,
                                        PublicKey const& partnerEphemeral)
{
  auto it = Sessions.find(partnerIdentity);
  if (it == Sessions.end())
    throw std::runtime_error("can't finalize session, not yet open");

  auto& s            = *it->second;
  s.PartnerDHRatchet = std::make_shared<PublicKey>(partnerEphemeral);

  SymmetricKey Ab = DHCombine(partnerEphemeral, Identity.priv);
  SymmetricKey aB = DHCombine(partnerIdentity, s.MyDHRatchet.priv);
  SymmetricKey ab = DHCombine(partnerEphemeral, s.MyDHRatchet.priv);

  SymmetricKey root = HandshakeHelper(Ab, aB, ab);
  s.RootChain       = std::make_unique<SymmetricKey>(root);

  return s.RootChain->DeriveKey(HANDSHAKE_CHECK_LABEL);
}

std::unique_ptr<Message> Chatter::SendMessage(PublicKey const& partnerIdentity,
                                              std::string const& plaintext)
{
  auto it = Sessions.find(partnerIdentity);
  if (it == Sessions.end())
    throw std::runtime_error(
        "can't send message to partner with no open session");

  auto& session = *it->second;

  auto msg      = std::make_unique<Message>();
  msg->Sender   = std::make_shared<PublicKey>(Identity.pub);
  msg->Receiver = std::make_shared<PublicKey>(partnerIdentity);
  msg->IV       = NewIV();

  if (session.IsAliceInitSend()) {
    session.RatchetAliceInitSend();
  } else if (session.IsBobInitSend()) {
    session.RatchetBobInit();
  }

  session.RatchetEncrypt(*msg, plaintext);
  return msg;
}

std::string Chatter::ReceiveMessage(Message const& message)
{
  if (!message.Sender)
    throw std::runtime_error("message missing sender");
  auto it = Sessions.find(*message.Sender);
  if (it == Sessions.end())
    throw std::runtime_error(
        "can't receive message from partner with no open session");

  auto& session = *it->second;

  // cached-key path
  try {
    std::string pt = TryCachedKeys(message, session.CachedReceiveKeys);
    // remove + zeroize
    auto kit = session.CachedReceiveKeys.find(message.Counter);
    if (kit != session.CachedReceiveKeys.end()) {
      kit->second->Zeroize();
      session.CachedReceiveKeys.erase(kit);
    }
    return pt;
  } catch (...) {
    // continue
  }

  Session state = session.Duplicate();

  if (state.IsAliceInitReceive(message.NextDHRatchet)) {
    state.RatchetAliceInitReceive(message.NextDHRatchet);
  } else if (state.IsBobInitReceive()) {
    state.RatchetBobInit();
  } else if (state.IsUpdateCase(message.NextDHRatchet)) {
    state.SkipMessageKeys(message.LastUpdate);
    state.DHRatchet(message.NextDHRatchet);
  }

  try {
    std::string pt = state.RatchetDecrypt(message);
    // success: swap in new state, zeroize old
    session.Zeroize();
    it->second = std::make_unique<Session>(std::move(state));
    return pt;
  } catch (...) {
    state.Zeroize();
    throw;
  }
}

} // namespace chatterbox