#pragma once
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "chatterbox/aesgcm.hpp"
#include "chatterbox/ecdh.hpp"

namespace chatterbox {

// Labels (match Go)
static constexpr uint8_t HANDSHAKE_CHECK_LABEL = 0x11;
static constexpr uint8_t ROOT_LABEL            = 0x22;
static constexpr uint8_t CHAIN_LABEL           = 0x33;
static constexpr uint8_t KEY_LABEL             = 0x44;

struct Message {
  // Unencrypted but authenticated fields
  std::shared_ptr<PublicKey> Sender;
  std::shared_ptr<PublicKey> Receiver;
  std::shared_ptr<PublicKey> NextDHRatchet;

  int Counter    = 0;
  int LastUpdate = 0;

  std::vector<uint8_t> Ciphertext; // ciphertext||tag
  std::vector<uint8_t> IV;

  std::vector<uint8_t> EncodeAdditionalData() const;
};

struct Session {
  KeyPair MyDHRatchet;
  std::shared_ptr<PublicKey> PartnerDHRatchet;

  std::unique_ptr<SymmetricKey> RootChain;
  std::unique_ptr<SymmetricKey> SendChain;
  std::unique_ptr<SymmetricKey> ReceiveChain;

  std::unordered_map<int, std::unique_ptr<SymmetricKey>> CachedReceiveKeys;

  int SendCounter    = 0;
  int LastUpdate     = 0;
  int ReceiveCounter = 0;

  // helpers mirroring Go logic
  bool IsAliceInitSend() const;
  bool IsBobInitSend() const;
  void RatchetAliceInitSend();
  void RatchetBobInit();

  bool IsAliceInitReceive(std::shared_ptr<PublicKey> const& next) const;
  bool IsBobInitReceive() const;
  bool IsUpdateCase(std::shared_ptr<PublicKey> const& next) const;
  void RatchetAliceInitReceive(std::shared_ptr<PublicKey> const& partnerDH);

  void RatchetEncrypt(Message& m, std::string const& plaintext);
  std::string RatchetDecrypt(Message const& m);

  void SkipMessageKeys(int untilCounter);

  void DHRatchet(std::shared_ptr<PublicKey> const& partnerDH);

  Session Duplicate() const;
  void Zeroize();
};

struct Chatter {
  KeyPair Identity;

  std::map<PublicKey, std::unique_ptr<Session>, PublicKeyLess> Sessions;

  static Chatter NewChatter();

  void EndSession(PublicKey const& partnerIdentity);

  std::shared_ptr<PublicKey> InitiateHandshake(
      PublicKey const& partnerIdentity);

  // returns (myEphemeralPub, checkKey)
  std::pair<std::shared_ptr<PublicKey>, SymmetricKey> ReturnHandshake(
      PublicKey const& partnerIdentity,
      PublicKey const& partnerEphemeral);

  SymmetricKey FinalizeHandshake(PublicKey const& partnerIdentity,
                                 PublicKey const& partnerEphemeral);

  std::unique_ptr<Message> SendMessage(PublicKey const& partnerIdentity,
                                       std::string const& plaintext);

  std::string ReceiveMessage(Message const& message);
};

// Protocol helpers
SymmetricKey HandshakeHelper(SymmetricKey Ab, SymmetricKey aB, SymmetricKey ab);
std::pair<std::unique_ptr<SymmetricKey>, std::unique_ptr<SymmetricKey>>
DeriveRootKey(SymmetricKey const& rootKey, SymmetricKey const& dhOut);
std::pair<std::unique_ptr<SymmetricKey>, std::unique_ptr<SymmetricKey>>
DeriveRootKeyFromDH(SymmetricKey const& rootKey,
                    KeyPair const& kp,
                    PublicKey const& pub);

std::unique_ptr<SymmetricKey> RatchetRoot(
    std::unique_ptr<SymmetricKey> rootKey);

std::pair<std::unique_ptr<SymmetricKey>, std::unique_ptr<SymmetricKey>>
DeriveChainKey(SymmetricKey const& chainKey);

std::string TryCachedKeys(
    Message const& m,
    std::unordered_map<int, std::unique_ptr<SymmetricKey>> const& cache);

} // namespace chatterbox
