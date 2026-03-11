#include <cstdint>
#include <cstdio>
#include <format>
#include <ios>
#include <iostream>
#include <memory>
#include <span>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "chatterbox/aesgcm.hpp"
#include "chatterbox/bytes.hpp"
#include "chatterbox/chatter.hpp"
#include "chatterbox/ecdh.hpp"

using namespace chatterbox;

constexpr bool VERBOSE = true;

std::vector<uint8_t> hex_string_to_uint8(std::string const& hex_str)
{
  std::vector<uint8_t> data;
  // Check if the string length is even
  if (hex_str.length() % 2 != 0) {
    // Handle error: hex string must have an even number of characters
    return data;
  }

  // Use stringstream to interpret the substring as a hexadecimal number
  std::stringstream ss;

  for (size_t i = 0; i < hex_str.length(); i += 2) {
    std::string byte_str = hex_str.substr(i, 2);
    unsigned int value;
    ss << std::hex << byte_str;
    ss >> value;
    // Cast the value to uint8_t (it should be in the 0-255 range if input is
    // correct)
    data.push_back(static_cast<uint8_t>(value));
  }
  return data;
}

std::string uint8_to_hex_string(std::span<uint8_t const> bytes)
{
  std::string hex;
  hex.reserve(2 * bytes.size());
  for (auto b : bytes) {
    hex += std::format("{:02x}", b);
  }
  return hex;
}

std::string PrintHandle(PublicKey const* pk)
{
  if (pk != nullptr) {
    return uint8_to_hex_string(pk->Fingerprint());
  }

  return "[null]";
}

std::unique_ptr<Message> CheckSend(Chatter& sender,
                                   Chatter& receiver,
                                   std::string const& plaintext)
{
  if (VERBOSE) {
    std::printf("%s attempting to send plaintext \"%s\" to %s\n",
                PrintHandle(&sender.Identity.pub).c_str(), plaintext.c_str(),
                PrintHandle(&receiver.Identity.pub).c_str());
  }

  std::unique_ptr<Message> message;
  try {
    message = sender.SendMessage(receiver.Identity.pub, plaintext);
  } catch (std::exception const& e) {
    std::cerr << e.what() << '\n';
    throw;
  }

  if (VERBOSE) {
    std::printf("Sent with counter: %d, next DH share: %s, ciphertext: %s\n",
                message->Counter, PrintHandle(message->NextDHRatchet.get()).c_str(),
                uint8_to_hex_string(message->Ciphertext).c_str());
  }

  return message;
}

bool CheckReceive(Chatter& receiver,
                  Message const& message,
                  std::string const& intendedPlaintext)
{
  if (VERBOSE) {
    std::printf(
        "%s receiving message from %s, counter: %d, next DH share: %s, "
        "ciphertext: %s\n",
        PrintHandle(message.Receiver.get()).c_str(), PrintHandle(message.Sender.get()).c_str(),
        message.Counter, PrintHandle(message.NextDHRatchet.get()).c_str(),
        uint8_to_hex_string(message.Ciphertext).c_str());
  }

  std::string received;

  try {
    received = receiver.ReceiveMessage(message);
  } catch (std::runtime_error const& e) {
    std::cerr << "Error receiving message:\n";
    std::cerr << e.what() << '\n';
    throw;
  }

  // Check the plaintext is correct, if the target is known.
  if (intendedPlaintext != "" && received != intendedPlaintext) {
    std::cerr << "Message not decrypted successfully\n";
    return false;
  }

  if (VERBOSE) {
    std::printf("%s decrypted plaintext \"%s\"\n",
                PrintHandle(&receiver.Identity.pub).c_str(), received.c_str());
  }

  return true;
}

bool CheckSendReceive(Chatter& sender,
                      Chatter& receiver,
                      std::string const& plaintext)
{
  auto message = CheckSend(sender, receiver, plaintext);
  return CheckReceive(receiver, *message, plaintext);
}

int main()
{
  // Optional: deterministic test mode like the Go code
  // SetFixedRandomness(true);

  Chatter alice = Chatter::NewChatter();
  Chatter bob   = Chatter::NewChatter();

  // Handshake:
  auto a_eph              = alice.InitiateHandshake(bob.Identity.pub);
  auto [b_eph, bob_check] = bob.ReturnHandshake(alice.Identity.pub, *a_eph);
  auto alice_check        = alice.FinalizeHandshake(bob.Identity.pub, *b_eph);

  if (!bytes_equal(bob_check.key, alice_check.key)) {
    std::cerr << "Handshake check key mismatch\n";
    return 1;
  }

  // Messaging:
  auto m1 = alice.SendMessage(bob.Identity.pub, "hello bob");
  std::cout << "Bob got: " << bob.ReceiveMessage(*m1) << "\n";

  auto m2 = bob.SendMessage(alice.Identity.pub, "hello alice");
  std::cout << "Alice got: " << alice.ReceiveMessage(*m2) << "\n";

  auto m3 = alice.SendMessage(bob.Identity.pub, "Hello there!");
  std::cout << "Bob got: " << bob.ReceiveMessage(*m3) << "\n";

  auto m4 = bob.SendMessage(alice.Identity.pub,
                            "General Kenobi, you are a bold one");
  std::cout << "Alice got: " << alice.ReceiveMessage(*m4) << "\n";
  auto m5 = bob.SendMessage(alice.Identity.pub,
                            "I find your behavior bewildering...");
  std::cout << "Alice got: " << alice.ReceiveMessage(*m5) << "\n";
  auto m6
      = bob.SendMessage(alice.Identity.pub, "Surely you realize you're doomed");
  std::cout << "Alice got: " << alice.ReceiveMessage(*m6) << "\n";
  auto m7 = bob.SendMessage(alice.Identity.pub, "Kill him!");
  std::cout << "Alice got: " << alice.ReceiveMessage(*m7) << "\n";
  auto m8
      = bob.SendMessage(alice.Identity.pub,
                        "Back away. I will deal with this Jedi slime myself. ");
  std::cout << "Alice got: " << alice.ReceiveMessage(*m8) << "\n";

  auto m9 = alice.SendMessage(bob.Identity.pub, "Your move");
  std::cout << "Bob got: " << bob.ReceiveMessage(*m9) << "\n";
  auto m10 = alice.SendMessage(bob.Identity.pub, "...");
  std::cout << "Bob got: " << bob.ReceiveMessage(*m10) << "\n";

  auto m11 = bob.SendMessage(alice.Identity.pub,
                             " You fool. I have been trained in your Jedi arts "
                             "by Count Dooku himself.");
  std::cout << "Alice got: " << alice.ReceiveMessage(*m11) << "\n";
  auto m12 = bob.SendMessage(alice.Identity.pub, "Attack, Kenobi.");
  std::cout << "Alice got: " << alice.ReceiveMessage(*m12) << "\n";

  auto m13 = alice.SendMessage(
      bob.Identity.pub,
      "You forget I trained the Jedi that defeated Count Dooku!");
  std::cout << "Bob got: " << bob.ReceiveMessage(*m13) << "\n";
  auto m14 = alice.SendMessage(
      bob.Identity.pub,
      "I may not defeat your droids, but my troops certainly will.");
  std::cout << "Bob got: " << bob.ReceiveMessage(*m14) << "\n";

  auto m15 = bob.SendMessage(alice.Identity.pub,
                             "Army or not, you must realize you are doomed.");
  std::cout << "Alice got: " << alice.ReceiveMessage(*m15) << "\n";

  auto m16 = alice.SendMessage(bob.Identity.pub, "I don't think so.");
  std::cout << "Bob got: " << bob.ReceiveMessage(*m16) << "\n";

  std::cout << "\nTesting CheckSendReceive functions\n";

  CheckSendReceive(alice, bob, "Hello there!") ?: throw;
  CheckSendReceive(bob, alice, "General Kenobi, you are a bold one") ?: throw;
  CheckSendReceive(bob, alice, "I find your behavior bewildering...") ?: throw;
  CheckSendReceive(bob, alice, "Surely you realize you're doomed") ?: throw;
  CheckSendReceive(bob, alice, "Kill him!") ?: throw;
  CheckSendReceive(bob, alice, "Back away. I will deal with this Jedi slime myself. ") ?: throw;
  CheckSendReceive(alice, bob, "Your move") ?: throw;
  CheckSendReceive(alice, bob, "...") ?: throw;
  CheckSendReceive(bob, alice, " You fool. I have been trained in your Jedi arts by Count Dooku himself.") ?: throw;
  CheckSendReceive(bob, alice, "Attack, Kenobi.") ?: throw;
  CheckSendReceive(alice, bob, "You forget I trained the Jedi that defeated Count Dooku!") ?: throw;
  CheckSendReceive( alice, bob, "I may not defeat your droids, but my troops certainly will.") ?: throw;
  CheckSendReceive(bob, alice, "Army or not, you must realize you are doomed.") ?: throw;
  CheckSendReceive(alice, bob, "I don't think so.") ?: throw;

  return 0;
}