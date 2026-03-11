#include <cstdint>
#include <iostream>
#include <memory>
#include <utility>
#include <string>

#include "chatterbox/bytes.hpp"
#include "chatterbox/aesgcm.hpp"
#include "chatterbox/chatter.hpp"
#include "chatterbox/ecdh.hpp"

using namespace chatterbox;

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

  return 0;
}