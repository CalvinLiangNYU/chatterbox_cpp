#include <iostream>

#include "chatterbox/bytes.hpp"
#include "chatterbox/chatter.hpp"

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
  std::cout << "Bob got: " << alice.ReceiveMessage(*m3) << "\n";

  auto m4 = bob.SendMessage(alice.Identity.pub,
                            "General Kenobi, you are a bold one");
  std::cout << "Alice got: " << bob.ReceiveMessage(*m4) << "\n";
  auto m5 = bob.SendMessage(alice.Identity.pub, "");
  std::cout << "Alice got: " << bob.ReceiveMessage(*m5) << "\n";
  auto m6 = bob.SendMessage(alice.Identity.pub, "");
  std::cout << "Alice got: " << bob.ReceiveMessage(*m6) << "\n";
  auto m7 = bob.SendMessage(alice.Identity.pub, "");
  std::cout << "Alice got: " << bob.ReceiveMessage(*m7) << "\n";
  auto m8 = bob.SendMessage(alice.Identity.pub,
                            "General Kenobi, you are a bold one");
  std::cout << "Alice got: " << bob.ReceiveMessage(*m4) << "\n";
  auto m5 = bob.SendMessage(alice.Identity.pub, "");
  std::cout << "Alice got: " << bob.ReceiveMessage(*m4) << "\n";
  auto m6 = bob.SendMessage(alice.Identity.pub, "");
  std::cout << "Alice got: " << bob.ReceiveMessage(*m4) << "\n";
  auto m7 = bob.SendMessage(alice.Identity.pub, "");
  std::cout << "Alice got: " << bob.ReceiveMessage(*m4) << "\n";

  return 0;
}