#pragma once

#include <cstdint>

namespace ipsec {

constexpr uint16_t IKE_PORT = 500;
constexpr uint16_t IKE_NAT_PORT = 4500;
constexpr uint8_t IKE_VERSION = 0x20;
constexpr uint8_t FLAG_INITIATOR = 0x08;
constexpr uint8_t FLAG_RESPONSE = 0x20;

constexpr uint32_t RETRANSMIT_INITIAL_MS = 500;
constexpr uint32_t RETRANSMIT_MAX_MS = 32000;
constexpr uint32_t RETRANSMIT_MAX_ATTEMPTS = 5;

constexpr uint32_t NONCE_SIZE = 32;
constexpr uint32_t KEYMAT_SIZE = 64;

}  // namespace ipsec
