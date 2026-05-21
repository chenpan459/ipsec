#pragma once

#include "ipsec/types.hpp"

namespace ipsec::ike {

class IkeNatT {
public:
    static bool detect_nat_keepalive(const ByteBuffer& data);
    static ByteBuffer wrap_nat_t(const ByteBuffer& ike_packet);
    static ByteBuffer unwrap_nat_t(ByteBuffer data);
    static uint16_t port(bool behind_nat);
};

}  // namespace ipsec::ike
