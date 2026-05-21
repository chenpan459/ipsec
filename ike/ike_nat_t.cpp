#include "ipsec/ike/ike_nat_t.hpp"

#include "ipsec/ike_constants.hpp"

namespace ipsec::ike {

bool IkeNatT::detect_nat_keepalive(const ByteBuffer& data) {
    return data.size() == 1 && data[0] == 0xFF;
}

ByteBuffer IkeNatT::wrap_nat_t(const ByteBuffer& ike_packet) {
    ByteBuffer out;
    out.push_back(0);
    out.insert(out.end(), ike_packet.begin(), ike_packet.end());
    return out;
}

ByteBuffer IkeNatT::unwrap_nat_t(ByteBuffer data) {
    if (!data.empty() && data[0] == 0) {
        data.erase(data.begin());
    }
    return data;
}

uint16_t IkeNatT::port(bool behind_nat) {
    return behind_nat ? IKE_NAT_PORT : IKE_PORT;
}

}  // namespace ipsec::ike
