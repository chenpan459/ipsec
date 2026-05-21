#pragma once

#include "ipsec/types.hpp"
#include "ipsec/sa/ike_sa.hpp"

namespace ipsec::ike {

class IkePayloadBuilder {
public:
    static ByteBuffer build_header(const IkeHeader& hdr);
    static ByteBuffer build_sa_payload(const Proposal& proposal, bool ike = true);
    static ByteBuffer build_ke_payload(DhGroup group, const ByteBuffer& pub_key);
    static ByteBuffer build_nonce_payload(const ByteBuffer& nonce);
    static ByteBuffer build_auth_payload(const ByteBuffer& auth_data);
    static ByteBuffer build_id_payload(PayloadType type, const std::string& identity);
    static ByteBuffer build_ts_payload(PayloadType type, const TrafficSelector& ts);
    static ByteBuffer build_notify_payload(NotifyType type, const ByteBuffer& data = {});
    static ByteBuffer assemble(const IkeHeader& hdr,
                               const std::vector<std::pair<PayloadType, ByteBuffer>>& payloads);
};

}  // namespace ipsec::ike
