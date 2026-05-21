#include "ipsec/ike/ike_payload_builder.hpp"

#include <arpa/inet.h>
#include <cstring>

namespace ipsec::ike {

namespace {

void write_u32(ByteBuffer& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

void write_u16(ByteBuffer& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(v & 0xFF));
}

ByteBuffer wrap_payload(PayloadType type, PayloadType next, const ByteBuffer& body) {
    ByteBuffer out;
    out.push_back(static_cast<uint8_t>(type));
    out.push_back(static_cast<uint8_t>(next));
    write_u16(out, static_cast<uint16_t>(4 + body.size()));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

}  // namespace

ByteBuffer IkePayloadBuilder::build_header(const IkeHeader& hdr) {
    ByteBuffer buf(28);
    std::memcpy(buf.data(), hdr.initiator_spi.data(), 8);
    std::memcpy(buf.data() + 8, hdr.responder_spi.data(), 8);
    buf[16] = hdr.next_payload;
    buf[17] = hdr.version;
    buf[18] = hdr.exchange_type;
    buf[19] = hdr.flags;
    write_u32(buf, hdr.message_id);
    write_u32(buf, hdr.length);
    return buf;
}

ByteBuffer IkePayloadBuilder::build_sa_payload(const Proposal& proposal, bool ike) {
    ByteBuffer body;
    body.push_back(ike ? 1 : 0);  // proposal num
    body.push_back(1);            // protocol id: IKE=1, ESP=3
    body.push_back(0);
    body.push_back(0);
    write_u16(body, 0);  // SPI size
    body.push_back(ike ? 4 : 3);  // num transforms

    auto add_transform = [&](TransformType t, uint16_t id) {
        body.push_back(3);  // transform num
        body.push_back(static_cast<uint8_t>(t));
        body.push_back(0);
        body.push_back(0);
        write_u16(body, 12);  // attribute type+value
        write_u16(body, id);
    };

    if (ike) {
        add_transform(TransformType::Encryption, static_cast<uint16_t>(proposal.enc));
        add_transform(TransformType::Prf, static_cast<uint16_t>(proposal.prf));
        add_transform(TransformType::Integrity, static_cast<uint16_t>(proposal.integ));
        add_transform(TransformType::Dh, static_cast<uint16_t>(proposal.dh));
    } else {
        add_transform(TransformType::Encryption, static_cast<uint16_t>(proposal.enc));
        add_transform(TransformType::Integrity, static_cast<uint16_t>(proposal.integ));
    }
    return wrap_payload(PayloadType::Sa, PayloadType::None, body);
}

ByteBuffer IkePayloadBuilder::build_ke_payload(DhGroup group, const ByteBuffer& pub_key) {
    ByteBuffer body;
    write_u16(body, static_cast<uint16_t>(group));
    body.insert(body.end(), pub_key.begin(), pub_key.end());
    return wrap_payload(PayloadType::Ke, PayloadType::None, body);
}

ByteBuffer IkePayloadBuilder::build_nonce_payload(const ByteBuffer& nonce) {
    return wrap_payload(PayloadType::Nonce, PayloadType::None, nonce);
}

ByteBuffer IkePayloadBuilder::build_auth_payload(const ByteBuffer& auth_data) {
    ByteBuffer body;
    body.push_back(2);  // AUTH_PSK
    body.push_back(0);
    body.push_back(0);
    body.push_back(0);
    body.insert(body.end(), auth_data.begin(), auth_data.end());
    return wrap_payload(PayloadType::Auth, PayloadType::None, body);
}

ByteBuffer IkePayloadBuilder::build_id_payload(PayloadType type, const std::string& identity) {
    ByteBuffer body;
    body.push_back(2);  // ID_FQDN
    body.push_back(0);
    body.push_back(0);
    body.push_back(0);
    body.insert(body.end(), identity.begin(), identity.end());
    return wrap_payload(type, PayloadType::None, body);
}

ByteBuffer IkePayloadBuilder::build_ts_payload(PayloadType type, const TrafficSelector& ts) {
    ByteBuffer body;
    body.push_back(1);  // num TS
    body.push_back(ts.ts_type);
    body.push_back(0);
    body.push_back(0);
    write_u16(body, ts.start_port);
    write_u16(body, ts.end_port);
    in_addr addr{};
    inet_pton(AF_INET, ts.start_addr.c_str(), &addr);
    uint32_t start = ntohl(addr.s_addr);
    inet_pton(AF_INET, ts.end_addr.c_str(), &addr);
    uint32_t end = ntohl(addr.s_addr);
    write_u32(body, start);
    write_u32(body, end);
    return wrap_payload(type, PayloadType::None, body);
}

ByteBuffer IkePayloadBuilder::build_notify_payload(NotifyType type, const ByteBuffer& data) {
    ByteBuffer body(4, 0);
    write_u16(body, static_cast<uint16_t>(type));
    body.insert(body.end(), data.begin(), data.end());
    return wrap_payload(PayloadType::Notify, PayloadType::None, body);
}

ByteBuffer IkePayloadBuilder::assemble(
    const IkeHeader& hdr,
    const std::vector<std::pair<PayloadType, ByteBuffer>>& payloads) {
    ByteBuffer msg;
    IkeHeader h = hdr;
    if (!payloads.empty()) {
        h.next_payload = static_cast<uint8_t>(payloads.front().first);
    }
    msg.resize(28);
    std::memcpy(msg.data(), h.initiator_spi.data(), 8);
    std::memcpy(msg.data() + 8, h.responder_spi.data(), 8);

    for (size_t i = 0; i < payloads.size(); ++i) {
        auto pl = payloads[i].second;
        if (i + 1 < payloads.size()) {
            pl[1] = static_cast<uint8_t>(payloads[i + 1].first);
        } else {
            pl[1] = 0;
        }
        msg.insert(msg.end(), pl.begin(), pl.end());
    }

    write_u32(msg, static_cast<uint32_t>(msg.size()));
    msg[16] = h.next_payload;
    msg[17] = h.version;
    msg[18] = h.exchange_type;
    msg[19] = h.flags;
    write_u32(msg, h.message_id);
    return msg;
}

}  // namespace ipsec::ike
