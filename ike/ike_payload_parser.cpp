#include "ipsec/ike/ike_payload_parser.hpp"

#include <cstring>
#include <stdexcept>

namespace ipsec::ike {

namespace {

uint32_t read_u32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint16_t read_u16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

}  // namespace

bool IkePayloadParser::parse_header(const ByteBuffer& data, IkeHeader& hdr) {
    if (data.size() < 28) return false;
    std::memcpy(hdr.initiator_spi.data(), data.data(), 8);
    std::memcpy(hdr.responder_spi.data(), data.data() + 8, 8);
    hdr.next_payload = data[16];
    hdr.version = data[17];
    hdr.exchange_type = data[18];
    hdr.flags = data[19];
    hdr.message_id = read_u32(data.data() + 20);
    hdr.length = read_u32(data.data() + 24);
    return hdr.version == 0x20;
}

IkeMessage IkePayloadParser::parse(const ByteBuffer& data) {
    IkeMessage msg;
    msg.raw = data;
    if (!parse_header(data, msg.header)) {
        throw std::runtime_error("invalid IKE header");
    }
    if (data.size() < msg.header.length) {
        throw std::runtime_error("truncated IKE message");
    }
    msg.payloads = parse_payloads(data, 28, msg.header.next_payload);
    return msg;
}

std::vector<ParsedPayload> IkePayloadParser::parse_payloads(const ByteBuffer& data,
                                                            size_t offset,
                                                            uint8_t first_payload) {
    std::vector<ParsedPayload> result;
    uint8_t next = first_payload;
    while (next != 0) {
        if (offset + 4 > data.size()) break;
        auto type = static_cast<PayloadType>(next);
        uint16_t length = read_u16(data.data() + offset + 2);
        if (length < 4 || offset + length > data.size()) break;

        ParsedPayload p;
        p.type = type;
        p.data.assign(data.begin() + static_cast<ptrdiff_t>(offset + 4),
                      data.begin() + static_cast<ptrdiff_t>(offset + length));
        result.push_back(std::move(p));

        next = data[offset + 1];
        offset += length;
    }
    return result;
}

}  // namespace ipsec::ike
