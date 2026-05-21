#pragma once

#include "ipsec/types.hpp"

namespace ipsec::ike {

class IkePayloadParser {
public:
    static bool parse_header(const ByteBuffer& data, IkeHeader& hdr);
    static IkeMessage parse(const ByteBuffer& data);
    static std::vector<ParsedPayload> parse_payloads(const ByteBuffer& data, size_t offset,
                                                     uint8_t first_payload);
};

}  // namespace ipsec::ike
