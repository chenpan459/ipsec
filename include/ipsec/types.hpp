#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ipsec {

using IkeSpi = std::array<uint8_t, 8>;
using IpAddress = std::string;
using ByteBuffer = std::vector<uint8_t>;

struct Endpoint {
    IpAddress addr;
    uint16_t port{500};
};

enum class IkeRole { Initiator, Responder };

enum class SessionState {
    Idle,
    IkeSaInitSent,
    IkeSaInitRecv,
    IkeAuthSent,
    IkeAuthRecv,
    Established,
    Rekeying,
    Deleting,
    Failed,
};

enum class ExchangeType : uint8_t {
    IkeSaInit = 34,
    IkeAuth = 35,
    CreateChildSa = 36,
    Informational = 37,
};

enum class PayloadType : uint8_t {
    None = 0,
    Sa = 33,
    Ke = 34,
    Idi = 35,
    Idr = 36,
    Cert = 37,
    CertReq = 38,
    Auth = 39,
    Nonce = 40,
    Notify = 41,
    Delete = 42,
    VendorId = 43,
    TsInitiator = 44,
    TsResponder = 45,
    Encrypted = 46,
    Config = 47,
    Eap = 48,
    HashUrl = 49,
    HashUrlR = 50,
    Sk = 51,
};

enum class NotifyType : uint16_t {
    None = 0,
    InvalidKePayload = 17,
    AuthenticationFailed = 24,
    NoProposalChosen = 14,
    RekeySa = 16393,
    DeleteSa = 16391,
};

enum class TransformType : uint8_t {
    Encryption = 1,
    Prf = 2,
    Integrity = 3,
    Dh = 4,
};

enum class EncryptionAlg : uint16_t {
    AesCbc128 = 12,
    AesGcm128 = 20,
    AesGcm256 = 28,
};

enum class IntegrityAlg : uint16_t {
    HmacSha256 = 12,
    HmacSha384 = 13,
};

enum class PrfAlg : uint16_t {
    HmacSha256 = 5,
    HmacSha384 = 6,
};

enum class DhGroup : uint16_t {
    Modp2048 = 14,
    Ecp256 = 19,
    Ecp384 = 20,
};

struct Proposal {
    uint8_t proto_id{3};  // ESP
    EncryptionAlg enc{EncryptionAlg::AesGcm128};
    IntegrityAlg integ{IntegrityAlg::HmacSha256};
    PrfAlg prf{PrfAlg::HmacSha256};
    DhGroup dh{DhGroup::Ecp256};
};

struct TrafficSelector {
    uint8_t ts_type{7};  // TS_IPV4_ADDR_RANGE
    uint16_t start_port{0};
    uint16_t end_port{65535};
    IpAddress start_addr;
    IpAddress end_addr;
};

struct TunnelConfig {
    std::string name;
    Endpoint local;
    Endpoint remote;
    Proposal ike_proposal;
    Proposal child_proposal;
    TrafficSelector local_ts;
    TrafficSelector remote_ts;
    std::string psk;
    bool nat_traversal{true};
    uint32_t dpd_interval_sec{30};
    uint32_t rekey_margin_sec{300};
    uint32_t lifetime_sec{3600};
};

struct IkeHeader {
    IkeSpi initiator_spi{};
    IkeSpi responder_spi{};
    uint8_t next_payload{0};
    uint8_t version{0x20};  // IKEv2
    uint8_t exchange_type{0};
    uint8_t flags{0};
    uint32_t message_id{0};
    uint32_t length{0};
};

struct ParsedPayload {
    PayloadType type{PayloadType::None};
    ByteBuffer data;
};

struct IkeMessage {
    IkeHeader header;
    std::vector<ParsedPayload> payloads;
    ByteBuffer raw;
};

}  // namespace ipsec
