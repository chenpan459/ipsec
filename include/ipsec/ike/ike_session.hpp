#pragma once

#include "ipsec/crypto/crypto_provider.hpp"
#include "ipsec/ike/ike_retransmit.hpp"
#include "ipsec/ike/ike_state_machine.hpp"
#include "ipsec/netlink/xfrm_handler.hpp"
#include "ipsec/sa/sa_database.hpp"
#include "ipsec/transport/udp_transport.hpp"
#include "ipsec/types.hpp"

#include <functional>
#include <memory>
#include <string>

namespace ipsec::ike {

class IkeSession {
public:
    IkeSession(TunnelConfig config,
               std::shared_ptr<sa::IkeSa> ike_sa,
               crypto::CryptoProvider& crypto,
               sa::SaDatabase& sa_db,
               netlink::XfrmHandler& xfrm,
               IkeRetransmit& retransmit);

    const std::string& name() const { return config_.name; }
    std::shared_ptr<sa::IkeSa> ike_sa() const { return ike_sa_; }
    SessionState state() const;

    using SendFn = std::function<void(const Endpoint&, const ByteBuffer&)>;
    void set_send_fn(SendFn fn) { send_fn_ = std::move(fn); }

    void start_initiator();
    void handle_message(const Endpoint& from, const ByteBuffer& raw);

private:
    SendFn send_fn_;
    TunnelConfig config_;
    std::shared_ptr<sa::IkeSa> ike_sa_;
    crypto::CryptoProvider& crypto_;
    sa::SaDatabase& sa_db_;
    netlink::XfrmHandler& xfrm_;
    IkeRetransmit& retransmit_;
    std::unique_ptr<IkeStateMachine> fsm_;

    void send_ike_sa_init();
    void handle_ike_sa_init(const IkeMessage& msg, bool response);
    void send_ike_auth();
    void handle_ike_auth(const IkeMessage& msg, bool response);
    void install_child_sa();
    void derive_ike_keys();

    void send_packet(const ByteBuffer& pkt, bool start_retransmit = true);
    ByteBuffer build_auth_octets(bool initiator);
    IkeSpi generate_spi();
};

}  // namespace ipsec::ike
