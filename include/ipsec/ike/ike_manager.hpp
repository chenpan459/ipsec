#pragma once

#include "ipsec/config_center.hpp"
#include "ipsec/crypto/crypto_provider.hpp"
#include "ipsec/ike/ike_rekey.hpp"
#include "ipsec/ike/ike_retransmit.hpp"
#include "ipsec/ike/ike_session.hpp"
#include "ipsec/netlink/xfrm_handler.hpp"
#include "ipsec/sa/sa_database.hpp"
#include "ipsec/timer/timer_wheel.hpp"
#include "ipsec/transport/udp_transport.hpp"

#include <memory>
#include <unordered_map>

namespace ipsec::ike {

// IKEv2 Manager：协商控制中心，串联配置中心、会话、定时器、传输与内核
class IkeManager {
public:
    IkeManager();
    ~IkeManager();

    bool init(const Endpoint& bind_addr, bool nat_t = false);
    void shutdown();

    bool create_tunnel(const TunnelConfig& cfg);
    void delete_tunnel(const std::string& name);
    void start_tunnel(const std::string& name);

    void run_once(int timeout_ms = 100);
    void run();

    ConfigCenter& config() { return config_; }
    sa::SaDatabase& sa_db() { return sa_db_; }

private:
    ConfigCenter config_;
    sa::SaDatabase sa_db_;
    std::unique_ptr<crypto::CryptoProvider> crypto_;
    netlink::XfrmHandler xfrm_;
    transport::UdpTransport transport_;
    timer::TimerWheel timer_wheel_;
    IkeRetransmit retransmit_;
    IkeRekey rekey_;

    std::unordered_map<std::string, std::shared_ptr<IkeSession>> sessions_;
    bool running_{false};

    void on_packet(const Endpoint& from, const ByteBuffer& data);
    void schedule_dpd(std::shared_ptr<IkeSession> session);
    IkeSpi allocate_spi();
};

}  // namespace ipsec::ike
