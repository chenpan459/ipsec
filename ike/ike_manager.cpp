#include "ipsec/ike/ike_manager.hpp"

#include "ipsec/ike_constants.hpp"
#include "ipsec/ike/ike_nat_t.hpp"
#include "ipsec/ike/ike_payload_builder.hpp"
#include "ipsec/ike/ike_payload_parser.hpp"

#include <openssl/rand.h>
#include <iostream>

namespace ipsec::ike {

IkeManager::IkeManager()
    : crypto_(crypto::create_openssl_provider()),
      retransmit_(timer_wheel_),
      rekey_(timer_wheel_, sa_db_) {}

IkeManager::~IkeManager() { shutdown(); }

bool IkeManager::init(const Endpoint& bind_addr, bool nat_t) {
    transport_.set_handler([this](const Endpoint& from, const ByteBuffer& data) {
        on_packet(from, data);
    });
    uint16_t port = IkeNatT::port(nat_t);
    Endpoint local = bind_addr;
    local.port = port;
    return transport_.bind(local, nat_t);
}

void IkeManager::shutdown() {
    running_ = false;
    sessions_.clear();
}

IkeSpi IkeManager::allocate_spi() {
    IkeSpi spi{};
    RAND_bytes(spi.data(), 8);
    return spi;
}

bool IkeManager::create_tunnel(const TunnelConfig& cfg) {
    config_.add_tunnel(cfg);

    auto spi = allocate_spi();
    auto ike_sa = std::make_shared<sa::IkeSa>(spi, IkeRole::Initiator);
    ike_sa->set_lifetime(std::chrono::seconds(cfg.lifetime_sec));
    sa_db_.add_ike_sa(ike_sa);

    auto session = std::make_shared<IkeSession>(cfg, ike_sa, *crypto_, sa_db_, xfrm_,
                                                  retransmit_);
    session->set_send_fn([this](const Endpoint& remote, const ByteBuffer& pkt) {
        transport_.send_to(remote, pkt);
    });
    sessions_[cfg.name] = session;
    schedule_dpd(session);

    rekey_.schedule(ike_sa, cfg.rekey_margin_sec, [this, name = cfg.name](auto sa) {
        std::cerr << "[rekey] tunnel=" << name << " ike_sa rekey triggered\n";
        (void)sa;
    });

    return true;
}

void IkeManager::delete_tunnel(const std::string& name) {
    auto it = sessions_.find(name);
    if (it != sessions_.end()) {
        rekey_.cancel(it->second->ike_sa());
        retransmit_.cancel_all(it->second->ike_sa()->initiator_spi());
        sa_db_.remove_ike_sa(it->second->ike_sa()->initiator_spi());
        sessions_.erase(it);
    }
    config_.remove_tunnel(name);
}

void IkeManager::start_tunnel(const std::string& name) {
    auto it = sessions_.find(name);
    if (it == sessions_.end()) return;
    it->second->start_initiator();
}

void IkeManager::on_packet(const Endpoint& from, const ByteBuffer& data) {
    try {
        IkeHeader hdr;
        if (!IkePayloadParser::parse_header(data, hdr)) return;

        auto sa = sa_db_.find_ike_sa(hdr.initiator_spi);
        if (!sa) {
            // new responder session: match tunnel by remote endpoint
            for (const auto& cfg : config_.list_tunnels()) {
                if (cfg.remote.addr == from.addr) {
                    auto session_it = sessions_.find(cfg.name);
                    if (session_it != sessions_.end()) {
                        session_it->second->handle_message(from, data);
                    }
                    return;
                }
            }
            return;
        }

        for (auto& [_, session] : sessions_) {
            if (session->ike_sa() == sa) {
                session->handle_message(from, data);
                return;
            }
        }
    } catch (const std::exception& e) {
        std::cerr << "[ike] parse error: " << e.what() << "\n";
    }
}

void IkeManager::schedule_dpd(std::shared_ptr<IkeSession> session) {
    auto cfg = config_.get_tunnel(session->name());
    if (!cfg) return;

    timer_wheel_.schedule(std::chrono::seconds(cfg->dpd_interval_sec),
                          [this, session]() {
                              IkeHeader hdr{};
                              hdr.initiator_spi = session->ike_sa()->initiator_spi();
                              hdr.responder_spi = session->ike_sa()->responder_spi();
                              hdr.exchange_type = static_cast<uint8_t>(ExchangeType::Informational);
                              hdr.message_id = session->ike_sa()->message_id();
                              auto notify = IkePayloadBuilder::build_notify_payload(
                                  NotifyType::None, {});
                              auto pkt = IkePayloadBuilder::assemble(hdr, {{PayloadType::Notify, notify}});
                              Endpoint remote = config_.get_tunnel(session->name())->remote;
                              transport_.send_to(remote, pkt);
                          },
                          true);
}

void IkeManager::run_once(int timeout_ms) {
    transport_.poll(timeout_ms);
    timer_wheel_.tick(std::chrono::steady_clock::now());
}

void IkeManager::run() {
    running_ = true;
    while (running_) {
        run_once(100);
    }
}

}  // namespace ipsec::ike
