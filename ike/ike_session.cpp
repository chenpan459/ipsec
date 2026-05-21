#include "ipsec/ike/ike_session.hpp"

#include "ipsec/ike_constants.hpp"
#include "ipsec/ike/ike_nat_t.hpp"
#include "ipsec/ike/ike_payload_builder.hpp"
#include "ipsec/ike/ike_payload_parser.hpp"

#include <openssl/rand.h>
#include <cstring>
#include <iostream>

namespace ipsec::ike {

IkeSession::IkeSession(TunnelConfig config,
                       std::shared_ptr<sa::IkeSa> ike_sa,
                       crypto::CryptoProvider& crypto,
                       sa::SaDatabase& sa_db,
                       netlink::XfrmHandler& xfrm,
                       IkeRetransmit& retransmit)
    : config_(std::move(config)),
      ike_sa_(std::move(ike_sa)),
      crypto_(crypto),
      sa_db_(sa_db),
      xfrm_(xfrm),
      retransmit_(retransmit),
      fsm_(std::make_unique<IkeStateMachine>(*ike_sa_)) {}

SessionState IkeSession::state() const { return ike_sa_->state(); }

IkeSpi IkeSession::generate_spi() {
    IkeSpi spi{};
    RAND_bytes(spi.data(), 8);
    return spi;
}

void IkeSession::start_initiator() {
    if (ike_sa_->initiator_spi()[0] == 0 && ike_sa_->initiator_spi()[7] == 0) {
        // SPI assigned externally
    }
    fsm_->transition(StateEvent::SendIkeSaInit);
    send_ike_sa_init();
}

void IkeSession::send_ike_sa_init() {
    auto nonce = crypto_.generate_nonce(NONCE_SIZE);
    auto dh_priv = crypto_.dh_generate_keypair(config_.ike_proposal.dh);
    ByteBuffer dh_pub = dh_priv;

    ike_sa_->set_nonce_i(std::move(nonce));
    ike_sa_->set_dh_keys(std::move(dh_priv), std::move(dh_pub));
    ike_sa_->set_proposal(config_.ike_proposal);

    IkeHeader hdr{};
    hdr.initiator_spi = ike_sa_->initiator_spi();
    hdr.exchange_type = static_cast<uint8_t>(ExchangeType::IkeSaInit);
    hdr.flags = FLAG_INITIATOR;
    hdr.message_id = ike_sa_->message_id();

    std::vector<std::pair<PayloadType, ByteBuffer>> payloads;
    payloads.emplace_back(PayloadType::Sa,
                          IkePayloadBuilder::build_sa_payload(config_.ike_proposal, true));
    payloads.emplace_back(PayloadType::Ke, IkePayloadBuilder::build_ke_payload(
                                               config_.ike_proposal.dh, ike_sa_->dh_public()));
    payloads.emplace_back(PayloadType::Nonce,
                          IkePayloadBuilder::build_nonce_payload(ike_sa_->nonce_i()));

    auto pkt = IkePayloadBuilder::assemble(hdr, payloads);
    send_packet(pkt);
}

void IkeSession::handle_ike_sa_init(const IkeMessage& msg, bool response) {
    for (const auto& p : msg.payloads) {
        if (p.type == PayloadType::Nonce) {
            if (ike_sa_->role() == IkeRole::Initiator) {
                ike_sa_->set_nonce_r(p.data);
            } else {
                ike_sa_->set_nonce_i(p.data);
            }
        } else if (p.type == PayloadType::Ke && p.data.size() >= 2) {
            ByteBuffer pub(p.data.begin() + 2, p.data.end());
            ike_sa_->set_dh_peer_public(std::move(pub));
        }
    }

    if (response) {
        ike_sa_->set_responder_spi(msg.header.responder_spi);
    } else if (ike_sa_->role() == IkeRole::Responder) {
        auto nonce = crypto_.generate_nonce(NONCE_SIZE);
        auto dh_priv = crypto_.dh_generate_keypair(config_.ike_proposal.dh);
        ByteBuffer dh_pub = dh_priv;
        ike_sa_->set_nonce_r(std::move(nonce));
        ike_sa_->set_dh_keys(std::move(dh_priv), std::move(dh_pub));
    }

    auto secret = crypto_.dh_compute_shared(config_.ike_proposal.dh, ike_sa_->dh_private(),
                                            ike_sa_->dh_peer_public());
    ike_sa_->set_shared_secret(std::move(secret));
    derive_ike_keys();

    if (ike_sa_->role() == IkeRole::Initiator) {
        fsm_->transition(StateEvent::RecvIkeSaInit);
        ike_sa_->increment_message_id();
        send_ike_auth();
    } else {
        fsm_->transition(StateEvent::RecvIkeSaInit);
        // responder replies in manager path
    }
}

void IkeSession::derive_ike_keys() {
    ByteBuffer seed;
    seed.insert(seed.end(), ike_sa_->nonce_i().begin(), ike_sa_->nonce_i().end());
    seed.insert(seed.end(), ike_sa_->nonce_r().begin(), ike_sa_->nonce_r().end());

    auto km = crypto_.prf_plus(config_.ike_proposal.prf, ike_sa_->shared_secret(), seed,
                               KEYMAT_SIZE);
    sa::KeyMaterial keys;
    size_t off = 0;
    auto take = [&](size_t n) -> ByteBuffer {
        ByteBuffer k(km.begin() + static_cast<ptrdiff_t>(off),
                     km.begin() + static_cast<ptrdiff_t>(off + n));
        off += n;
        return k;
    };
    keys.sk_d = take(32);
    keys.sk_ai = take(32);
    keys.sk_ar = take(32);
    keys.sk_ei = take(32);
    keys.sk_er = take(32);
    keys.sk_pi = take(32);
    keys.sk_pr = take(32);
    ike_sa_->set_keys(std::move(keys));
}

ByteBuffer IkeSession::build_auth_octets(bool initiator) {
    ByteBuffer octets;
    octets.insert(octets.end(), ike_sa_->nonce_i().begin(), ike_sa_->nonce_i().end());
    octets.insert(octets.end(), ike_sa_->nonce_r().begin(), ike_sa_->nonce_r().end());
    (void)initiator;
    return octets;
}

void IkeSession::send_ike_auth() {
    auto auth_data = crypto_.compute_auth(
        config_.ike_proposal.prf,
        ike_sa_->role() == IkeRole::Initiator ? ike_sa_->keys().sk_pi : ike_sa_->keys().sk_pr,
        build_auth_octets(ike_sa_->role() == IkeRole::Initiator));

    IkeHeader hdr{};
    hdr.initiator_spi = ike_sa_->initiator_spi();
    hdr.responder_spi = ike_sa_->responder_spi();
    hdr.exchange_type = static_cast<uint8_t>(ExchangeType::IkeAuth);
    hdr.flags = FLAG_INITIATOR;
    hdr.message_id = ike_sa_->message_id();

    std::vector<std::pair<PayloadType, ByteBuffer>> payloads;
    payloads.emplace_back(PayloadType::Idi,
                          IkePayloadBuilder::build_id_payload(PayloadType::Idi, config_.name));
    payloads.emplace_back(PayloadType::Auth,
                          IkePayloadBuilder::build_auth_payload(auth_data));
    payloads.emplace_back(PayloadType::Sa,
                          IkePayloadBuilder::build_sa_payload(config_.child_proposal, false));
    payloads.emplace_back(PayloadType::TsInitiator,
                          IkePayloadBuilder::build_ts_payload(PayloadType::TsInitiator,
                                                              config_.local_ts));
    payloads.emplace_back(PayloadType::TsResponder,
                          IkePayloadBuilder::build_ts_payload(PayloadType::TsResponder,
                                                              config_.remote_ts));

    auto pkt = IkePayloadBuilder::assemble(hdr, payloads);
    fsm_->transition(StateEvent::SendIkeAuth);
    send_packet(pkt);
}

void IkeSession::handle_ike_auth(const IkeMessage& msg, bool response) {
    (void)msg;
    if (response) {
        fsm_->transition(StateEvent::RecvIkeAuth);
        install_child_sa();
    }
}

void IkeSession::install_child_sa() {
    uint32_t spi_out = 0;
    RAND_bytes(reinterpret_cast<uint8_t*>(&spi_out), 4);

    auto child_out = std::make_shared<sa::ChildSa>(spi_out, sa::ChildDirection::Outbound);
    child_out->set_proposal(config_.child_proposal);
    child_out->set_selectors(config_.local_ts, config_.remote_ts);

    netlink::XfrmSaParams sa_params;
    sa_params.spi = spi_out;
    sa_params.src = config_.local;
    sa_params.dst = config_.remote;
    sa_params.enc_alg = config_.child_proposal.enc;
    sa_params.integ_alg = config_.child_proposal.integ;

    if (xfrm_.install_sa(sa_params, sa::ChildDirection::Outbound)) {
        child_out->set_installed(true);
    }
    sa_db_.add_child_sa(ike_sa_->initiator_spi(), child_out);

    netlink::XfrmPolicyParams pol;
    pol.local = config_.local;
    pol.remote = config_.remote;
    pol.local_ts = config_.local_ts;
    pol.remote_ts = config_.remote_ts;
    xfrm_.install_policy(pol, true);
    xfrm_.install_policy(pol, false);
}

void IkeSession::send_packet(const ByteBuffer& pkt, bool start_retransmit) {
    Endpoint remote = config_.remote;
    if (config_.nat_traversal) {
        remote.port = IkeNatT::port(true);
    }
    if (send_fn_) {
        send_fn_(remote, pkt);
    }
    if (start_retransmit) {
        retransmit_.start(
            ike_sa_->initiator_spi(), ike_sa_->message_id(), pkt,
            [this, remote](const ByteBuffer& p) {
                if (send_fn_) send_fn_(remote, p);
            });
    }
}

void IkeSession::handle_message(const Endpoint& from, const ByteBuffer& raw) {
    (void)from;
    auto data = config_.nat_traversal ? IkeNatT::unwrap_nat_t(raw) : raw;
    if (IkeNatT::detect_nat_keepalive(data)) return;

    IkeMessage msg = IkePayloadParser::parse(data);
    auto ex = static_cast<ExchangeType>(msg.header.exchange_type);

    retransmit_.ack(ike_sa_->initiator_spi(), msg.header.message_id);

    switch (ex) {
        case ExchangeType::IkeSaInit:
            handle_ike_sa_init(msg, msg.header.flags & FLAG_RESPONSE);
            break;
        case ExchangeType::IkeAuth:
            handle_ike_auth(msg, msg.header.flags & FLAG_RESPONSE);
            break;
        default:
            break;
    }
}

}  // namespace ipsec::ike
