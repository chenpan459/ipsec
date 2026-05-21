#pragma once

#include "ipsec/types.hpp"

#include <chrono>
#include <string>

namespace ipsec::sa {

struct KeyMaterial {
    ByteBuffer sk_d;
    ByteBuffer sk_ai;
    ByteBuffer sk_ar;
    ByteBuffer sk_ei;
    ByteBuffer sk_er;
    ByteBuffer sk_pi;
    ByteBuffer sk_pr;
};

class IkeSa {
public:
    IkeSa(IkeSpi initiator_spi, IkeRole role);

    IkeSpi initiator_spi() const { return initiator_spi_; }
    IkeSpi responder_spi() const { return responder_spi_; }
    void set_responder_spi(IkeSpi spi) { responder_spi_ = spi; }

    IkeRole role() const { return role_; }
    SessionState state() const { return state_; }
    void set_state(SessionState s) { state_ = s; }

    uint32_t message_id() const { return message_id_; }
    void increment_message_id() { ++message_id_; }
    void set_message_id(uint32_t id) { message_id_ = id; }

    const ByteBuffer& nonce_i() const { return nonce_i_; }
    const ByteBuffer& nonce_r() const { return nonce_r_; }
    void set_nonce_i(ByteBuffer n) { nonce_i_ = std::move(n); }
    void set_nonce_r(ByteBuffer n) { nonce_r_ = std::move(n); }

    const ByteBuffer& dh_private() const { return dh_private_; }
    const ByteBuffer& dh_public() const { return dh_public_; }
    const ByteBuffer& dh_peer_public() const { return dh_peer_public_; }
    void set_dh_keys(ByteBuffer priv, ByteBuffer pub) {
        dh_private_ = std::move(priv);
        dh_public_ = std::move(pub);
    }
    void set_dh_peer_public(ByteBuffer pub) { dh_peer_public_ = std::move(pub); }

    const ByteBuffer& shared_secret() const { return shared_secret_; }
    void set_shared_secret(ByteBuffer s) { shared_secret_ = std::move(s); }

    const KeyMaterial& keys() const { return keys_; }
    void set_keys(KeyMaterial k) { keys_ = std::move(k); }

    const Proposal& proposal() const { return proposal_; }
    void set_proposal(Proposal p) { proposal_ = p; }

    std::chrono::steady_clock::time_point created_at() const { return created_at_; }
    std::chrono::seconds lifetime() const { return lifetime_; }
    void set_lifetime(std::chrono::seconds t) { lifetime_ = t; }

    bool is_established() const { return state_ == SessionState::Established; }

private:
    IkeSpi initiator_spi_;
    IkeSpi responder_spi_{};
    IkeRole role_;
    SessionState state_{SessionState::Idle};
    uint32_t message_id_{0};

    ByteBuffer nonce_i_;
    ByteBuffer nonce_r_;
    ByteBuffer dh_private_;
    ByteBuffer dh_public_;
    ByteBuffer dh_peer_public_;
    ByteBuffer shared_secret_;
    KeyMaterial keys_;
    Proposal proposal_;

    std::chrono::steady_clock::time_point created_at_{std::chrono::steady_clock::now()};
    std::chrono::seconds lifetime_{std::chrono::hours(8)};
};

}  // namespace ipsec::sa
