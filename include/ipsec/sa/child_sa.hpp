#pragma once

#include "ipsec/types.hpp"

#include <chrono>
#include <cstdint>

namespace ipsec::sa {

enum class ChildDirection { Inbound, Outbound };

class ChildSa {
public:
    ChildSa(uint32_t spi, ChildDirection dir);

    uint32_t spi() const { return spi_; }
    ChildDirection direction() const { return direction_; }

    const ByteBuffer& enc_key() const { return enc_key_; }
    const ByteBuffer& auth_key() const { return auth_key_; }
    void set_keys(ByteBuffer enc, ByteBuffer auth) {
        enc_key_ = std::move(enc);
        auth_key_ = std::move(auth);
    }

    const Proposal& proposal() const { return proposal_; }
    void set_proposal(Proposal p) { proposal_ = p; }

    uint32_t reqid() const { return reqid_; }
    void set_reqid(uint32_t r) { reqid_ = r; }

    const TrafficSelector& local_ts() const { return local_ts_; }
    const TrafficSelector& remote_ts() const { return remote_ts_; }
    void set_selectors(TrafficSelector local, TrafficSelector remote) {
        local_ts_ = std::move(local);
        remote_ts_ = std::move(remote);
    }

    std::chrono::steady_clock::time_point created_at() const { return created_at_; }
    std::chrono::seconds lifetime() const { return lifetime_; }
    void set_lifetime(std::chrono::seconds t) { lifetime_ = t; }

    bool installed_in_kernel() const { return installed_; }
    void set_installed(bool v) { installed_ = v; }

private:
    uint32_t spi_;
    ChildDirection direction_;
    ByteBuffer enc_key_;
    ByteBuffer auth_key_;
    Proposal proposal_;
    uint32_t reqid_{0};
    TrafficSelector local_ts_;
    TrafficSelector remote_ts_;
    std::chrono::steady_clock::time_point created_at_{std::chrono::steady_clock::now()};
    std::chrono::seconds lifetime_{std::chrono::hours(1)};
    bool installed_{false};
};

}  // namespace ipsec::sa
