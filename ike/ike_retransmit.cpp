#include "ipsec/ike/ike_retransmit.hpp"

#include "ipsec/ike_constants.hpp"

#include <iomanip>
#include <sstream>

namespace ipsec::ike {

IkeRetransmit::IkeRetransmit(timer::TimerWheel& wheel) : wheel_(wheel) {}

std::string IkeRetransmit::key(const IkeSpi& spi, uint32_t msg_id) {
    std::ostringstream oss;
    for (auto b : spi) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    oss << ":" << msg_id;
    return oss.str();
}

void IkeRetransmit::start(const IkeSpi& spi, uint32_t msg_id, ByteBuffer packet,
                          RetransmitSendFn send) {
    auto k = key(spi, msg_id);
    cancel_all(spi);

    RetransmitEntry entry;
    entry.packet = std::move(packet);
    entry.message_id = msg_id;
    entry.attempt = 0;
    entry.timeout_ms = RETRANSMIT_INITIAL_MS;

    auto send_fn = send;
    entry.timer_id = wheel_.schedule(
        std::chrono::milliseconds(entry.timeout_ms),
        [this, k, send_fn]() { schedule_retry(k, send_fn); });

    entries_[k] = std::move(entry);
}

void IkeRetransmit::schedule_retry(const std::string& k, RetransmitSendFn send) {
    auto it = entries_.find(k);
    if (it == entries_.end()) return;

    auto& e = it->second;
    ++e.attempt;
    if (e.attempt >= RETRANSMIT_MAX_ATTEMPTS) {
        entries_.erase(it);
        return;
    }

    send(e.packet);
    e.timeout_ms = std::min(e.timeout_ms * 2, RETRANSMIT_MAX_MS);
    e.timer_id = wheel_.schedule(
        std::chrono::milliseconds(e.timeout_ms),
        [this, k, send]() { schedule_retry(k, send); });
}

void IkeRetransmit::ack(const IkeSpi& spi, uint32_t msg_id) {
    auto k = key(spi, msg_id);
    auto it = entries_.find(k);
    if (it != entries_.end()) {
        wheel_.cancel(it->second.timer_id);
        entries_.erase(it);
    }
}

void IkeRetransmit::cancel_all(const IkeSpi& spi) {
    std::string prefix;
    for (auto b : spi) {
        std::ostringstream oss;
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
        prefix += oss.str();
    }
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (it->first.rfind(prefix, 0) == 0) {
            wheel_.cancel(it->second.timer_id);
            it = entries_.erase(it);
        } else {
            ++it;
        }
    }
}

}  // namespace ipsec::ike
