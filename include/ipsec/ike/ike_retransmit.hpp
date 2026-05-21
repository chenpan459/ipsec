#pragma once

#include "ipsec/ike_constants.hpp"
#include "ipsec/types.hpp"
#include "ipsec/timer/timer_wheel.hpp"

#include <functional>
#include <unordered_map>

namespace ipsec::ike {

using RetransmitSendFn = std::function<void(const ByteBuffer&)>;

struct RetransmitEntry {
    ByteBuffer packet;
    uint32_t message_id{0};
    uint32_t attempt{0};
    uint32_t timeout_ms{RETRANSMIT_INITIAL_MS};
    timer::TimerId timer_id{0};
};

class IkeRetransmit {
public:
    explicit IkeRetransmit(timer::TimerWheel& wheel);

    void start(const IkeSpi& spi, uint32_t msg_id, ByteBuffer packet, RetransmitSendFn send);
    void ack(const IkeSpi& spi, uint32_t msg_id);
    void cancel_all(const IkeSpi& spi);

private:
    timer::TimerWheel& wheel_;
    std::unordered_map<std::string, RetransmitEntry> entries_;

    static std::string key(const IkeSpi& spi, uint32_t msg_id);
    void schedule_retry(const std::string& k, RetransmitSendFn send);
};

}  // namespace ipsec::ike
