#include "ipsec/ike/ike_rekey.hpp"

#include <iomanip>
#include <sstream>

namespace ipsec::ike {

IkeRekey::IkeRekey(timer::TimerWheel& wheel, sa::SaDatabase& db)
    : wheel_(wheel), db_(db) {}

std::string IkeRekey::sa_key(const sa::IkeSa& sa) {
    std::ostringstream oss;
    for (auto b : sa.initiator_spi()) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

void IkeRekey::schedule(std::shared_ptr<sa::IkeSa> sa, uint32_t margin_sec,
                        RekeyCallback cb) {
    auto key = sa_key(*sa);
    cancel(sa);

    auto lifetime = sa->lifetime();
    auto delay = lifetime - std::chrono::seconds(margin_sec);
    if (delay < std::chrono::seconds(60)) {
        delay = std::chrono::seconds(60);
    }

    timers_[key] = wheel_.schedule(delay, [sa, cb]() {
        if (cb) cb(sa);
    });
}

void IkeRekey::cancel(std::shared_ptr<sa::IkeSa> sa) {
    auto key = sa_key(*sa);
    auto it = timers_.find(key);
    if (it != timers_.end()) {
        wheel_.cancel(it->second);
        timers_.erase(it);
    }
}

}  // namespace ipsec::ike
