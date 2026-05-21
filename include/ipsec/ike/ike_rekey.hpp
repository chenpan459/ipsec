#pragma once

#include "ipsec/sa/ike_sa.hpp"
#include "ipsec/sa/sa_database.hpp"
#include "ipsec/timer/timer_wheel.hpp"

#include <functional>
#include <unordered_map>

namespace ipsec::ike {

using RekeyCallback = std::function<void(std::shared_ptr<sa::IkeSa> sa)>;

class IkeRekey {
public:
    IkeRekey(timer::TimerWheel& wheel, sa::SaDatabase& db);

    void schedule(std::shared_ptr<sa::IkeSa> sa, uint32_t margin_sec, RekeyCallback cb);
    void cancel(std::shared_ptr<sa::IkeSa> sa);

private:
    timer::TimerWheel& wheel_;
    sa::SaDatabase& db_;
    std::unordered_map<std::string, timer::TimerId> timers_;

    static std::string sa_key(const sa::IkeSa& sa);
};

}  // namespace ipsec::ike
