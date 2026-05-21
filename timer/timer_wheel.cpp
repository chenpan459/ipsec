#include "ipsec/timer/timer_wheel.hpp"

namespace ipsec::timer {

TimerId TimerWheel::schedule(std::chrono::milliseconds delay, TimerCallback cb, bool repeat) {
    std::lock_guard lock(mutex_);
    TimerId id = next_id_++;
    Entry entry;
    entry.fire_at = std::chrono::steady_clock::now() + delay;
    entry.callback = std::move(cb);
    entry.repeat = repeat;
    entry.interval = delay;
    timers_[id] = std::move(entry);
    return id;
}

void TimerWheel::cancel(TimerId id) {
    std::lock_guard lock(mutex_);
    timers_.erase(id);
}

void TimerWheel::tick(std::chrono::steady_clock::time_point now) {
    std::vector<std::pair<TimerId, Entry>> fired;
    {
        std::lock_guard lock(mutex_);
        for (auto it = timers_.begin(); it != timers_.end();) {
            if (it->second.fire_at <= now) {
                fired.emplace_back(it->first, it->second);
                if (it->second.repeat) {
                    it->second.fire_at = now + it->second.interval;
                    ++it;
                } else {
                    it = timers_.erase(it);
                }
            } else {
                ++it;
            }
        }
    }
    for (auto& [id, entry] : fired) {
        if (entry.callback) entry.callback();
    }
}

size_t TimerWheel::pending_count() const {
    std::lock_guard lock(mutex_);
    return timers_.size();
}

}  // namespace ipsec::timer
