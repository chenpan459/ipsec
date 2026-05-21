#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <unordered_map>

namespace ipsec::timer {

using TimerCallback = std::function<void()>;
using TimerId = uint64_t;

class TimerWheel {
public:
    TimerId schedule(std::chrono::milliseconds delay, TimerCallback cb, bool repeat = false);
    void cancel(TimerId id);
    void tick(std::chrono::steady_clock::time_point now);
    size_t pending_count() const;

private:
    struct Entry {
        std::chrono::steady_clock::time_point fire_at;
        TimerCallback callback;
        bool repeat{false};
        std::chrono::milliseconds interval{0};
    };

    mutable std::mutex mutex_;
    TimerId next_id_{1};
    std::unordered_map<TimerId, Entry> timers_;
};

}  // namespace ipsec::timer
