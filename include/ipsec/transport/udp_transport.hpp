#pragma once

#include "ipsec/types.hpp"

#include <functional>
#include <memory>
#include <string>

namespace ipsec::transport {

using PacketHandler = std::function<void(const Endpoint& from, const ByteBuffer& data)>;

class UdpTransport {
public:
    UdpTransport();
    ~UdpTransport();

    bool bind(const Endpoint& local, bool nat_t = false);
    bool send_to(const Endpoint& remote, const ByteBuffer& data);
    void set_handler(PacketHandler handler);
    void poll(int timeout_ms = 100);
    int fd() const { return fd_; }

private:
    int fd_{-1};
    PacketHandler handler_;
    bool nat_t_{false};
};

}  // namespace ipsec::transport
