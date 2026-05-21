#include "ipsec/transport/udp_transport.hpp"

#include "ipsec/ike_constants.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <stdexcept>

namespace ipsec::transport {

UdpTransport::UdpTransport() = default;

UdpTransport::~UdpTransport() {
    if (fd_ >= 0) close(fd_);
}

bool UdpTransport::bind(const Endpoint& local, bool nat_t) {
    nat_t_ = nat_t;
    fd_ = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd_ < 0) return false;

    int on = 1;
    setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(local.port);
    inet_pton(AF_INET, local.addr.c_str(), &addr.sin_addr);

    if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        close(fd_);
        fd_ = -1;
        return false;
    }
    return true;
}

bool UdpTransport::send_to(const Endpoint& remote, const ByteBuffer& data) {
    if (fd_ < 0) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(remote.port);
    inet_pton(AF_INET, remote.addr.c_str(), &addr.sin_addr);

    ByteBuffer out = data;
    if (nat_t_ && !data.empty() && data[0] != 0xFF) {
        out.insert(out.begin(), 0);
    }

    ssize_t n = sendto(fd_, out.data(), out.size(), 0,
                       reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    return n == static_cast<ssize_t>(out.size());
}

void UdpTransport::set_handler(PacketHandler handler) {
    handler_ = std::move(handler);
}

void UdpTransport::poll(int timeout_ms) {
    if (fd_ < 0 || !handler_) return;

    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(fd_, &fds);
    timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    if (select(fd_ + 1, &fds, nullptr, nullptr, &tv) <= 0) return;

    ByteBuffer buf(65535);
    sockaddr_in from{};
    socklen_t from_len = sizeof(from);
    ssize_t n = recvfrom(fd_, buf.data(), buf.size(), 0,
                         reinterpret_cast<sockaddr*>(&from), &from_len);
    if (n <= 0) return;
    buf.resize(static_cast<size_t>(n));

    if (nat_t_ && buf.size() >= 1 && buf[0] == 0) {
        buf.erase(buf.begin());
    }

    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &from.sin_addr, ip, sizeof(ip));
    Endpoint ep{ip, ntohs(from.sin_port)};
    handler_(ep, buf);
}

}  // namespace ipsec::transport
