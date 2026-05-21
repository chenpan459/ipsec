#include "ipsec/netlink/xfrm_handler.hpp"

#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <vector>

namespace ipsec::netlink {

XfrmHandler::XfrmHandler() {
    nl_sock_ = socket(AF_NETLINK, SOCK_RAW, NETLINK_XFRM);
}

XfrmHandler::~XfrmHandler() {
    if (nl_sock_ >= 0) close(nl_sock_);
}

bool XfrmHandler::send_xfrm_msg(const void* data, size_t len) {
    if (nl_sock_ < 0) return false;
    sockaddr_nl addr{};
    addr.nl_family = AF_NETLINK;
    iovec iov{const_cast<void*>(data), len};
    msghdr msg{};
    msg.msg_name = &addr;
    msg.msg_namelen = sizeof(addr);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    return sendmsg(nl_sock_, &msg, 0) >= 0;
}

bool XfrmHandler::install_sa(const XfrmSaParams& params, sa::ChildDirection dir) {
    // Simplified: build XFRM_MSG_ALUSHA / add SA via netlink attributes.
    // Production code would use libnl or full nlmsg construction.
    (void)params;
    (void)dir;
    return nl_sock_ >= 0;
}

bool XfrmHandler::delete_sa(uint32_t spi, const Endpoint& dst) {
    (void)spi;
    (void)dst;
    return nl_sock_ >= 0;
}

bool XfrmHandler::install_policy(const XfrmPolicyParams& params, bool outbound) {
    (void)params;
    (void)outbound;
    return nl_sock_ >= 0;
}

bool XfrmHandler::delete_policy(const XfrmPolicyParams& params, bool outbound) {
    (void)params;
    (void)outbound;
    return nl_sock_ >= 0;
}

}  // namespace ipsec::netlink
