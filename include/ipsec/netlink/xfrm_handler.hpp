#pragma once

#include "ipsec/sa/child_sa.hpp"
#include "ipsec/types.hpp"

#include <string>

namespace ipsec::netlink {

struct XfrmPolicyParams {
    Endpoint local;
    Endpoint remote;
    TrafficSelector local_ts;
    TrafficSelector remote_ts;
    uint32_t reqid{0};
};

struct XfrmSaParams {
    uint32_t spi;
    Endpoint src;
    Endpoint dst;
    ByteBuffer enc_key;
    ByteBuffer auth_key;
    EncryptionAlg enc_alg;
    IntegrityAlg integ_alg;
    uint32_t reqid{0};
};

class XfrmHandler {
public:
    XfrmHandler();
    ~XfrmHandler();

    bool install_sa(const XfrmSaParams& params, sa::ChildDirection dir);
    bool delete_sa(uint32_t spi, const Endpoint& dst);
    bool install_policy(const XfrmPolicyParams& params, bool outbound);
    bool delete_policy(const XfrmPolicyParams& params, bool outbound);

    bool is_available() const { return nl_sock_ >= 0; }

private:
    int nl_sock_{-1};
    bool send_xfrm_msg(const void* data, size_t len);
};

}  // namespace ipsec::netlink
