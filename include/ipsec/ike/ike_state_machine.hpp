#pragma once

#include "ipsec/sa/ike_sa.hpp"
#include "ipsec/types.hpp"

namespace ipsec::ike {

enum class StateEvent {
    SendIkeSaInit,
    RecvIkeSaInit,
    SendIkeAuth,
    RecvIkeAuth,
    SendCreateChildSa,
    RecvCreateChildSa,
    RecvDelete,
    RecvDpd,
    StartRekey,
    Timeout,
    Error,
};

class IkeStateMachine {
public:
    explicit IkeStateMachine(sa::IkeSa& sa);

    SessionState state() const { return sa_.state(); }
    bool transition(StateEvent event);
    bool can_send(ExchangeType exchange) const;

private:
    sa::IkeSa& sa_;
    bool transition_initiator(StateEvent event);
    bool transition_responder(StateEvent event);
};

}  // namespace ipsec::ike
