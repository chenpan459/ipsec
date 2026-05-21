#include "ipsec/ike/ike_state_machine.hpp"

namespace ipsec::ike {

IkeStateMachine::IkeStateMachine(sa::IkeSa& sa) : sa_(sa) {}

bool IkeStateMachine::transition(StateEvent event) {
    if (sa_.role() == IkeRole::Initiator) {
        return transition_initiator(event);
    }
    return transition_responder(event);
}

bool IkeStateMachine::transition_initiator(StateEvent event) {
    switch (sa_.state()) {
        case SessionState::Idle:
            if (event == StateEvent::SendIkeSaInit) {
                sa_.set_state(SessionState::IkeSaInitSent);
                return true;
            }
            break;
        case SessionState::IkeSaInitSent:
            if (event == StateEvent::RecvIkeSaInit) {
                sa_.set_state(SessionState::IkeAuthSent);
                return true;
            }
            if (event == StateEvent::Timeout || event == StateEvent::Error) {
                sa_.set_state(SessionState::Failed);
                return true;
            }
            break;
        case SessionState::IkeAuthSent:
            if (event == StateEvent::RecvIkeAuth) {
                sa_.set_state(SessionState::Established);
                return true;
            }
            if (event == StateEvent::Timeout || event == StateEvent::Error) {
                sa_.set_state(SessionState::Failed);
                return true;
            }
            break;
        case SessionState::Established:
            if (event == StateEvent::StartRekey) {
                sa_.set_state(SessionState::Rekeying);
                return true;
            }
            if (event == StateEvent::RecvDelete) {
                sa_.set_state(SessionState::Deleting);
                return true;
            }
            break;
        case SessionState::Rekeying:
            if (event == StateEvent::RecvIkeAuth || event == StateEvent::RecvCreateChildSa) {
                sa_.set_state(SessionState::Established);
                return true;
            }
            break;
        default:
            break;
    }
    return false;
}

bool IkeStateMachine::transition_responder(StateEvent event) {
    switch (sa_.state()) {
        case SessionState::Idle:
            if (event == StateEvent::RecvIkeSaInit) {
                sa_.set_state(SessionState::IkeSaInitRecv);
                return true;
            }
            break;
        case SessionState::IkeSaInitRecv:
            if (event == StateEvent::SendIkeSaInit) {
                sa_.set_state(SessionState::IkeAuthRecv);
                return true;
            }
            break;
        case SessionState::IkeAuthRecv:
            if (event == StateEvent::RecvIkeAuth) {
                sa_.set_state(SessionState::Established);
                return true;
            }
            if (event == StateEvent::SendIkeAuth) {
                return true;
            }
            break;
        case SessionState::Established:
            if (event == StateEvent::StartRekey || event == StateEvent::RecvDpd) {
                return true;
            }
            if (event == StateEvent::RecvDelete) {
                sa_.set_state(SessionState::Deleting);
                return true;
            }
            break;
        default:
            break;
    }
    return false;
}

bool IkeStateMachine::can_send(ExchangeType exchange) const {
    switch (sa_.state()) {
        case SessionState::Idle:
            return exchange == ExchangeType::IkeSaInit;
        case SessionState::IkeSaInitSent:
        case SessionState::IkeSaInitRecv:
            return exchange == ExchangeType::IkeAuth;
        case SessionState::Established:
        case SessionState::Rekeying:
            return exchange == ExchangeType::CreateChildSa ||
                   exchange == ExchangeType::Informational;
        default:
            return false;
    }
}

}  // namespace ipsec::ike
