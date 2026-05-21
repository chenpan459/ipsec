#include "ipsec/sa/ike_sa.hpp"

#include <openssl/rand.h>

namespace ipsec::sa {

IkeSa::IkeSa(IkeSpi initiator_spi, IkeRole role)
    : initiator_spi_(initiator_spi), role_(role) {}

}  // namespace ipsec::sa
