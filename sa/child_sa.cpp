#include "ipsec/sa/child_sa.hpp"

namespace ipsec::sa {

ChildSa::ChildSa(uint32_t spi, ChildDirection dir) : spi_(spi), direction_(dir) {}

}  // namespace ipsec::sa
