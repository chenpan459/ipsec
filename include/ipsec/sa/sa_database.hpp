#pragma once

#include "ipsec/sa/child_sa.hpp"
#include "ipsec/sa/ike_sa.hpp"

#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace ipsec::sa {

class SaDatabase {
public:
    void add_ike_sa(std::shared_ptr<IkeSa> sa);
    void remove_ike_sa(const IkeSpi& initiator_spi);
    std::shared_ptr<IkeSa> find_ike_sa(const IkeSpi& initiator_spi) const;
    std::shared_ptr<IkeSa> find_ike_sa_by_responder(const IkeSpi& responder_spi) const;

    void add_child_sa(const IkeSpi& ike_spi, std::shared_ptr<ChildSa> sa);
    void remove_child_sa(const IkeSpi& ike_spi, uint32_t spi);
    std::vector<std::shared_ptr<ChildSa>> child_sas(const IkeSpi& ike_spi) const;
    std::shared_ptr<ChildSa> find_child_sa(const IkeSpi& ike_spi, uint32_t spi) const;

    std::vector<std::shared_ptr<IkeSa>> all_ike_sas() const;

private:
    mutable std::mutex mutex_;
    std::unordered_map<std::string, std::shared_ptr<IkeSa>> ike_sas_;
    std::unordered_map<std::string, std::vector<std::shared_ptr<ChildSa>>> child_sas_;

    static std::string spi_key(const IkeSpi& spi);
};

}  // namespace ipsec::sa
