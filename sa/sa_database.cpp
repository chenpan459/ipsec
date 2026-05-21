#include "ipsec/sa/sa_database.hpp"

#include <algorithm>
#include <sstream>
#include <iomanip>

namespace ipsec::sa {

std::string SaDatabase::spi_key(const IkeSpi& spi) {
    std::ostringstream oss;
    for (auto b : spi) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return oss.str();
}

void SaDatabase::add_ike_sa(std::shared_ptr<IkeSa> sa) {
    std::lock_guard lock(mutex_);
    ike_sas_[spi_key(sa->initiator_spi())] = std::move(sa);
}

void SaDatabase::remove_ike_sa(const IkeSpi& initiator_spi) {
    std::lock_guard lock(mutex_);
    auto key = spi_key(initiator_spi);
    child_sas_.erase(key);
    ike_sas_.erase(key);
}

std::shared_ptr<IkeSa> SaDatabase::find_ike_sa(const IkeSpi& initiator_spi) const {
    std::lock_guard lock(mutex_);
    auto it = ike_sas_.find(spi_key(initiator_spi));
    return it != ike_sas_.end() ? it->second : nullptr;
}

std::shared_ptr<IkeSa> SaDatabase::find_ike_sa_by_responder(const IkeSpi& responder_spi) const {
    std::lock_guard lock(mutex_);
    for (const auto& [_, sa] : ike_sas_) {
        if (sa->responder_spi() == responder_spi) return sa;
    }
    return nullptr;
}

void SaDatabase::add_child_sa(const IkeSpi& ike_spi, std::shared_ptr<ChildSa> sa) {
    std::lock_guard lock(mutex_);
    child_sas_[spi_key(ike_spi)].push_back(std::move(sa));
}

void SaDatabase::remove_child_sa(const IkeSpi& ike_spi, uint32_t spi) {
    std::lock_guard lock(mutex_);
    auto& vec = child_sas_[spi_key(ike_spi)];
    vec.erase(std::remove_if(vec.begin(), vec.end(),
                             [spi](const auto& s) { return s->spi() == spi; }),
              vec.end());
}

std::vector<std::shared_ptr<ChildSa>> SaDatabase::child_sas(const IkeSpi& ike_spi) const {
    std::lock_guard lock(mutex_);
    auto it = child_sas_.find(spi_key(ike_spi));
    return it != child_sas_.end() ? it->second : std::vector<std::shared_ptr<ChildSa>>{};
}

std::shared_ptr<ChildSa> SaDatabase::find_child_sa(const IkeSpi& ike_spi,
                                                   uint32_t spi) const {
    for (const auto& sa : child_sas(ike_spi)) {
        if (sa->spi() == spi) return sa;
    }
    return nullptr;
}

std::vector<std::shared_ptr<IkeSa>> SaDatabase::all_ike_sas() const {
    std::lock_guard lock(mutex_);
    std::vector<std::shared_ptr<IkeSa>> result;
    for (const auto& [_, sa] : ike_sas_) result.push_back(sa);
    return result;
}

}  // namespace ipsec::sa
