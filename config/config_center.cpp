#include "ipsec/config_center.hpp"

namespace ipsec {

void ConfigCenter::add_tunnel(const TunnelConfig& cfg) {
    std::lock_guard lock(mutex_);
    tunnels_[cfg.name] = cfg;
}

void ConfigCenter::remove_tunnel(const std::string& name) {
    std::lock_guard lock(mutex_);
    tunnels_.erase(name);
}

std::optional<TunnelConfig> ConfigCenter::get_tunnel(const std::string& name) const {
    std::lock_guard lock(mutex_);
    auto it = tunnels_.find(name);
    if (it == tunnels_.end()) return std::nullopt;
    return it->second;
}

std::vector<TunnelConfig> ConfigCenter::list_tunnels() const {
    std::lock_guard lock(mutex_);
    std::vector<TunnelConfig> result;
    result.reserve(tunnels_.size());
    for (const auto& [_, cfg] : tunnels_) {
        result.push_back(cfg);
    }
    return result;
}

}  // namespace ipsec
