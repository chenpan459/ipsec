#pragma once

#include "ipsec/types.hpp"

#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace ipsec {

// 配置中心：管理隧道配置，向 IKE Manager 下发 create tunnel 请求
class ConfigCenter {
public:
    void add_tunnel(const TunnelConfig& cfg);
    void remove_tunnel(const std::string& name);
    std::optional<TunnelConfig> get_tunnel(const std::string& name) const;
    std::vector<TunnelConfig> list_tunnels() const;

private:
    mutable std::mutex mutex_;
    std::unordered_map<std::string, TunnelConfig> tunnels_;
};

}  // namespace ipsec
