#include "ipsec/ike/ike_manager.hpp"
#include "ipsec/types.hpp"

#include <csignal>
#include <iostream>

static volatile bool g_running = true;

static void on_signal(int) { g_running = false; }

int main(int argc, char* argv[]) {
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    ipsec::ike::IkeManager manager;
    ipsec::Endpoint bind_addr{"0.0.0.0", 500};
    bool nat_t = true;

    if (!manager.init(bind_addr, nat_t)) {
        std::cerr << "failed to bind UDP transport\n";
        return 1;
    }

    ipsec::TunnelConfig tunnel;
    tunnel.name = "site-to-site-1";
    tunnel.local = {"10.0.0.1", 500};
    tunnel.remote = {"10.0.0.2", 500};
    tunnel.psk = "secret-key-change-me";
    tunnel.nat_traversal = nat_t;
    tunnel.dpd_interval_sec = 30;
    tunnel.rekey_margin_sec = 300;
    tunnel.lifetime_sec = 3600;

    tunnel.local_ts = {7, 0, 65535, "10.0.1.0", "10.0.1.255"};
    tunnel.remote_ts = {7, 0, 65535, "10.0.2.0", "10.0.2.255"};

    if (!manager.create_tunnel(tunnel)) {
        std::cerr << "failed to create tunnel\n";
        return 1;
    }

    if (argc > 1 && std::string(argv[1]) == "--initiate") {
        manager.start_tunnel(tunnel.name);
        std::cout << "IKE_SA_INIT sent for " << tunnel.name << "\n";
    }

    std::cout << "ipsec ikev2 daemon running (Ctrl+C to stop)\n";
    while (g_running) {
        manager.run_once(100);
    }

    manager.shutdown();
    return 0;
}
