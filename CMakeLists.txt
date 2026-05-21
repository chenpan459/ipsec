cmake_minimum_required(VERSION 3.16)
project(ipsec-daemon VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)

set(IPSEC_HEADERS
    include/ipsec/types.hpp
    include/ipsec/ike_constants.hpp
    include/ipsec/config_center.hpp
    include/ipsec/crypto/crypto_provider.hpp
    include/ipsec/sa/ike_sa.hpp
    include/ipsec/sa/child_sa.hpp
    include/ipsec/sa/sa_database.hpp
    include/ipsec/timer/timer_wheel.hpp
    include/ipsec/transport/udp_transport.hpp
    include/ipsec/netlink/xfrm_handler.hpp
    include/ipsec/ike/ike_payload_parser.hpp
    include/ipsec/ike/ike_payload_builder.hpp
    include/ipsec/ike/ike_state_machine.hpp
    include/ipsec/ike/ike_retransmit.hpp
    include/ipsec/ike/ike_rekey.hpp
    include/ipsec/ike/ike_nat_t.hpp
    include/ipsec/ike/ike_session.hpp
    include/ipsec/ike/ike_manager.hpp
)

set(IPSEC_SOURCES
    config/config_center.cpp
    crypto/crypto_provider.cpp
    sa/ike_sa.cpp
    sa/child_sa.cpp
    sa/sa_database.cpp
    timer/timer_wheel.cpp
    transport/udp_transport.cpp
    netlink/xfrm_handler.cpp
    ike/ike_payload_parser.cpp
    ike/ike_payload_builder.cpp
    ike/ike_state_machine.cpp
    ike/ike_retransmit.cpp
    ike/ike_rekey.cpp
    ike/ike_nat_t.cpp
    ike/ike_session.cpp
    ike/ike_manager.cpp
    main.cpp
)

add_executable(ipsec-daemon ${IPSEC_SOURCES} ${IPSEC_HEADERS})

target_include_directories(ipsec-daemon PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(ipsec-daemon PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
)

target_compile_options(ipsec-daemon PRIVATE -Wall -Wextra -Wpedantic)

install(TARGETS ipsec-daemon RUNTIME DESTINATION bin)
