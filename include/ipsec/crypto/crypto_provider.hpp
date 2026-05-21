#pragma once

#include "ipsec/types.hpp"

#include <memory>
#include <string>

namespace ipsec::crypto {

class CryptoProvider {
public:
    virtual ~CryptoProvider() = default;

    virtual ByteBuffer generate_nonce(size_t len) = 0;
    virtual ByteBuffer dh_generate_keypair(DhGroup group) = 0;
    virtual ByteBuffer dh_compute_shared(DhGroup group,
                                         const ByteBuffer& private_key,
                                         const ByteBuffer& peer_public) = 0;
    virtual ByteBuffer prf(PrfAlg alg, const ByteBuffer& key,
                           const ByteBuffer& data) = 0;
    virtual ByteBuffer prf_plus(PrfAlg alg, const ByteBuffer& key,
                                const ByteBuffer& seed, size_t bytes) = 0;
    virtual ByteBuffer hmac(IntegrityAlg alg, const ByteBuffer& key,
                            const ByteBuffer& data) = 0;
    virtual ByteBuffer encrypt(EncryptionAlg alg, const ByteBuffer& key,
                               const ByteBuffer& iv, const ByteBuffer& plain) = 0;
    virtual ByteBuffer decrypt(EncryptionAlg alg, const ByteBuffer& key,
                               const ByteBuffer& iv, const ByteBuffer& cipher) = 0;
    virtual ByteBuffer compute_auth(PrfAlg alg, const ByteBuffer& sk_p,
                                    const ByteBuffer& octets) = 0;
};

std::unique_ptr<CryptoProvider> create_openssl_provider();

}  // namespace ipsec::crypto
