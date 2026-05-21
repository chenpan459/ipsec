#include "ipsec/crypto/crypto_provider.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <stdexcept>

namespace ipsec::crypto {

namespace {

const EVP_MD* prf_md(PrfAlg alg) {
    switch (alg) {
        case PrfAlg::HmacSha256: return EVP_sha256();
        case PrfAlg::HmacSha384: return EVP_sha384();
        default: throw std::runtime_error("unsupported PRF");
    }
}

const EVP_MD* integ_md(IntegrityAlg alg) {
    switch (alg) {
        case IntegrityAlg::HmacSha256: return EVP_sha256();
        case IntegrityAlg::HmacSha384: return EVP_sha384();
        default: throw std::runtime_error("unsupported integrity alg");
    }
}

const char* ec_group_name(DhGroup group) {
    switch (group) {
        case DhGroup::Ecp256: return "prime256v1";
        case DhGroup::Ecp384: return "secp384r1";
        default: return nullptr;
    }
}

}  // namespace

class OpenSslCryptoProvider : public CryptoProvider {
public:
    ByteBuffer generate_nonce(size_t len) override {
        ByteBuffer buf(len);
        if (RAND_bytes(buf.data(), static_cast<int>(len)) != 1) {
            throw std::runtime_error("RAND_bytes failed");
        }
        return buf;
    }

    ByteBuffer dh_generate_keypair(DhGroup group) override {
        const char* curve = ec_group_name(group);
        if (!curve) {
            throw std::runtime_error("DH group not supported in skeleton (use ECP256/ECP384)");
        }

        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
        if (!ctx) throw std::runtime_error("EVP_PKEY_CTX_new_id");

        if (EVP_PKEY_keygen_init(ctx) <= 0) {
            EVP_PKEY_CTX_free(ctx);
            throw std::runtime_error("keygen_init");
        }
        if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, OBJ_txt2nid(curve)) <= 0) {
            EVP_PKEY_CTX_free(ctx);
            throw std::runtime_error("set_ec_curve");
        }

        EVP_PKEY* pkey = nullptr;
        if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
            EVP_PKEY_CTX_free(ctx);
            throw std::runtime_error("keygen");
        }
        EVP_PKEY_CTX_free(ctx);

        int len = i2d_PrivateKey(pkey, nullptr);
        if (len <= 0) {
            EVP_PKEY_free(pkey);
            throw std::runtime_error("i2d_PrivateKey size");
        }
        ByteBuffer der(static_cast<size_t>(len));
        uint8_t* p = der.data();
        i2d_PrivateKey(pkey, &p);
        EVP_PKEY_free(pkey);
        return der;
    }

    ByteBuffer dh_compute_shared(DhGroup group,
                                 const ByteBuffer& private_key,
                                 const ByteBuffer& peer_public) override {
        (void)group;
        const uint8_t* pk = private_key.data();
        EVP_PKEY* priv = d2i_AutoPrivateKey(nullptr, &pk,
                                            static_cast<long>(private_key.size()));
        if (!priv) throw std::runtime_error("d2i_AutoPrivateKey");

        const uint8_t* pubp = peer_public.data();
        EVP_PKEY* peer = d2i_AutoPrivateKey(nullptr, &pubp,
                                            static_cast<long>(peer_public.size()));
        if (!peer) {
            pubp = peer_public.data();
            peer = d2i_PUBKEY(nullptr, &pubp, static_cast<long>(peer_public.size()));
        }
        if (!peer) {
            EVP_PKEY_free(priv);
            throw std::runtime_error("parse peer public key");
        }

        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv, nullptr);
        if (!ctx) {
            EVP_PKEY_free(priv);
            EVP_PKEY_free(peer);
            throw std::runtime_error("EVP_PKEY_CTX_new");
        }
        if (EVP_PKEY_derive_init(ctx) <= 0) throw std::runtime_error("derive_init");
        if (EVP_PKEY_derive_set_peer(ctx, peer) <= 0) throw std::runtime_error("derive_set_peer");

        size_t secret_len = 0;
        if (EVP_PKEY_derive(ctx, nullptr, &secret_len) <= 0) {
            throw std::runtime_error("derive size");
        }
        ByteBuffer secret(secret_len);
        if (EVP_PKEY_derive(ctx, secret.data(), &secret_len) <= 0) {
            throw std::runtime_error("derive");
        }
        secret.resize(secret_len);

        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(priv);
        EVP_PKEY_free(peer);
        return secret;
    }

    ByteBuffer prf(PrfAlg alg, const ByteBuffer& key, const ByteBuffer& data) override {
        unsigned int len = EVP_MD_size(prf_md(alg));
        ByteBuffer out(len);
        unsigned int out_len = 0;
        if (!HMAC(prf_md(alg), key.data(), static_cast<int>(key.size()),
                  data.data(), data.size(), out.data(), &out_len)) {
            throw std::runtime_error("HMAC failed");
        }
        out.resize(out_len);
        return out;
    }

    ByteBuffer prf_plus(PrfAlg alg, const ByteBuffer& key,
                        const ByteBuffer& seed, size_t bytes) override {
        ByteBuffer result;
        result.reserve(bytes);
        ByteBuffer t;
        while (result.size() < bytes) {
            ByteBuffer input;
            input.insert(input.end(), t.begin(), t.end());
            input.insert(input.end(), seed.begin(), seed.end());
            t = prf(alg, key, input);
            size_t need = bytes - result.size();
            size_t take = std::min(need, t.size());
            result.insert(result.end(), t.begin(), t.begin() + static_cast<ptrdiff_t>(take));
        }
        return result;
    }

    ByteBuffer hmac(IntegrityAlg alg, const ByteBuffer& key,
                    const ByteBuffer& data) override {
        unsigned int len = EVP_MD_size(integ_md(alg));
        ByteBuffer out(len);
        unsigned int out_len = 0;
        if (!HMAC(integ_md(alg), key.data(), static_cast<int>(key.size()),
                  data.data(), data.size(), out.data(), &out_len)) {
            throw std::runtime_error("HMAC failed");
        }
        out.resize(out_len);
        return out;
    }

    ByteBuffer encrypt(EncryptionAlg, const ByteBuffer&, const ByteBuffer&,
                       const ByteBuffer& plain) override {
        return plain;
    }

    ByteBuffer decrypt(EncryptionAlg, const ByteBuffer&, const ByteBuffer&,
                       const ByteBuffer& cipher) override {
        return cipher;
    }

    ByteBuffer compute_auth(PrfAlg alg, const ByteBuffer& sk_p,
                            const ByteBuffer& octets) override {
        return prf(alg, sk_p, octets);
    }
};

std::unique_ptr<CryptoProvider> create_openssl_provider() {
    return std::make_unique<OpenSslCryptoProvider>();
}

}  // namespace ipsec::crypto
