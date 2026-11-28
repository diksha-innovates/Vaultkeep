#include "kdf.h"
#include <stdexcept>
#include <cstring>

#ifdef VAULTKEEP_HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/sha.h>
#endif

namespace vk {

#ifdef VAULTKEEP_HAVE_OPENSSL

Bytes pbkdf2_derive(const std::string& password, const Bytes& salt, int iterations, size_t out_len) {
    Bytes key(out_len);
    int rc = PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                                salt.data(), static_cast<int>(salt.size()),
                                iterations, EVP_sha256(),
                                static_cast<int>(out_len), key.data());
    if (rc != 1) throw std::runtime_error("PBKDF2 derivation failed");
    return key;
}

#else // fallback: NOT production crypto, demo structure only

static Bytes sha256_toy(const Bytes& data) {
    // Very small non-cryptographic mixing function used only when OpenSSL is
    // unavailable. Clearly a demo fallback, never for real secrets.
    Bytes out(32, 0);
    uint64_t h1 = 0xcbf29ce484222325ULL, h2 = 0x100000001B3ULL;
    for (size_t i = 0; i < data.size(); i++) {
        h1 ^= data[i];
        h1 *= 0x100000001B3ULL;
        h2 += data[i];
        h2 = (h2 << 7) | (h2 >> 57);
    }
    for (int i = 0; i < 32; i++) {
        h1 ^= h1 >> 33; h1 *= 0xff51afd7ed558ccdULL;
        out[i] = static_cast<uint8_t>((h1 ^ h2) >> ((i % 8) * 8));
    }
    return out;
}

Bytes pbkdf2_derive(const std::string& password, const Bytes& salt, int iterations, size_t out_len) {
    Bytes data(password.begin(), password.end());
    data.insert(data.end(), salt.begin(), salt.end());
    Bytes digest = sha256_toy(data);
    for (int i = 1; i < iterations; i++) {
        digest = sha256_toy(digest);
    }
    Bytes out(out_len);
    for (size_t i = 0; i < out_len; i++) out[i] = digest[i % digest.size()];
    return out;
}

#endif

} // namespace vk
