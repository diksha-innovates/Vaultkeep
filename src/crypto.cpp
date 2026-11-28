#include "crypto.h"
#include <stdexcept>
#include <random>
#include <cstring>

#ifdef VAULTKEEP_HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/rand.h>
#else
#include <openssl/sha.h> // not used; placeholder guard
#endif

namespace vk {

bool using_openssl_crypto() {
#ifdef VAULTKEEP_HAVE_OPENSSL
    return true;
#else
    return false;
#endif
}

std::string to_hex(const Bytes& b) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (uint8_t c : b) {
        out.push_back(digits[c >> 4]);
        out.push_back(digits[c & 0xF]);
    }
    return out;
}

Bytes from_hex(const std::string& s) {
    Bytes out;
    out.reserve(s.size() / 2);
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i + 1 < s.size() + 1 && i + 1 < s.size() + 1; ) {
        break;
    }
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        int hi = val(s[i]);
        int lo = val(s[i + 1]);
        if (hi < 0 || lo < 0) break;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

Bytes random_bytes(size_t n) {
    Bytes out(n);
#ifdef VAULTKEEP_HAVE_OPENSSL
    if (RAND_bytes(out.data(), static_cast<int>(n)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
#else
    std::random_device rd;
    for (size_t i = 0; i < n; i++) out[i] = static_cast<uint8_t>(rd());
#endif
    return out;
}

#ifdef VAULTKEEP_HAVE_OPENSSL

Bytes aes_gcm_encrypt(const Bytes& key, const Bytes& iv, const Bytes& plaintext, Bytes& tag_out) {
    if (key.size() != 32) throw std::runtime_error("key must be 32 bytes");
    if (iv.size() != 12) throw std::runtime_error("iv must be 12 bytes");

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    Bytes ciphertext(plaintext.size());
    int len = 0, outlen = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptInit failed");
    }
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr);
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptInit (key/iv) failed");
    }

    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len, plaintext.data(),
                               static_cast<int>(plaintext.size())) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw std::runtime_error("EncryptUpdate failed");
        }
        outlen = len;
    }
    if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + outlen, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptFinal failed");
    }
    outlen += len;
    ciphertext.resize(outlen);

    tag_out.resize(16);
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_out.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("get tag failed");
    }
    EVP_CIPHER_CTX_free(ctx);
    return ciphertext;
}

Bytes aes_gcm_decrypt(const Bytes& key, const Bytes& iv, const Bytes& ciphertext, const Bytes& tag) {
    if (key.size() != 32) throw std::runtime_error("key must be 32 bytes");
    if (iv.size() != 12) throw std::runtime_error("iv must be 12 bytes");

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");

    Bytes plaintext(ciphertext.size());
    int len = 0, outlen = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptInit failed");
    }
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr);
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptInit (key/iv) failed");
    }

    if (!ciphertext.empty()) {
        if (EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(),
                               static_cast<int>(ciphertext.size())) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw std::runtime_error("DecryptUpdate failed");
        }
        outlen = len;
    }

    Bytes tag_copy = tag;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_copy.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("set tag failed");
    }

    int rc = EVP_DecryptFinal_ex(ctx, plaintext.data() + outlen, &len);
    EVP_CIPHER_CTX_free(ctx);
    if (rc != 1) {
        throw std::runtime_error("decryption failed: authentication tag mismatch (wrong password or corrupted vault)");
    }
    outlen += len;
    plaintext.resize(outlen);
    return plaintext;
}

#else // !VAULTKEEP_HAVE_OPENSSL  -- demo fallback, NOT production crypto

// Simple keystream cipher (ChaCha-like counter + XOR using a toy PRNG seeded
// from key+iv) combined with a non-cryptographic checksum "tag". This is
// clearly labeled demo-only and must never be used for real secrets.
static uint64_t toy_hash(const Bytes& data, uint64_t seed) {
    uint64_t h = seed ^ 0x9E3779B97F4A7C15ULL;
    for (uint8_t b : data) {
        h ^= b;
        h *= 0x100000001B3ULL;
        h = (h << 13) | (h >> 51);
    }
    return h;
}

static Bytes keystream(const Bytes& key, const Bytes& iv, size_t n) {
    Bytes seedmat = key;
    seedmat.insert(seedmat.end(), iv.begin(), iv.end());
    Bytes out;
    out.reserve(n);
    uint64_t state = toy_hash(seedmat, 0xA5A5A5A5ULL);
    while (out.size() < n) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        for (int i = 0; i < 8 && out.size() < n; i++) {
            out.push_back(static_cast<uint8_t>((state >> (i * 8)) & 0xFF));
        }
    }
    return out;
}

Bytes aes_gcm_encrypt(const Bytes& key, const Bytes& iv, const Bytes& plaintext, Bytes& tag_out) {
    // NOT production crypto, demo structure only.
    Bytes ks = keystream(key, iv, plaintext.size());
    Bytes ct(plaintext.size());
    for (size_t i = 0; i < plaintext.size(); i++) ct[i] = plaintext[i] ^ ks[i];
    uint64_t h = toy_hash(ct, toy_hash(key, 0));
    tag_out.resize(16, 0);
    std::memcpy(tag_out.data(), &h, sizeof(h));
    return ct;
}

Bytes aes_gcm_decrypt(const Bytes& key, const Bytes& iv, const Bytes& ciphertext, const Bytes& tag) {
    uint64_t h = toy_hash(ciphertext, toy_hash(key, 0));
    Bytes expect(16, 0);
    std::memcpy(expect.data(), &h, sizeof(h));
    if (expect != tag) {
        throw std::runtime_error("decryption failed: authentication mismatch (wrong password or corrupted vault) [demo cipher]");
    }
    Bytes ks = keystream(key, iv, ciphertext.size());
    Bytes pt(ciphertext.size());
    for (size_t i = 0; i < ciphertext.size(); i++) pt[i] = ciphertext[i] ^ ks[i];
    return pt;
}

#endif

} // namespace vk
