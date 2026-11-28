#pragma once
#include <string>
#include <vector>
#include <cstdint>

namespace vk {

using Bytes = std::vector<uint8_t>;

// AES-256-GCM encrypt. key must be 32 bytes, iv 12 bytes.
// Returns ciphertext; tag (16 bytes) is written to `tag_out`.
Bytes aes_gcm_encrypt(const Bytes& key, const Bytes& iv, const Bytes& plaintext, Bytes& tag_out);

// AES-256-GCM decrypt. Throws std::runtime_error on auth failure.
Bytes aes_gcm_decrypt(const Bytes& key, const Bytes& iv, const Bytes& ciphertext, const Bytes& tag);

Bytes random_bytes(size_t n);

std::string to_hex(const Bytes& b);
Bytes from_hex(const std::string& s);

bool using_openssl_crypto();

} // namespace vk
