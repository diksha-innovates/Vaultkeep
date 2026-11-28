#pragma once
#include "crypto.h"
#include <string>

namespace vk {

// Derives a 32-byte key from password+salt using PBKDF2-HMAC-SHA256 (OpenSSL)
// or a fallback iterated-hash KDF (demo only) when OpenSSL is unavailable.
Bytes pbkdf2_derive(const std::string& password, const Bytes& salt, int iterations, size_t out_len = 32);

} // namespace vk
