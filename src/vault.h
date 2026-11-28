#pragma once
#include <string>
#include <map>
#include <vector>
#include "crypto.h"

namespace vk {

struct Entry {
    Bytes iv;
    Bytes tag;
    Bytes ciphertext;
};

class Vault {
public:
    explicit Vault(std::string path);

    // Creates a brand-new vault file protected by `password`. Fails if file exists.
    void init(const std::string& password, int iterations = 200000);

    // Loads vault header + entries from disk and verifies `password`.
    // Throws std::runtime_error on wrong password / corrupt file / missing file.
    void unlock(const std::string& password);

    void put(const std::string& key, const std::string& value);
    std::string get(const std::string& key) const;
    void remove(const std::string& key);
    std::vector<std::string> list() const;

    void rotate_master_password(const std::string& new_password);

    void save() const;

    // Permissions check: returns true if file mode is exactly 0600.
    bool check_permissions(std::string& warning) const;
    void enforce_permissions();

    std::string path() const { return path_; }

private:
    std::string path_;
    Bytes salt_;
    int iterations_ = 200000;
    Bytes verifier_;    // hash tag proving the derived key is correct
    Bytes master_key_;  // 32-byte derived key, held only in memory
    std::map<std::string, Entry> entries_;

    void derive_and_set_key(const std::string& password);
    void write_header_and_entries(std::ostream& out) const;
};

// Append-only audit log: timestamp, operation, key name (never the value).
void audit_log(const std::string& vault_path, const std::string& op, const std::string& key);
std::string audit_log_path(const std::string& vault_path);

} // namespace vk
