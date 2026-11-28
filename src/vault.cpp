#include "vault.h"
#include "kdf.h"
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <ctime>
#include <sys/stat.h>
#include <unistd.h>

namespace vk {

static const char* MAGIC = "VAULTKEEP1";

Vault::Vault(std::string path) : path_(std::move(path)) {}

void Vault::derive_and_set_key(const std::string& password) {
    master_key_ = pbkdf2_derive(password, salt_, iterations_, 32);
}

void Vault::init(const std::string& password, int iterations) {
    std::ifstream probe(path_);
    if (probe.good()) {
        throw std::runtime_error("vault already exists at " + path_);
    }
    salt_ = random_bytes(16);
    iterations_ = iterations;
    derive_and_set_key(password);

    // verifier = encrypt a known constant under the derived key; lets us
    // detect wrong passwords without storing the password itself.
    Bytes iv = random_bytes(12);
    Bytes tag;
    Bytes plain{'V', 'K', 'O', 'K'};
    Bytes ct = aes_gcm_encrypt(master_key_, iv, plain, tag);
    verifier_ = iv;
    verifier_.insert(verifier_.end(), tag.begin(), tag.end());
    verifier_.insert(verifier_.end(), ct.begin(), ct.end());

    entries_.clear();
    save();
    enforce_permissions();
    audit_log(path_, "INIT", "-");
}

void Vault::unlock(const std::string& password) {
    std::ifstream in(path_, std::ios::binary);
    if (!in.good()) throw std::runtime_error("vault file not found: " + path_);

    std::string line;
    if (!std::getline(in, line) || line != MAGIC) {
        throw std::runtime_error("not a valid vaultkeep file: " + path_);
    }

    auto read_kv = [&](const std::string& expected_key) -> std::string {
        std::string l;
        if (!std::getline(in, l)) throw std::runtime_error("corrupt vault file (eof)");
        auto pos = l.find('=');
        if (pos == std::string::npos || l.substr(0, pos) != expected_key) {
            throw std::runtime_error("corrupt vault file (expected " + expected_key + ")");
        }
        return l.substr(pos + 1);
    };

    salt_ = from_hex(read_kv("salt"));
    iterations_ = std::stoi(read_kv("iterations"));
    verifier_ = from_hex(read_kv("verifier"));

    derive_and_set_key(password);

    // Verify password using verifier blob: iv(12) + tag(16) + ct
    if (verifier_.size() < 28) throw std::runtime_error("corrupt vault file (verifier)");
    Bytes iv(verifier_.begin(), verifier_.begin() + 12);
    Bytes tag(verifier_.begin() + 12, verifier_.begin() + 28);
    Bytes ct(verifier_.begin() + 28, verifier_.end());
    try {
        Bytes plain = aes_gcm_decrypt(master_key_, iv, ct, tag);
        if (!(plain.size() == 4 && plain[0] == 'V' && plain[1] == 'K' && plain[2] == 'O' && plain[3] == 'K')) {
            throw std::runtime_error("bad verifier contents");
        }
    } catch (const std::exception&) {
        throw std::runtime_error("incorrect master password");
    }

    entries_.clear();
    std::string l;
    std::string pending_key;
    Bytes pending_iv, pending_tag, pending_ct;
    int stage = 0; // 0=expect key=, 1=iv=, 2=tag=, 3=ct=
    while (std::getline(in, l)) {
        if (l.empty()) continue;
        auto pos = l.find('=');
        if (pos == std::string::npos) continue;
        std::string k = l.substr(0, pos);
        std::string v = l.substr(pos + 1);
        if (k == "key") {
            pending_key = v;
            stage = 1;
        } else if (k == "iv" && stage == 1) {
            pending_iv = from_hex(v);
            stage = 2;
        } else if (k == "tag" && stage == 2) {
            pending_tag = from_hex(v);
            stage = 3;
        } else if (k == "ct" && stage == 3) {
            pending_ct = from_hex(v);
            Entry e{pending_iv, pending_tag, pending_ct};
            entries_[pending_key] = e;
            stage = 0;
        }
    }
}

void Vault::put(const std::string& key, const std::string& value) {
    Bytes iv = random_bytes(12);
    Bytes tag;
    Bytes plain(value.begin(), value.end());
    Bytes ct = aes_gcm_encrypt(master_key_, iv, plain, tag);
    entries_[key] = Entry{iv, tag, ct};
    save();
    audit_log(path_, "PUT", key);
}

std::string Vault::get(const std::string& key) const {
    auto it = entries_.find(key);
    if (it == entries_.end()) throw std::runtime_error("no such key: " + key);
    Bytes plain = aes_gcm_decrypt(master_key_, it->second.iv, it->second.ciphertext, it->second.tag);
    audit_log(path_, "GET", key);
    return std::string(plain.begin(), plain.end());
}

void Vault::remove(const std::string& key) {
    auto it = entries_.find(key);
    if (it == entries_.end()) throw std::runtime_error("no such key: " + key);
    entries_.erase(it);
    save();
    audit_log(path_, "DELETE", key);
}

std::vector<std::string> Vault::list() const {
    std::vector<std::string> keys;
    for (auto& kv : entries_) keys.push_back(kv.first);
    return keys;
}

void Vault::rotate_master_password(const std::string& new_password) {
    salt_ = random_bytes(16);
    Bytes old_key = master_key_;
    derive_and_set_key(new_password);

    // Re-encrypt every entry under the new key.
    for (auto& kv : entries_) {
        Bytes plain = aes_gcm_decrypt(old_key, kv.second.iv, kv.second.ciphertext, kv.second.tag);
        Bytes iv = random_bytes(12);
        Bytes tag;
        Bytes ct = aes_gcm_encrypt(master_key_, iv, plain, tag);
        kv.second = Entry{iv, tag, ct};
    }

    Bytes iv = random_bytes(12);
    Bytes tag;
    Bytes plain{'V', 'K', 'O', 'K'};
    Bytes ct = aes_gcm_encrypt(master_key_, iv, plain, tag);
    verifier_ = iv;
    verifier_.insert(verifier_.end(), tag.begin(), tag.end());
    verifier_.insert(verifier_.end(), ct.begin(), ct.end());

    save();
    enforce_permissions();
    audit_log(path_, "ROTATE_MASTER_PASSWORD", "-");
}

void Vault::write_header_and_entries(std::ostream& out) const {
    out << MAGIC << "\n";
    out << "salt=" << to_hex(salt_) << "\n";
    out << "iterations=" << iterations_ << "\n";
    out << "verifier=" << to_hex(verifier_) << "\n";
    for (auto& kv : entries_) {
        out << "key=" << kv.first << "\n";
        out << "iv=" << to_hex(kv.second.iv) << "\n";
        out << "tag=" << to_hex(kv.second.tag) << "\n";
        out << "ct=" << to_hex(kv.second.ciphertext) << "\n";
    }
}

void Vault::save() const {
    std::string tmp = path_ + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out.good()) throw std::runtime_error("cannot write vault file: " + tmp);
        write_header_and_entries(out);
    }
    chmod(tmp.c_str(), S_IRUSR | S_IWUSR);
    if (rename(tmp.c_str(), path_.c_str()) != 0) {
        throw std::runtime_error("failed to finalize vault file write");
    }
}

bool Vault::check_permissions(std::string& warning) const {
    struct stat st{};
    if (stat(path_.c_str(), &st) != 0) {
        warning = "could not stat vault file";
        return false;
    }
    mode_t perm = st.st_mode & 0777;
    if (perm != 0600) {
        std::ostringstream oss;
        oss << "WARNING: vault file permissions are " << std::oct << perm
            << " (expected 0600). Run 'chmod 600 " << path_ << "' to fix.";
        warning = oss.str();
        return false;
    }
    return true;
}

void Vault::enforce_permissions() {
    chmod(path_.c_str(), S_IRUSR | S_IWUSR);
}

std::string audit_log_path(const std::string& vault_path) {
    return vault_path + ".audit.log";
}

void audit_log(const std::string& vault_path, const std::string& op, const std::string& key) {
    std::ofstream out(audit_log_path(vault_path), std::ios::app);
    if (!out.good()) return;
    std::time_t t = std::time(nullptr);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&t));
    out << buf << " " << op << " " << key << "\n";
}

} // namespace vk
