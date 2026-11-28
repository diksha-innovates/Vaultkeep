#include "vault.h"
#include "crypto.h"
#include <iostream>
#include <fstream>
#include <cstring>
#include <termios.h>
#include <unistd.h>
#include <cstdlib>

using namespace vk;

static std::string default_vault_path() {
    const char* env = std::getenv("VAULTKEEP_FILE");
    if (env) return env;
    return "vault.vk";
}

static std::string read_password(const std::string& prompt) {
    std::cout << prompt;
    std::cout.flush();

    // If stdin is not a TTY (e.g. piped in a demo script), just read a line.
    if (!isatty(fileno(stdin))) {
        std::string pw;
        std::getline(std::cin, pw);
        return pw;
    }

    termios oldt{};
    tcgetattr(STDIN_FILENO, &oldt);
    termios newt = oldt;
    newt.c_lflag &= ~ECHO;
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    std::string pw;
    std::getline(std::cin, pw);
    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    std::cout << "\n";
    return pw;
}

static void print_usage() {
    std::cout <<
        "vaultkeep - local encrypted secrets vault\n\n"
        "usage:\n"
        "  vaultkeep init\n"
        "  vaultkeep put <key>\n"
        "  vaultkeep get <key>\n"
        "  vaultkeep list\n"
        "  vaultkeep delete <key>\n"
        "  vaultkeep rotate-master-password\n"
        "  vaultkeep audit\n\n"
        "environment:\n"
        "  VAULTKEEP_FILE   path to vault file (default: vault.vk)\n"
        "  VAULTKEEP_PASS   master password (non-interactive, for demos/tests)\n";
}

static std::string get_password_for_unlock() {
    const char* env = std::getenv("VAULTKEEP_PASS");
    if (env) return env;
    return read_password("Master password: ");
}

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    std::string cmd = argv[1];
    std::string path = default_vault_path();

    try {
        if (cmd == "init") {
            Vault v(path);
            std::string pw1 = get_password_for_unlock();
            std::string pw2;
            if (!std::getenv("VAULTKEEP_PASS")) {
                pw2 = read_password("Confirm master password: ");
                if (pw1 != pw2) {
                    std::cerr << "Passwords do not match.\n";
                    return 1;
                }
            }
            v.init(pw1);
            std::cout << "Vault initialized at " << path
                       << (using_openssl_crypto() ? " (AES-256-GCM via OpenSSL)\n"
                                                   : " (NOT production crypto, demo fallback cipher)\n");
            return 0;
        }

        if (cmd == "put") {
            if (argc < 3) { std::cerr << "usage: vaultkeep put <key>\n"; return 1; }
            std::string key = argv[2];
            Vault v(path);
            v.unlock(get_password_for_unlock());
            std::string warn;
            if (!v.check_permissions(warn)) std::cerr << warn << "\n";
            std::string value = read_password("Secret value for '" + key + "': ");
            v.put(key, value);
            std::cout << "Stored '" << key << "'.\n";
            return 0;
        }

        if (cmd == "get") {
            if (argc < 3) { std::cerr << "usage: vaultkeep get <key>\n"; return 1; }
            std::string key = argv[2];
            Vault v(path);
            v.unlock(get_password_for_unlock());
            std::string warn;
            if (!v.check_permissions(warn)) std::cerr << warn << "\n";
            std::cout << v.get(key) << "\n";
            return 0;
        }

        if (cmd == "list") {
            Vault v(path);
            v.unlock(get_password_for_unlock());
            for (auto& k : v.list()) std::cout << k << "\n";
            return 0;
        }

        if (cmd == "delete") {
            if (argc < 3) { std::cerr << "usage: vaultkeep delete <key>\n"; return 1; }
            std::string key = argv[2];
            Vault v(path);
            v.unlock(get_password_for_unlock());
            v.remove(key);
            std::cout << "Deleted '" << key << "'.\n";
            return 0;
        }

        if (cmd == "rotate-master-password") {
            Vault v(path);
            v.unlock(get_password_for_unlock());
            std::string newpw = std::getenv("VAULTKEEP_NEW_PASS") ? std::getenv("VAULTKEEP_NEW_PASS")
                                                                     : read_password("New master password: ");
            v.rotate_master_password(newpw);
            std::cout << "Master password rotated; all secrets re-encrypted.\n";
            return 0;
        }

        if (cmd == "audit") {
            std::ifstream in(audit_log_path(path));
            if (!in.good()) { std::cout << "(no audit log yet)\n"; return 0; }
            std::cout << in.rdbuf();
            return 0;
        }

        print_usage();
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
}
