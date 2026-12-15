// victim_aes — encrypts with OpenSSL under a fresh random key and waits.
// The AES detector must find the key schedule without being told the key.
//
// Usage: victim_aes [aes-128-gcm | aes-256-gcm | aes-128-cbc | aes-256-cbc]   (default aes-256-gcm)
// Prints its PID and the key (hex) so a test can check what the scanner found.
// The program's own copy of the raw key is wiped right after EVP_EncryptInit_ex:
// whatever the scanner finds afterwards lives inside OpenSSL.
//
// Commands (one per line on stdin):
//   free — EVP_CIPHER_CTX_free(): does the schedule survive freeing the context?
//   quit — exit
// On EOF the process sleeps until killed.

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sys/prctl.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>

namespace {

long read_line(char* buf, std::size_t cap) {
    std::size_t n = 0;
    for (;;) {
        char c;
        const ssize_t r = read(0, &c, 1);
        if (r <= 0) return n ? static_cast<long>(n) : -1;
        if (c == '\n') return static_cast<long>(n);
        if (n + 1 < cap) buf[n++] = c;
    }
}

int fail(const char* what) {
    std::fprintf(stderr, "victim_aes: %s failed\n", what);
    return 1;
}

} // namespace

int main(int argc, char** argv) {
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);

    const std::string name = argc > 1 ? argv[1] : "aes-256-gcm";
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(nullptr, name.c_str(), nullptr);
    if (!cipher) return fail("EVP_CIPHER_fetch");
    const int key_len = EVP_CIPHER_get_key_length(cipher);

    unsigned char key[32];
    unsigned char iv[16];
    if (RAND_bytes(key, key_len) != 1 || RAND_bytes(iv, sizeof iv) != 1) return fail("RAND_bytes");

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx || EVP_EncryptInit_ex2(ctx, cipher, key, iv, nullptr) != 1) return fail("EVP_EncryptInit_ex2");

    std::printf("victim_aes pid %d\ncipher %s\nkey ", getpid(), name.c_str());
    for (int i = 0; i < key_len; ++i) std::printf("%02x", key[i]);
    std::printf("\n");
    explicit_bzero(key, sizeof key);  // only OpenSSL's copies remain

    unsigned char plain[64] = "some plaintext to make sure the cipher is really used";
    unsigned char enc[128];
    int len = 0;
    if (EVP_EncryptUpdate(ctx, enc, &len, plain, sizeof plain) != 1) return fail("EVP_EncryptUpdate");
    std::printf("encrypted %d bytes\ncommands: free | quit\n", len);
    std::fflush(stdout);

    char cmd[32];
    for (;;) {
        const long r = read_line(cmd, sizeof cmd);
        if (r < 0) {
            for (;;) pause();
        }
        cmd[r] = '\0';
        if (std::strcmp(cmd, "free") == 0) {
            EVP_CIPHER_CTX_free(ctx);
            ctx = nullptr;
            std::printf("context freed\n");
        } else if (std::strcmp(cmd, "quit") == 0) {
            break;
        } else if (r > 0) {
            std::printf("unknown command\n");
        }
        std::fflush(stdout);
    }
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return 0;
}
