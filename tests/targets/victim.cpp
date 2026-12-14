// victim — a test target that deliberately keeps a known marker in memory.
//
// The marker is read from stdin (never from argv or a string literal: a literal
// would sit in .rodata and argv leaves a copy at the top of the stack).
// Input is read with read(2) byte by byte, so no stdio buffer holds a copy.
//
// Placements: char[] on the stack, std::string (heap if > 15 chars, inside the
// object on the stack if shorter — SSO), malloc'd buffer.
//
// Commands after the marker (one per line):
//   clear — "naive forgetting": string.clear(), free() without wiping, memset on stack
//   wipe  — explicit_bzero on every copy that is still owned
//   quit  — exit
// On EOF (e.g. `echo marker | victim &`) the process just sleeps until killed.
//
// Usage: ./victim            then type the marker and press Enter
//        printf 'Tr4ce-Me-7391-Qx9vZk2Wp\n' | ./victim &

#include <sys/prctl.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

constexpr std::size_t kMax = 256;

// Prevent the compiler from treating buffers as dead and eliding their stores.
inline void keep(const void* p) { asm volatile("" : : "r"(p) : "memory"); }

// Reads one line from fd 0 into buf (without '\n'). Returns length, or -1 on EOF.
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

} // namespace

int main() {
    // With kernel.yama.ptrace_scope=1 this lets an unprivileged lingerscan read us.
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);

    std::printf("victim pid %d\nenter marker: ", getpid());
    std::fflush(stdout);

    char stack_copy[kMax] = {};
    const long len = read_line(stack_copy, sizeof stack_copy);
    if (len <= 0) {
        std::fprintf(stderr, "no marker\n");
        return 1;
    }
    const auto n = static_cast<std::size_t>(len);

    std::string str_copy(stack_copy, n);
    char* heap_copy = static_cast<char*>(std::malloc(n));
    std::memcpy(heap_copy, stack_copy, n);
    keep(stack_copy);
    keep(heap_copy);

    std::printf("marker length %zu (%s)\n", n, n > 15 ? "std::string on heap" : "SSO: inside std::string object");
    std::printf("  stack char[]   %p\n", static_cast<void*>(stack_copy));
    std::printf("  std::string    %p\n", static_cast<const void*>(str_copy.data()));
    std::printf("  malloc         %p\n", static_cast<void*>(heap_copy));
    std::printf("commands: clear | wipe | quit\n");
    std::fflush(stdout);

    char cmd[32];
    for (;;) {
        const long r = read_line(cmd, sizeof cmd);
        if (r < 0) {
            for (;;) pause();  // stdin closed: stay alive for scanning
        }
        cmd[r] = '\0';
        if (std::strcmp(cmd, "clear") == 0) {
            str_copy.clear();            // length 0, bytes stay in the buffer
            std::free(heap_copy);        // bytes stay in the freed chunk
            heap_copy = nullptr;
            std::memset(stack_copy, 0, sizeof stack_copy);
            keep(stack_copy);
            std::printf("cleared (naive)\n");
        } else if (std::strcmp(cmd, "wipe") == 0) {
            explicit_bzero(str_copy.data(), str_copy.capacity());
            str_copy.clear();
            if (heap_copy) {
                explicit_bzero(heap_copy, n);
                std::free(heap_copy);
                heap_copy = nullptr;
            }
            explicit_bzero(stack_copy, sizeof stack_copy);
            std::printf("wiped\n");
        } else if (std::strcmp(cmd, "quit") == 0) {
            break;
        } else if (r > 0) {
            std::printf("unknown command\n");
        }
        std::fflush(stdout);
    }
    std::free(heap_copy);
    return 0;
}
