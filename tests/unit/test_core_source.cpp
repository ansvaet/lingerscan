#include "core/core_source.hpp"
#include "core/scanner.hpp"
#include "detect/needle.hpp"
#include "temp_file.hpp"

#include <catch2/catch_test_macros.hpp>

#include <elf.h>
#include <sys/procfs.h>

#include <cstring>

using namespace lingerscan;

namespace {

using Bytes = std::vector<std::byte>;

void append(Bytes& b, const void* p, std::size_t n) {
    const auto* c = static_cast<const std::byte*>(p);
    b.insert(b.end(), c, c + n);
}
void append_u64(Bytes& b, uint64_t v) { append(b, &v, 8); }

struct Seg {
    uint64_t vaddr, memsz;
    uint32_t flags;
    Bytes data;  // shorter than memsz: the rest was not dumped
};
struct File {
    uint64_t start, end, page_off;
    std::string path;
};

Bytes note(uint32_t type, const Bytes& desc) {
    Bytes b;
    const Elf64_Nhdr nh{5, static_cast<Elf64_Word>(desc.size()), type};
    append(b, &nh, sizeof nh);
    append(b, "CORE\0\0\0", 8);
    append(b, desc.data(), desc.size());
    b.resize((b.size() + 3) & ~std::size_t{3});
    return b;
}

constexpr uint64_t kExe = 0x400000, kHeap = 0x1000000, kAnon = 0x7f0000000000, kSecret = 0x7f0000010000,
                   kStack = 0x7ffc00000000;

Bytes page(const std::string& text = "", std::size_t at = 0) {
    Bytes p(4096);
    std::memcpy(p.data() + at, text.data(), text.size());
    return p;
}

Bytes build_core(const std::vector<Seg>& segs, const std::vector<File>& files, uint64_t page_size = 4096) {
    Bytes notes;
    elf_prpsinfo info{};
    info.pr_pid = 4242;
    std::strcpy(info.pr_fname, "victim");
    Bytes d;
    append(d, &info, sizeof info);
    for (const auto b : note(NT_PRPSINFO, d)) notes.push_back(b);

    d.clear();
    for (const uint64_t v : {uint64_t{AT_ENTRY}, kExe + 0x10, uint64_t{AT_RANDOM}, kStack + 0x100, uint64_t{AT_NULL},
                             uint64_t{0}})
        append_u64(d, v);
    for (const auto b : note(NT_AUXV, d)) notes.push_back(b);

    d.clear();
    append_u64(d, files.size());
    append_u64(d, page_size);
    for (const auto& f : files) {
        append_u64(d, f.start);
        append_u64(d, f.end);
        append_u64(d, f.page_off);
    }
    for (const auto& f : files) append(d, f.path.c_str(), f.path.size() + 1);
    for (const auto b : note(NT_FILE, d)) notes.push_back(b);

    Elf64_Ehdr eh{};
    std::memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_type = ET_CORE;
    eh.e_phoff = sizeof eh;
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = static_cast<Elf64_Half>(segs.size() + 1);

    uint64_t off = sizeof eh + eh.e_phnum * sizeof(Elf64_Phdr);
    Bytes out, body = notes;
    append(out, &eh, sizeof eh);
    Elf64_Phdr ph{};
    ph.p_type = PT_NOTE;
    ph.p_offset = off;
    ph.p_filesz = notes.size();
    append(out, &ph, sizeof ph);
    for (const auto& s : segs) {
        ph = {};
        ph.p_type = PT_LOAD;
        ph.p_flags = s.flags;
        ph.p_offset = off + body.size();
        ph.p_vaddr = s.vaddr;
        ph.p_filesz = s.data.size();
        ph.p_memsz = s.memsz;
        append(out, &ph, sizeof ph);
        append(body, s.data.data(), s.data.size());
    }
    append(out, body.data(), body.size());
    return out;
}

const std::string kMarker = "Tr4ce-Me-7391-Qx9vZk2Wp";
constexpr uint32_t RW = PF_R | PF_W;

std::vector<File> files() {
    return {{kExe, kExe + 0x1000, 0, "/usr/bin/victim"},
            {kExe + 0x1000, kExe + 0x2000, 1, "/usr/bin/victim"},
            {kSecret, kSecret + 0x1000, 0, "/secretmem (deleted)"}};
}

std::vector<Seg> segments() {
    return {{kExe, 0x1000, PF_R | PF_X, page(kMarker)},           // not writable: must be skipped
            {kExe + 0x1000, 0x1000, RW, page()},                  // .data
            {kExe + 0x2000, 0x1000, RW, page()},                  // .bss: unnamed, touches the exe
            {kHeap, 0x1000, RW, page(kMarker, 0x30)},
            {kAnon, 0x1000, RW, page(kMarker, 0x40)},
            {kStack, 0x1000, RW, page(kMarker, 0x50)}};
}

ScanResult scan_core(CoreSource& src) {
    const auto d = NeedleDetector::from_text(kMarker, {Encoding::Utf8});
    const Detector* dets[] = {&d};
    return scan(src, dets);
}

} // namespace

TEST_CASE("core: heap, stack and process name are recovered") {
    const TempFile f(build_core(segments(), files()));
    CoreSource src(f.path());
    CHECK(src.pid() == 4242);
    CHECK(src.comm() == "victim");

    const auto res = scan_core(src);
    REQUIRE(res.hits.size() == 3);
    CHECK(res.hits[0].region == "[heap]");
    CHECK(res.hits[0].addr == kHeap + 0x30);
    CHECK(res.hits[1].region == "[stack]");
    CHECK(res.hits[1].addr == kStack + 0x50);
    CHECK(res.hits[2].region == "[anon]");
    CHECK(res.hits[2].addr == kAnon + 0x40);

    for (const auto& r : src.regions()) {
        if (r.start == kExe + 0x1000) {
            CHECK(r.path == "/usr/bin/victim");
            CHECK(r.offset == 0x1000);
        }
        if (r.start == kExe + 0x2000) CHECK(r.label() == "[anon]");  // .bss is not the heap
    }
}

TEST_CASE("core: secretmem is reported as unreadable in both dump styles") {
    auto segs = segments();
    SECTION("gcore: no segment at all") {}
    SECTION("kernel: a segment with no bytes") { segs.push_back({kSecret, 0x1000, RW, {}}); }
    const TempFile f(build_core(segs, files()));
    CoreSource src(f.path());
    const auto res = scan_core(src);
    CHECK(res.hits.size() == 3);
    CHECK(res.bytes_unreadable == 0x1000);
    CHECK(res.unreadable_by_region().at("[secretmem]") == 0x1000);
}

TEST_CASE("core: partly dumped segment") {
    auto segs = segments();
    segs[4].memsz = 0x3000;
    const TempFile f(build_core(segs, files()));
    CoreSource src(f.path());
    const auto res = scan_core(src);
    CHECK(res.hits.size() == 3);
    CHECK(res.unreadable_by_region().at("[anon]") == 0x2000);
}

TEST_CASE("core: NT_FILE offsets use the note's own page size") {
    auto fs = files();
    fs[1].page_off = 0x1000;  // gcore: page size 1, byte offsets
    const TempFile f(build_core(segments(), fs, 1));
    CoreSource src(f.path());
    for (const auto& r : src.regions())
        if (r.start == kExe + 0x1000) CHECK(r.offset == 0x1000);
}

TEST_CASE("core: broken files are errors, never crashes") {
    const auto good = build_core(segments(), files());

    SECTION("not ELF") {
        const TempFile f(page("hello"));
        CHECK_THROWS_AS(CoreSource(f.path()), ScanError);
    }
    SECTION("empty") {
        const TempFile f(Bytes{});
        CHECK_THROWS_AS(CoreSource(f.path()), ScanError);
    }
    SECTION("an executable, not a core") {
        auto b = good;
        const Elf64_Half t = ET_EXEC;
        std::memcpy(b.data() + offsetof(Elf64_Ehdr, e_type), &t, sizeof t);
        const TempFile f(b);
        CHECK_THROWS_AS(CoreSource(f.path()), ScanError);
    }
    SECTION("cut in the program headers") {
        const TempFile f(Bytes(good.begin(), good.begin() + 100));
        CHECK_THROWS_AS(CoreSource(f.path()), ScanError);
    }
    SECTION("cut in the data: the missing part is unreadable") {
        const TempFile f(Bytes(good.begin(), good.end() - 4096));
        CoreSource src(f.path());
        const auto res = scan_core(src);
        CHECK(res.hits.size() == 2);
        CHECK(res.unreadable_by_region().at("[stack]") == 0x1000);
    }
    SECTION("every byte of the notes corrupted in turn") {
        const std::size_t start = sizeof(Elf64_Ehdr) + 7 * sizeof(Elf64_Phdr);
        for (std::size_t i = start; i < start + 700; ++i) {
            auto b = good;
            b[i] = std::byte{0xff};
            const TempFile f(b);
            CoreSource src(f.path());
            CHECK(src.regions().size() >= 6);
        }
    }
}
