#include "core/core_source.hpp"

#include "core/maps.hpp"

#include <elf.h>
#include <sys/procfs.h>

#include <algorithm>
#include <cstring>

namespace lingerscan {

namespace {

constexpr uint64_t kMaxNotes = 64 << 20;     // sanity limit: a core is untrusted input
constexpr uint64_t kMaxHeapGap = 4ull << 30; // brk randomization is at most 1 GiB on x86-64

uint64_t align4(uint64_t v) { return (v + 3) & ~uint64_t{3}; }

// Bounds-checked copy of a T from raw bytes.
template <typename T>
bool get(std::span<const std::byte> d, uint64_t off, T& out) {
    if (off > d.size() || d.size() - off < sizeof(T)) return false;
    std::memcpy(&out, d.data() + off, sizeof(T));
    return true;
}

template <typename T>
T read_struct(const FileReader& f, uint64_t off, const char* what) {
    T v;
    if (f.read(off, std::as_writable_bytes(std::span(&v, 1))) != sizeof(T))
        throw ScanError(f.path() + ": truncated core file (" + what + ")");
    return v;
}

std::vector<uint64_t> auxv_words(std::span<const std::byte> d) {
    std::vector<uint64_t> w(d.size() / 8);
    if (!w.empty()) std::memcpy(w.data(), d.data(), w.size() * 8);
    return w;
}

} // namespace

CoreSource::CoreSource(const std::string& path) : file_(path) {
    Elf64_Ehdr eh{};
    if (file_.read(0, std::as_writable_bytes(std::span(&eh, 1))) != sizeof eh ||
        std::memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0)
        throw ScanError(path + ": not an ELF file (compressed dump? use: coredumpctl dump PID -o FILE)");
    if (eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_ident[EI_DATA] != ELFDATA2LSB)
        throw ScanError(path + ": only 64-bit little-endian cores are supported");
    if (eh.e_type != ET_CORE) throw ScanError(path + ": ELF file, but not a core dump");
    if (eh.e_phentsize != sizeof(Elf64_Phdr)) throw ScanError(path + ": unexpected program header size");

    // More than 65534 segments: the real count is in section header 0.
    uint64_t phnum = eh.e_phnum;
    if (phnum == PN_XNUM) phnum = read_struct<Elf64_Shdr>(file_, eh.e_shoff, "section header").sh_info;

    Notes notes;
    for (uint64_t i = 0; i < phnum; ++i) {
        const auto ph = read_struct<Elf64_Phdr>(file_, eh.e_phoff + i * sizeof(Elf64_Phdr), "program header");
        if (ph.p_type == PT_LOAD) {
            if (ph.p_memsz == 0 || ph.p_vaddr + ph.p_memsz < ph.p_vaddr) continue;
            Segment s;
            s.region.start = ph.p_vaddr;
            s.region.end = ph.p_vaddr + ph.p_memsz;
            s.region.perms = {ph.p_flags & PF_R ? 'r' : '-', ph.p_flags & PF_W ? 'w' : '-',
                              ph.p_flags & PF_X ? 'x' : '-', 'p'};
            s.file_offset = ph.p_offset;
            s.file_size = std::min(ph.p_filesz, ph.p_memsz);
            segments_.push_back(std::move(s));
        } else if (ph.p_type == PT_NOTE) {
            if (ph.p_filesz > kMaxNotes) throw ScanError(path + ": note segment is too large");
            std::vector<std::byte> data(ph.p_filesz);
            data.resize(file_.read(ph.p_offset, data));
            parse_notes(data, notes);
        }
    }
    if (segments_.empty()) throw ScanError(path + ": no memory segments in the core file");
    name_segments(notes);
}

void CoreSource::parse_notes(const std::vector<std::byte>& data, Notes& notes) {
    const std::span<const std::byte> d(data);
    uint64_t off = 0;
    Elf64_Nhdr nh;
    while (get(d, off, nh)) {
        const uint64_t name = off + sizeof nh;
        const uint64_t desc = name + align4(nh.n_namesz);
        if (desc > d.size() || nh.n_descsz > d.size() - desc) break;  // truncated
        off = desc + align4(nh.n_descsz);

        // Note types are only meaningful together with the owner name.
        if (nh.n_namesz != 5 || std::memcmp(d.data() + name, "CORE", 5) != 0) continue;
        const auto body = d.subspan(desc, nh.n_descsz);

        if (nh.n_type == NT_PRPSINFO) {
            elf_prpsinfo info;
            if (get(body, 0, info)) {
                pid_ = info.pr_pid;
                comm_.assign(info.pr_fname, ::strnlen(info.pr_fname, sizeof info.pr_fname));
            }
        } else if (nh.n_type == NT_AUXV) {
            const auto w = auxv_words(body);
            for (std::size_t i = 0; i + 1 < w.size() && w[i] != AT_NULL; i += 2) {
                if (w[i] == AT_ENTRY) notes.entry = w[i + 1];
                if (w[i] == AT_RANDOM) notes.on_stack = w[i + 1];
            }
        } else if (nh.n_type == NT_FILE) {
            // count, page_size, count * {start, end, offset in pages}, then the names.
            uint64_t count = 0, page = 0;
            if (!get(body, 0, count) || !get(body, 8, page) || count > body.size() / 24) continue;
            uint64_t str = 16 + count * 24;
            for (uint64_t i = 0; i < count && str < body.size(); ++i) {
                MappedFile f;
                uint64_t pages = 0;
                if (!get(body, 16 + i * 24, f.start) || !get(body, 24 + i * 24, f.end) ||
                    !get(body, 32 + i * 24, pages))
                    break;
                f.offset = pages * page;  // gcore writes page = 1 and byte offsets
                const auto* s = reinterpret_cast<const char*>(body.data()) + str;
                f.path.assign(s, ::strnlen(s, body.size() - str));
                str += f.path.size() + 1;
                notes.files.push_back(std::move(f));
            }
        }
    }
}

void CoreSource::name_segments(const Notes& notes) {
    const auto by_start = [](const Segment& a, const Segment& b) { return a.region.start < b.region.start; };
    std::sort(segments_.begin(), segments_.end(), by_start);

    for (auto& s : segments_) {
        for (const auto& f : notes.files) {
            if (s.region.start < f.start || s.region.start >= f.end) continue;
            s.region.path = f.path;
            s.region.offset = f.offset + (s.region.start - f.start);
        }
        s.region.kind = classify(s.region.path);
    }

    // gcore leaves memfd_secret out of the segments altogether, but still lists it as a file.
    const std::size_t dumped = segments_.size();
    for (const auto& f : notes.files) {
        if (classify(f.path) != RegionKind::Secret || f.end <= f.start) continue;
        const bool present = std::any_of(segments_.begin(), segments_.begin() + static_cast<std::ptrdiff_t>(dumped),
                                         [&](const Segment& s) { return s.region.start == f.start; });
        if (present) continue;
        Segment s;
        s.region = Region{f.start, f.end, "rw-s", f.offset, f.path, RegionKind::Secret};
        segments_.push_back(std::move(s));
    }
    std::sort(segments_.begin(), segments_.end(), by_start);

    std::string exe;
    for (const auto& f : notes.files)
        if (notes.entry >= f.start && notes.entry < f.end) exe = f.path;
    uint64_t exe_end = 0;
    for (const auto& s : segments_)
        if (!exe.empty() && s.region.path == exe) exe_end = std::max(exe_end, s.region.end);

    bool heap_found = exe_end == 0;  // no executable known: do not guess
    for (auto& s : segments_) {
        auto& r = s.region;
        if (!r.path.empty()) continue;
        if (notes.on_stack >= r.start && notes.on_stack < r.end) {
            r.path = "[stack]";
            r.kind = RegionKind::Stack;
        } else if (!heap_found && r.writable() && r.start > exe_end) {
            heap_found = true;  // only the first candidate counts
            if (r.start - exe_end <= kMaxHeapGap) {
                r.path = "[heap]";
                r.kind = RegionKind::Heap;
            }
        }
    }
}

std::vector<Region> CoreSource::regions() {
    std::vector<Region> out;
    for (const auto& s : segments_) out.push_back(s.region);
    return out;
}

std::size_t CoreSource::read(uint64_t addr, std::span<std::byte> out) {
    auto it = std::upper_bound(segments_.begin(), segments_.end(), addr,
                               [](uint64_t a, const Segment& s) { return a < s.region.start; });
    if (it == segments_.begin()) return 0;
    const Segment& s = *--it;
    const uint64_t off = addr - s.region.start;
    if (off >= s.file_size) return 0;  // outside the segment, or not dumped
    const auto n = static_cast<std::size_t>(std::min<uint64_t>(out.size(), s.file_size - off));
    return file_.read(s.file_offset + off, out.first(n));
}

} // namespace lingerscan
