#include "cli/commands.hpp"

#include "cli/detectors.hpp"
#include "core/duration.hpp"
#include "core/process_source.hpp"
#include "core/scanner.hpp"
#include "report/watch.hpp"

#include <nlohmann/json.hpp>

#include <poll.h>
#include <signal.h>
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <filesystem>
#include <format>
#include <fstream>
#include <iostream>
#include <optional>

namespace lingerscan::cli {

namespace {

using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;

volatile std::sig_atomic_t g_signal = 0;

void on_signal(int sig) { g_signal = sig; }

// SIGINT (Ctrl+C), SIGTERM, SIGHUP stop the watch gracefully so the JSON is still written.
// No SA_RESTART: poll() must return EINTR right away.
void install_signal_handlers() {
    struct sigaction sa {};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGHUP, &sa, nullptr);
}

double seconds(Clock::duration d) { return std::chrono::duration<double>(d).count(); }

std::string trim(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) s.pop_back();
    std::size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
    return s.substr(i);
}

// Event labels typed on stdin, one per line. Non-blocking: called after poll() says readable.
class EventReader {
public:
    bool open() const { return open_; }

    // Returns complete lines read so far.
    std::vector<std::string> read_available() {
        std::vector<std::string> lines;
        char buf[256];
        const ssize_t n = ::read(0, buf, sizeof buf);
        if (n <= 0) {
            if (n == 0 || (errno != EINTR && errno != EAGAIN)) open_ = false;  // EOF: no more events
            return lines;
        }
        pending_.append(buf, static_cast<std::size_t>(n));
        for (std::size_t nl; (nl = pending_.find('\n')) != std::string::npos;) {
            auto line = trim(pending_.substr(0, nl));
            pending_.erase(0, nl + 1);
            if (!line.empty()) lines.push_back(std::move(line));
        }
        return lines;
    }

private:
    bool open_ = true;
    std::string pending_;
};

std::string default_json_path(const std::string& comm) {
    const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    std::string name = comm.empty() ? "process" : comm;
    for (auto& c : name)
        if (c == '/' || c == ' ') c = '_';
    return std::format("results/{}-{:%Y%m%d-%H%M%S}.json", name, now);
}

void write_json(const std::string& path, const nlohmann::json& j) {
    const std::filesystem::path p(path);
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path());
    std::ofstream f(path);
    if (!f) throw ScanError("cannot write " + path);
    f << j.dump(2) << '\n';
}

} // namespace

int run_watch(pid_t pid, const CommonOptions& o, const WatchOptions& w) {
    try {
        const milliseconds interval = parse_duration(w.interval);
        const milliseconds timeout = parse_duration(w.timeout);
        const milliseconds zero_for = parse_duration(w.zero_for);
        if (interval.count() <= 0) throw std::invalid_argument("--interval must be positive");

        auto built = build_detectors(o);
        const auto dets = built.pointers();

        ProcessSource src(pid);
        const Target target{"process", pid, src.comm()};
        const std::string json_path = o.json_out.empty() ? default_json_path(target.name) : o.json_out;

        install_signal_handlers();
        const auto started_wall = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
        const auto start = Clock::now();

        std::cout << "watching PID " << pid << " (" << target.name << ") every " << format_duration(interval);
        if (timeout.count() > 0) std::cout << " for at most " << format_duration(timeout);
        std::cout << "\ntype an event label + Enter to mark it (e.g. lock), Ctrl+C to stop\n";
        if (zero_for.count() > 0)
            std::cout << "stops after " << format_duration(zero_for) << " without copies (once copies were seen)\n";
        print_watch_header(std::cout);

        std::vector<WatchSample> samples;
        std::vector<WatchEvent> events;
        std::vector<std::string> pending_labels;
        EventReader reader;
        std::optional<Clock::time_point> zero_since;
        bool seen_copies = false;
        bool warned_unseen = false;
        auto next_tick = start;
        std::string stop_reason;

        for (;;) {
            if (g_signal) {
                stop_reason = g_signal == SIGINT ? "interrupted (Ctrl+C)" : "terminated by signal";
                break;
            }
            const auto now = Clock::now();
            if (timeout.count() > 0 && now - start >= timeout) {
                stop_reason = "timeout " + format_duration(timeout);
                break;
            }

            const bool tick_due = now >= next_tick;
            if (tick_due || !pending_labels.empty()) {
                // --- take a sample ---
                const auto t0 = Clock::now();
                ScanResult res;
                try {
                    res = scan(src, dets);
                } catch (const PermissionError&) {
                    throw;
                } catch (const ScanError& e) {
                    stop_reason = e.what();  // e.g. "process 123 exited"
                    break;
                }
                const auto t1 = Clock::now();
                auto s = make_sample(seconds(t0 - start), seconds(t1 - t0) * 1000, std::move(res.hits),
                                     res.bytes_scanned, res.bytes_unreadable);
                s.events = std::move(pending_labels);
                pending_labels.clear();
                print_watch_row(std::cout, s);
                std::cout.flush();

                // --- stop when copies are gone for long enough ---
                if (s.total() > 0) {
                    seen_copies = true;
                    zero_since.reset();
                } else if (!seen_copies && !warned_unseen && zero_for.count() > 0 && t1 - start >= zero_for) {
                    // Auto-stop only arms after the first copy; say so instead of silently running on.
                    std::cout << "   note: no copies in the first " << format_duration(zero_for)
                              << "; auto-stop starts after the first copy is seen (wrong marker or PID?)\n";
                    warned_unseen = true;
                } else if (seen_copies) {
                    if (!zero_since) zero_since = t0;
                    if (zero_for.count() > 0 && t1 - *zero_since >= zero_for) {
                        samples.push_back(std::move(s));
                        stop_reason = "no copies for " + format_duration(zero_for);
                        break;
                    }
                }
                samples.push_back(std::move(s));

                if (tick_due) {
                    next_tick += interval;
                    if (next_tick < t1) next_tick = t1 + interval;  // the scan overran the interval
                }
                continue;
            }

            // --- wait for the next tick, or for an event label on stdin ---
            const auto wait = std::chrono::duration_cast<milliseconds>(next_tick - now).count() + 1;
            pollfd pfd{0, POLLIN, 0};
            const int r = ::poll(reader.open() ? &pfd : nullptr, reader.open() ? 1 : 0, static_cast<int>(wait));
            if (r > 0 && reader.open()) {
                const double t = seconds(Clock::now() - start);
                for (auto& label : reader.read_available()) {
                    std::printf("   >> %.1fs  event: %s\n", t, label.c_str());
                    std::fflush(stdout);
                    events.push_back({t, label});
                    pending_labels.push_back(std::move(label));
                }
            }
        }

        const WatchMeta wm{std::format("{:%FT%TZ}", started_wall), seconds(interval), stop_reason};
        std::cout << "stopped: " << stop_reason << '\n';
        print_watch_summary(std::cout, summarize(samples), event_effects(samples, events));
        write_json(json_path, watch_to_json(target, built.meta, wm, samples, events));
        std::cout << "written " << json_path << '\n';
        return 0;
    } catch (const PermissionError& e) {
        std::cerr << "lingerscan: " << e.what() << '\n';
        return 77;
    } catch (const std::exception& e) {
        std::cerr << "lingerscan: " << e.what() << '\n';
        return 1;
    }
}

} // namespace lingerscan::cli
