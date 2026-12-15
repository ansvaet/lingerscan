#include "cli/commands.hpp"

#include <CLI/CLI.hpp>

#include <sys/types.h>

#include <iostream>
#include <string>

#ifndef LINGERSCAN_VERSION
#define LINGERSCAN_VERSION "dev"
#endif

namespace {

using lingerscan::cli::CommonOptions;

void add_common(CLI::App* cmd, CommonOptions& o) {
    cmd->add_option("--needle", o.needle, "Known text marker to count");
    cmd->add_option("--needle-hex", o.needle_hex, "Known binary secret as hex (e.g. a test key)");
    cmd->add_option("--needle-file", o.needle_file, "Known binary secret from a file")->check(CLI::ExistingFile);
    cmd->add_option("--encodings", o.encodings, "Text marker encodings: utf8,utf16,utf32")->capture_default_str();
    cmd->add_option("--partial", o.partial,
                    "Also report fragments of at least N code units (survivors of partial wiping)");
    cmd->add_option("--detectors", o.detectors, "Comma-separated: needle,aes")->capture_default_str();
    cmd->add_flag("--every-byte", o.every_byte, "aes: try every byte offset (default: 4-byte aligned)");
    cmd->add_option("--tolerance", o.tolerance, "aes: allowed bit errors in the key schedule (dumps)");
    cmd->add_option("--json", o.json_out, "Write results as JSON to this file");
    cmd->add_flag("--no-mask", o.no_mask, "Print secrets unmasked (own tests only)");
}

int not_implemented(const char* what) {
    std::cerr << "lingerscan: '" << what << "' is not implemented yet\n";
    return 2;
}

} // namespace

int main(int argc, char** argv) {
    CLI::App app{"lingerscan - measure how long secrets linger in process memory"};
    app.set_version_flag("--version", LINGERSCAN_VERSION);
    app.require_subcommand(1);

    CommonOptions common;
    pid_t pid = 0;
    std::string path;
    lingerscan::cli::WatchOptions wopts;

    auto* scan = app.add_subcommand("scan", "One-shot snapshot of a live process");
    scan->add_option("pid", pid, "Target PID")->required();
    add_common(scan, common);

    auto* watch = app.add_subcommand("watch", "Periodic scan, writes copies-over-time series");
    watch->add_option("pid", pid, "Target PID")->required();
    watch->add_option("--interval", wopts.interval, "Scan interval, e.g. 2s, 500ms")->capture_default_str();
    watch->add_option("--timeout", wopts.timeout, "Stop after this long, e.g. 15m (0 = no limit)")
        ->capture_default_str();
    watch->add_option("--zero-for", wopts.zero_for,
                      "Stop once copies were seen and then stayed at 0 this long (0 = never)")
        ->capture_default_str();
    add_common(watch, common);

    auto* core = app.add_subcommand("core", "Scan an ELF core dump");
    core->add_option("file", path, "Core file")->required()->check(CLI::ExistingFile);
    add_common(core, common);

    auto* raw = app.add_subcommand("raw", "Scan a raw device or image (e.g. swap)");
    raw->add_option("device", path, "Device or image file")->required();
    add_common(raw, common);

    CLI11_PARSE(app, argc, argv);

    if (*scan) return lingerscan::cli::run_scan(pid, common);
    if (*watch) return lingerscan::cli::run_watch(pid, common, wopts);
    if (*core) return not_implemented("core");
    if (*raw) return not_implemented("raw");
    return 0;
}
