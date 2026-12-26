#include "logscan.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#ifdef _WIN32
#define NOMINMAX
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace {
using namespace logscan;
namespace fs = std::filesystem;

class Console {
#ifdef _WIN32
    HANDLE handle = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    bool changed = false;
#endif
public:
    bool color = false;

    Console() {
#ifdef _WIN32
        char value[1];
        if (!GetEnvironmentVariableA("NO_COLOR", value, 1) && GetLastError() == ERROR_ENVVAR_NOT_FOUND &&
            GetConsoleMode(handle, &mode)) {
            changed = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
            color = changed;
        }
#else
        const auto term = std::getenv("TERM");
        color = !std::getenv("NO_COLOR") && term && string_view(term) != "dumb" && isatty(STDOUT_FILENO);
#endif
    }

    ~Console() {
#ifdef _WIN32
        if (changed) SetConsoleMode(handle, mode);
#endif
    }
};

void printReport(const Report& report, bool color) {
    const auto& [total, hosts, findings] = report;
    constexpr const char* colors[] = {"", "\x1b[93m", "\x1b[91m", "\x1b[1;97;41m"};
    std::cout << "LOGSCAN | Report\n"
              << "Lines: " << total.lines << " | web: " << total.web << " | sshd: " << total.ssh
              << " | unrecognized: " << total.skipped << '\n'
              << "Hosts: " << hosts << " | findings: " << findings.size() << '\n';
    if (total.rollovers) std::cout << "Syslog year changes: " << total.rollovers << '\n';
    if (total.yearBoundary)
        std::cout << "Warning: December followed by January. Year kept fixed.\n";
    if (findings.empty()) {
        std::cout << "\nNo suspicious indicators found in recognized records.\n";
        return;
    }
    std::cout << "\nINDICATORS | Review required\n";
    size_t i = 0;
    for (const auto& f : findings) {
        std::cout << '\n' << ++i << ". " << (color ? colors[f.level] : "") << '[' << levelName(f.level)
                  << ']' << (color ? "\x1b[0m" : "") << ' ' << f.title << '\n'
                  << "   Address: " << f.ip << '\n'
                  << "   " << f.detail << '\n';
    }
}

static string demoLog() {
    std::ostringstream o;
    const char* names[] = {"root", "admin", "root", "oracle", "root", "git", "root", "root"};
    for (int i = 0; i < 8; ++i)
        o << "Dec 25 03:14:0" << i << " srv sshd[911]: Failed password for " << (string_view(names[i]) == "root" ? "" : "invalid user ") << names[i]
          << " from 203.0.113.66 port " << 40000 + i << " ssh2\n";
    o << "Dec 25 03:14:30 srv sshd[915]: Accepted password for root from 203.0.113.66 port 40100 ssh2\n"
         "Dec 25 09:00:00 srv sshd[950]: Failed password for demo from 192.0.2.10 port 51000 ssh2\n"
         "Dec 25 09:00:09 srv sshd[950]: Accepted password for demo from 192.0.2.10 port 51000 ssh2\n";
    const string t = " - - [25/Dec/2026:04:00:00 +0500] \"GET ";
    o << "198.51.100.7" << t << "/item?id=1%27%20UNION/**/SELECT%20password%20FROM%20users HTTP/1.1\" 500 312 \"-\" \"sqlmap/1.8\"\n"
      << "198.51.100.7" << t << "/dl?f=%252e%252e%252f%252e%252e%252fetc%252fpasswd HTTP/1.1\" 403 153 \"-\" \"sqlmap/1.8\"\n"
      << "198.51.100.23" << t << "/.env HTTP/1.1\" 200 812 \"-\" \"curl/8.5\"\n"
      << "192.0.2.10" << t << "/catalog?q=select+a+gift HTTP/1.1\" 200 5120 \"-\" \"Mozilla/5.0\"\n";
    for (int i = 0; i < 25; ++i)
        o << "198.51.100.99" << t << "/dir" << i << " HTTP/1.1\" 404 153 \"-\" \"Mozilla/5.0\"\n";
    return o.str();
}

void usage() {
    std::cout <<
        "logscan [options] FILE...    Use - for stdin, -- before dash-prefixed paths\n"
        "logscan --demo [options]     Analyze synthetic records only\n\n"
        "  --threshold N       SSH or HTTP login failures per window (default 5)\n"
        "  --window N          Window in seconds (default 300)\n"
        "  --max404 N          HTTP 404s per window (default 20)\n"
        "  --syslog-year N     Base year for syslog (1..9999, default 2000)\n"
        "  --syslog-rollover   Advance the year from Dec to Jan in ordered logs\n"
        "                      Requires an explicit --syslog-year\n"
        "  --ignore HOST       Exclude an IP or web hostname (repeatable)\n"
        "  --json FILE         Create a new JSON report. Existing files are kept.\n"
        "  -h, --help          Show this help\n\n"
        "Exit codes  0 no findings or help  |  1 findings  |  2 error\n";
}

struct Options {
    Config cfg;
    vector<string> files;
    string json;
    bool demo = false;
};

Options options(const vector<string>& args) {
    Options opt;
    std::set<string> seen;
    bool positional = false, stdinSeen = false;
    for (size_t i = 0; i < args.size(); ++i) {
        const auto& arg = args[i];
        if (arg.empty()) throw std::runtime_error("Empty argument");
        if (!positional && arg == "--") {
            positional = true;
            continue;
        }
        if (positional || arg == "-" || arg[0] != '-') {
            if (arg == "-" && std::exchange(stdinSeen, true))
                throw std::runtime_error("Specify stdin only once");
            opt.files.push_back(arg);
            continue;
        }
        if (arg != "--ignore" && !seen.insert(arg).second)
            throw std::runtime_error("Duplicate option " + clean(arg));
        if (arg == "--demo") opt.demo = true;
        else if (arg == "--syslog-rollover") opt.cfg.rollover = true;
        else {
            if (arg != "--threshold" && arg != "--window" && arg != "--max404" &&
                arg != "--syslog-year" && arg != "--json" && arg != "--ignore")
                throw std::runtime_error("Unknown option " + clean(arg) + ". See --help");
            if (++i == args.size() || args[i].empty() || args[i].front() == '-')
                throw std::runtime_error("Missing or invalid value for " + arg);
            const string& value = args[i];
            if (arg == "--json") opt.json = value;
            else if (arg == "--ignore") {
                const auto host = address(value, true);
                if (host.empty()) throw std::runtime_error("Invalid --ignore address");
                opt.cfg.ignore.insert(host);
            } else {
                const int limit = arg == "--syslog-year" ? 9999 : 1000000;
                int n;
                if (!number(value, n) || n < 1 || n > limit)
                    throw std::runtime_error(arg + " expects an integer from 1 to " + std::to_string(limit));
                if (arg == "--syslog-year") opt.cfg.syslogYear = n;
                else if (arg == "--threshold") opt.cfg.threshold = n;
                else if (arg == "--max404") opt.cfg.max404 = n;
                else opt.cfg.window = n;
            }
        }
    }
    if (opt.demo && !opt.files.empty()) throw std::runtime_error("--demo cannot be combined with input files");
    if (!opt.demo && opt.files.empty()) throw std::runtime_error("Specify FILE, - or --demo. See --help");
    if (opt.cfg.rollover && !seen.count("--syslog-year"))
        throw std::runtime_error("--syslog-rollover requires --syslog-year");
    return opt;
}

int run(const vector<string>& args) {
    Console console;
    if (args.size() == 1 && (args[0] == "-h" || args[0] == "--help")) {
        usage();
        return std::cout.flush() ? 0 : 2;
    }
    const auto opt = options(args);
    Analyzer analyzer(opt.cfg);
    if (opt.demo) {
        std::istringstream demo(demoLog());
        analyzer.scan(demo);
    }
    for (const auto& name : opt.files) {
        try {
            if (name == "-") {
#ifdef _WIN32
                if (_setmode(_fileno(stdin), _O_BINARY) == -1) throw std::runtime_error("Cannot set binary stdin");
#endif
                analyzer.scan(std::cin);
            } else {
                std::ifstream input(fs::u8path(name), std::ios::binary);
                if (!input) throw std::runtime_error("Cannot open input");
                analyzer.scan(input);
            }
        } catch (const std::runtime_error& e) {
            throw std::runtime_error(string(e.what()) + " (" + (name == "-" ? "stdin" : clean(name)) + ")");
        }
    }
    const auto& total = analyzer.totals();
    if (!total.ssh && !total.web)
        throw std::runtime_error("No lines recognized. Check the input format.");
    const auto report = analyzer.finish();
    if (!opt.json.empty()) {
        try {
            writeJson(fs::u8path(opt.json), report);
        } catch (const std::runtime_error& e) {
            throw std::runtime_error(string(e.what()) + " (" + clean(opt.json) + ")");
        }
    }
    printReport(report, console.color);
    if (!std::cout.flush()) throw std::runtime_error("Cannot write standard output");
    return report.findings.empty() ? 0 : 1;
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
#else
int main(int argc, char** argv) {
#endif
    try {
        std::ios::sync_with_stdio(false);
        std::vector<std::string> args;
        for (int i = 1; i < argc; ++i) args.push_back(std::filesystem::path(argv[i]).u8string());
        return run(args);
    } catch (const std::bad_alloc&) {
        std::cerr << "logscan: Out of memory\n";
    } catch (const std::exception& e) {
        std::cerr << "logscan: " << logscan::clean(e.what(), 300) << '\n';
    }
    return 2;
}
