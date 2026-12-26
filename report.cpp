#include "logscan.hpp"

#include <cerrno>
#include <cstdio>
#include <stdexcept>
#ifdef _WIN32
#define NOMINMAX
#include <fcntl.h>
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#include <windows.h>
#else
#include <cstdlib>
#include <unistd.h>
#endif

namespace logscan {
namespace fs = std::filesystem;

const char* levelName(int level) {
    switch (level) {
        case 1: return "MEDIUM";
        case 2: return "HIGH";
        case 3: return "CRITICAL";
        default: throw std::logic_error("Invalid finding level");
    }
}

string jsonEscape(string_view text) {
    string out;
    constexpr char hex[] = "0123456789abcdef";
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') {
            out += '\\';
            out += static_cast<char>(c);
        } else if (c < 32 || c >= 127) {
            out += "\\u00";
            out += hex[c >> 4];
            out += hex[c & 15];
        } else out += static_cast<char>(c);
    }
    return out;
}

namespace {

#ifdef _WIN32
bool invalidDestination(const fs::path& path) {
    const auto native = path.native();
    if (native.rfind(L"\\\\.\\", 0) == 0 || native.rfind(L"\\\\?\\", 0) == 0) return true;
    auto name = lower(path.filename().u8string());
    if (name.empty() || name.back() == ' ' || name.back() == '.' ||
        path.relative_path().native().find(L':') != std::wstring::npos) return true;
    name = name.substr(0, name.find('.'));
    while (!name.empty() && name.back() == ' ') name.pop_back();
    return name == "con" || name == "nul" || name == "aux" || name == "prn" ||
           name == "conin$" || name == "conout$" ||
           (name.size() == 4 && (name.substr(0, 3) == "lpt" || name.substr(0, 3) == "com") &&
            name[3] >= '0' && name[3] <= '9');
}
#endif

class ReportFile {
    fs::path temp;
    std::FILE* file = nullptr;

public:
    explicit ReportFile(const fs::path& path) {
#ifdef _WIN32
        if (invalidDestination(path)) throw std::runtime_error("Invalid JSON destination");
        int fd = -1;
        for (int attempt = 0; attempt < 64; ++attempt) {
            temp = path.parent_path() / (L".logscan-" + std::to_wstring(GetCurrentProcessId()) +
                                         L"-" + std::to_wstring(attempt) + L".tmp");
            if (lower(temp.filename().u8string()) == lower(path.filename().u8string())) continue;
            const auto err = _wsopen_s(&fd, temp.c_str(), _O_WRONLY | _O_BINARY | _O_CREAT | _O_EXCL |
                                       _O_NOINHERIT, _SH_DENYRW, _S_IREAD | _S_IWRITE);
            if (!err) break;
            if (err != EEXIST) break;
        }
        if (fd < 0) throw std::runtime_error("Cannot create temporary JSON file");
        file = _wfdopen(fd, L"wb");
        if (!file) {
            _close(fd);
            DeleteFileW(temp.c_str());
            throw std::runtime_error("Cannot open JSON stream");
        }
#else
        string name = (path.parent_path() / ".logscan-XXXXXX").native();
        const int fd = mkstemp(name.data());
        if (fd < 0) throw std::runtime_error("Cannot create temporary JSON file");
        try {
            temp = name;
            file = fdopen(fd, "wb");
            if (!file) throw std::runtime_error("Cannot open JSON stream");
        } catch (...) {
            close(fd);
            unlink(name.c_str());
            throw;
        }
#endif
    }

    ReportFile(const ReportFile&) = delete;
    ReportFile& operator=(const ReportFile&) = delete;

    ~ReportFile() {
        if (file) std::fclose(file);
        if (!temp.empty()) {
#ifdef _WIN32
            DeleteFileW(temp.c_str());
#else
            unlink(temp.c_str());
#endif
        }
    }

    void write(string_view data) {
        if (std::fwrite(data.data(), 1, data.size(), file) != data.size())
            throw std::runtime_error("Cannot write JSON");
    }

    void finish(const fs::path& path) {
        if (std::fclose(std::exchange(file, nullptr)) != 0)
            throw std::runtime_error("Cannot close JSON file");
        // Publish without a check-then-truncate race, including aliases of redirected stdin.
#ifdef _WIN32
        if (MoveFileExW(temp.c_str(), path.c_str(), 0)) {
            temp.clear();
            return;
        }
#else
        if (link(temp.c_str(), path.c_str()) == 0) return;
#endif
        throw std::runtime_error("Cannot publish JSON. Choose a new file in a writable directory");
    }
};

} // namespace

void writeJson(const fs::path& path, const Report& report) {
    const auto& [total, hosts, findings] = report;
    ReportFile output(path);
    output.write("{\n  \"lines\": " + std::to_string(total.lines) +
                 ",\n  \"web\": " + std::to_string(total.web) +
                 ",\n  \"sshd\": " + std::to_string(total.ssh) +
                 ",\n  \"unrecognized\": " + std::to_string(total.skipped) +
                 ",\n  \"hosts\": " + std::to_string(hosts) +
                 ",\n  \"ssh_failures\": " + std::to_string(total.failures) +
                 ",\n  \"syslog_rollovers\": " + std::to_string(total.rollovers) +
                 ",\n  \"fixed_year_boundary\": " + (total.yearBoundary ? "true" : "false") +
                 ",\n  \"findings\": [");
    bool first = true;
    for (const auto& item : findings) {
        if (!first) output.write(",");
        first = false;
        output.write(string("\n    {\"level\": \"") + levelName(item.level) +
                     "\", \"ip\": \"" + jsonEscape(item.ip) +
                     "\", \"title\": \"" + jsonEscape(item.title) +
                     "\", \"detail\": \"" + jsonEscape(item.detail) + "\"}");
    }
    output.write("\n  ]\n}\n");
    output.finish(path);
}

} // namespace logscan
