#pragma once

#include <cstdint>
#include <filesystem>
#include <istream>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace logscan {

using std::string;
using std::string_view;
using std::vector;
using Time = std::int64_t;

constexpr size_t maxLine = 1024 * 1024;
constexpr size_t maxBytes = 64 * maxLine;
constexpr size_t maxLines = 200000;
constexpr size_t maxFailures = 200000;
constexpr int maxRepeat = 10000;

struct Config {
    int threshold = 5;
    int window = 300;
    int max404 = 20;
    int syslogYear = 2000;
    bool rollover = false;
    std::set<string> ignore;
};

struct Totals {
    size_t bytes = 0, lines = 0, ssh = 0, web = 0, skipped = 0;
    size_t failures = 0, rollovers = 0;
    bool yearBoundary = false;
};

struct Finding {
    int level;
    string ip, title, detail;
};

struct Report {
    Totals totals;
    size_t hosts;
    vector<Finding> findings;
};

struct Auth {
    Time time;
    string user;
    int failures;  // Zero denotes an accepted login.
};

struct WebHost {
    vector<Time> notFound, deniedLogins, loginPosts;
    std::map<string, int> indicators;
    vector<string> samples;
    int requests = 0, matched2xx = 0;
};

struct Calendar {
    int year = 0, month = 0;
    Time last = 0;
};

class Analyzer {
public:
    explicit Analyzer(Config config = {}) : cfg(std::move(config)), buffer(maxLine + 3) {}
    void scan(std::istream& in);
    Report finish();
    const Totals& totals() const { return total; }
    size_t hostCount() const;

private:
    Config cfg;
    Totals total;
    vector<char> buffer;
    std::map<string, Calendar> calendars;
    std::map<std::pair<string, string>, vector<Auth>> ssh;
    std::map<string, WebHost> web;

    bool parseSsh(string_view line);
    bool parseWeb(string_view line);
};

string clean(string_view s, size_t limit = 110);
string lower(string_view s);
string address(string_view text, bool allowHostname);
bool number(string_view text, int& value);
bool parseTime(string_view text, Time& result, int syslogYear = 2000);
string jsonEscape(string_view text);
const char* levelName(int level);
void writeJson(const std::filesystem::path& path, const Report& report);

} // namespace logscan
