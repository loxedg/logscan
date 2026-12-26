#include <filesystem>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

using std::string;
using std::vector;

struct Config {
    int threshold = 5;
    int window = 300;
    int max404 = 20;
    int syslogYear = 2000;
    string json;
    std::set<string> ignore;
    vector<string> files;
};

struct Login { long long t; string user; };

struct Host {
    vector<long long> fails, notFound;
    std::map<string, vector<long long>> failsByUser;
    vector<Login> logins;
    std::set<string> users;
    std::map<string, int> attacks;
    vector<string> samples;
    int requests = 0, attackOk = 0;
};

struct Finding { int level; string ip, title, detail; };

static constexpr size_t MAX_INPUT_BYTES = 64u * 1024 * 1024;
static constexpr long long MAX_INPUT_LINES = 200000;
struct Totals { long long lines = 0, ssh = 0, web = 0, skipped = 0; size_t inputBytes = 0; size_t expanded = 0; bool limitExceeded = false; };

struct Signature { const char* category; vector<string> needles; };

static const vector<Signature> URL_SIGNATURES = {
    {"SQL injection", {"union select", "union all select", "information_schema", "' or '", "' or 1=1",
                      " or 1=1", "sleep(", "benchmark(", "waitfor delay", "xp_cmdshell"}},
    {"XSS", {"<script", "javascript:", "onerror=", "onload=", "<svg", "<iframe"}},
    {"Directory traversal", {"../", "..\\", "/etc/passwd", "/etc/shadow", "win.ini", "/proc/self"}},
    {"Command execution", {"${jndi:", "/bin/sh", "/bin/bash", "cmd.exe", "powershell", "php://input",
                           "allow_url_include", ";wget ", ";curl ", ";cat ", "|cat ", "$(id)", "`id`"}},
    {"Secret probing", {"/.env", "/.git/", "/.aws/", "/.ssh/", "id_rsa", "/wp-config", "/phpmyadmin",
                        "/actuator/env", "/server-status", "/.htpasswd", "backup.sql", "dump.sql"}}};

static const vector<string> SCANNERS = {"sqlmap", "nikto", "nuclei", "nmap", "masscan", "zgrab", "gobuster",
                                        "dirbuster", "wpscan", "ffuf", "acunetix", "feroxbuster"};

static bool has(const string& s, const string& what) { return s.find(what) != string::npos; }

static string lower(string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static string clean(const string& s, size_t limit = 110) {
    string out;
    for (unsigned char c : s) {
        if (out.size() >= limit) { out += "..."; break; }
        out += (c < 32 || c > 126) ? '?' : static_cast<char>(c);
    }
    return out;
}

static int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
}

static string urlDecode(const string& s) {
    string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size() && hexVal(s[i + 1]) >= 0 && hexVal(s[i + 2]) >= 0) {
            out += static_cast<char>(hexVal(s[i + 1]) * 16 + hexVal(s[i + 2]));
            i += 2;
        } else out += (s[i] == '+') ? ' ' : s[i];
    }
    return out;
}

static string normalize(const string& raw) {
    string s = lower(urlDecode(urlDecode(raw))), out;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (s.compare(i, 2, "/*") == 0) {
            size_t end = s.find("*/", i + 2);
            if (end != string::npos) { i = end + 1; c = ' '; }
        }
        if (std::isspace(static_cast<unsigned char>(c))) c = ' ';
        if (c == ' ' && !out.empty() && out.back() == ' ') continue;
        out += c;
    }
    return out;
}

static long long toSeconds(int y, int m, int d, int hh, int mm, int ss) {
    y -= m <= 2;
    const int era = y / 400, yoe = y - era * 400;
    const int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const long long days = era * 146097LL + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    return days * 86400 + hh * 3600 + mm * 60 + ss;
}

static int monthNum(const char* m) {
    const size_t pos = string("JanFebMarAprMayJunJulAugSepOctNovDec").find(string(m).substr(0, 3));
    return (pos == string::npos || pos % 3) ? 0 : static_cast<int>(pos / 3) + 1;
}
static bool validTime(int y, int m, int d, int h, int mi, int sec) {
    static const int days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (y < 1 || y > 9999 || m < 1 || m > 12 || h < 0 || h > 23 || mi < 0 || mi > 59 || sec < 0 || sec > 59) return false;
    const int maxDay = days[m - 1] + (m == 2 && y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
    return d >= 1 && d <= maxDay;
}
static bool decimal(char c) { return c >= '0' && c <= '9'; }
static bool adjustZone(const string& s, size_t pos, long long& t) {
    if (pos < s.size() && s[pos] == '.') { const size_t start = ++pos; while (pos < s.size() && decimal(s[pos])) ++pos; if (pos == start) return false; }
    while (pos < s.size() && s[pos] == ' ') ++pos;
    if (pos == s.size() || (s[pos] != '+' && s[pos] != '-' && s[pos] != 'Z')) return true;
    if (s[pos] == 'Z') return pos + 1 == s.size() || s[pos + 1] == ' ';
    const int sign = s[pos++] == '+' ? 1 : -1;
    if (pos + 1 >= s.size() || !decimal(s[pos]) || !decimal(s[pos + 1])) return false;
    const int hours = (s[pos] - '0') * 10 + s[pos + 1] - '0';
    pos += 2;
    if (pos < s.size() && s[pos] == ':') ++pos;
    if (pos + 1 >= s.size() || !decimal(s[pos]) || !decimal(s[pos + 1])) return false;
    const int minutes = (s[pos] - '0') * 10 + s[pos + 1] - '0';
    pos += 2;
    if (hours > 23 || minutes > 59 || (pos < s.size() && s[pos] != ' ')) return false;
    t -= sign * (hours * 3600 + minutes * 60);
    return true;
}
static bool makeTime(int y, int mon, int d, int h, int mi, int sec, const string& s, size_t pos, long long& t) {
    if (!validTime(y, mon, d, h, mi, sec)) return false;
    t = toSeconds(y, mon, d, h, mi, sec);
    return adjustZone(s, pos, t);
}
static bool parseTime(const string& s, long long& t, int syslogYear = 2000) {
    int y, d, h, mi, sec, mon, n = 0;
    char m[4] = {};
    if (std::sscanf(s.c_str(), "%4d-%2d-%2d%*1[T ]%2d:%2d:%2d%n", &y, &mon, &d, &h, &mi, &sec, &n) == 6)
        return makeTime(y, mon, d, h, mi, sec, s, n, t);
    if (std::sscanf(s.c_str(), "%2d/%3s/%4d:%2d:%2d:%2d%n", &d, m, &y, &h, &mi, &sec, &n) == 6 && (mon = monthNum(m)))
        return makeTime(y, mon, d, h, mi, sec, s, n, t);
    if (std::sscanf(s.c_str(), "%3s %2d %2d:%2d:%2d", m, &d, &h, &mi, &sec) == 5 && (mon = monthNum(m)))
        return makeTime(syslogYear, mon, d, h, mi, sec, "", 0, t);
    return false;
}

static int peak(vector<long long>& v, int window) {
    std::sort(v.begin(), v.end());
    size_t left = 0, best = 0;
    for (size_t right = 0; right < v.size(); ++right) {
        while (v[right] - v[left] > window) ++left;
        best = std::max(best, right - left + 1);
    }
    return static_cast<int>(best);
}

using Hosts = std::unordered_map<string, Host>;

static bool parseSsh(const string& line, Hosts& hosts, const Config& cfg, Totals& total) {
    const size_t tag = line.find(" sshd");
    if (tag == string::npos) return false;
    const size_t start = line.find(": ", tag);
    if (start == string::npos) return false;
    string msg = line.substr(start + 2);

    int repeat = 1;
    if (msg.rfind("message repeated ", 0) == 0) {
        const auto end = msg.find(" times:", 17);
        if (end == string::npos) return false;
        const string count = msg.substr(17, end - 17);
        if (count.empty() || count.find_first_not_of("0123456789") != string::npos) return false;
        if (count.size() > 5) { total.limitExceeded = true; return true; }
        repeat = std::stoi(count);
        if (repeat < 1 || repeat > 10000) { total.limitExceeded = true; return true; }
        const auto open = msg.find("[ ", end + 7);
        if (open == string::npos) return false;
        msg = msg.substr(open + 2);
    }
    const bool fail = msg.rfind("Failed ", 0) == 0;
    const bool ok = msg.rfind("Accepted ", 0) == 0;
    if (!fail && !ok) return true;

    const size_t userPos = msg.find(" for "), fromPos = msg.rfind(" from ");
    long long t;
    if (userPos == string::npos || fromPos == string::npos || fromPos < userPos + 5 || !parseTime(line, t, cfg.syslogYear)) return false;
    string user = msg.substr(userPos + 5, fromPos - userPos - 5);
    if (user.rfind("invalid user ", 0) == 0) user.erase(0, 13);
    const string ip = msg.substr(fromPos + 6, msg.find(' ', fromPos + 6) - fromPos - 6);
    if (ip.empty() || cfg.ignore.count(ip)) return true;

    if (fail && static_cast<size_t>(repeat) > static_cast<size_t>(MAX_INPUT_LINES) - total.expanded) { total.limitExceeded = true; return true; }
    if (fail) total.expanded += static_cast<size_t>(repeat);    
    Host& h = hosts[ip];
    if (ok) h.logins.push_back({t, user});
    else {
        h.fails.insert(h.fails.end(), repeat, t);
        h.failsByUser[user].insert(h.failsByUser[user].end(), repeat, t);
        h.users.insert(user);
    }
    return true;
}

static bool quoted(const string& s, size_t& pos, string& out) {
    pos = s.find('"', pos);
    if (pos == string::npos) return false;
    out.clear();
    for (++pos; pos < s.size() && s[pos] != '"'; ++pos) {
        if (s[pos] == '\\' && pos + 1 < s.size()) out += s[pos++];
        out += s[pos];
    }
    if (pos >= s.size()) return false;
    ++pos;
    return true;
}

static bool parseWeb(const string& line, Hosts& hosts, const Config& cfg) {
    const size_t open = line.find(" ["), close = line.find("] \"");
    long long t;
    if (open == string::npos || close == string::npos || close < open) return false;
    if (!parseTime(line.substr(open + 2, close - open - 2), t)) return false;

    size_t pos = close;
    string request, referer, agent;
    int status = 0;
    if (!quoted(line, pos, request) || std::sscanf(line.c_str() + pos, " %d", &status) != 1) return false;
    if (quoted(line, pos, referer)) quoted(line, pos, agent);

    const string ip = line.substr(0, line.find(' '));
    if (ip.empty() || cfg.ignore.count(ip)) return true;
    Host& h = hosts[ip];
    ++h.requests;
    if (status == 404) h.notFound.push_back(t);

    const string url = normalize(request);
    bool hit = false;
    for (const auto& sig : URL_SIGNATURES)
        for (const auto& needle : sig.needles)
            if (has(url, needle)) { ++h.attacks[sig.category]; hit = true; break; }

    const string headers = normalize(referer + " " + agent);
    if (has(headers, "${jndi:")) { ++h.attacks["Command execution"]; hit = true; }
    if (hit && status >= 200 && status < 300) ++h.attackOk;
    for (const auto& scanner : SCANNERS)
        if (has(headers, scanner)) { ++h.attacks["Scanner " + scanner]; break; }

    if (hit && h.samples.size() < 3) h.samples.push_back("[" + std::to_string(status) + "] " + request);
    return true;
}

static bool readLine(std::istream& in, string& line, vector<char>& b) {
    in.getline(b.data(), static_cast<std::streamsize>(b.size()));
    if (in.bad()) return false;
    if (in.fail() && !in.eof()) { in.setstate(std::ios::badbit); return false; }
    const auto n = in.gcount();
    if (n == 0) return false;
    line.assign(b.data(), static_cast<size_t>(n));
    if (!in.eof()) line.pop_back();
    if (line.size() > 1024 * 1024) { in.setstate(std::ios::badbit); return false; }
    return true;
}
static void scan(std::istream& in, Hosts& hosts, const Config& cfg, Totals& total) {
    string line; vector<char> buffer(1024 * 1024 + 2);
    while (readLine(in, line, buffer)) {
        if (line.size() + 1 > MAX_INPUT_BYTES - total.inputBytes) { in.setstate(std::ios::badbit); return; }
        total.inputBytes += line.size() + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        if (total.lines >= MAX_INPUT_LINES) { in.setstate(std::ios::badbit); return; }
        ++total.lines;
        if (parseWeb(line, hosts, cfg)) ++total.web;
        else if (parseSsh(line, hosts, cfg, total)) ++total.ssh;
        else ++total.skipped;
        if (total.limitExceeded) { in.setstate(std::ios::badbit); return; }
    }
}

static vector<Finding> analyze(Hosts& hosts, const Config& cfg) {
    vector<Finding> out;
    for (auto& [ip, h] : hosts) {
        const int burst = peak(h.fails, cfg.window);
        if (burst >= cfg.threshold) {
            string names;
            int shown = 0;
            for (const auto& u : h.users) {
                if (shown++ == 5) { names += ", ..."; break; }
                names += (names.empty() ? "" : ", ") + clean(u, 24);
            }
            out.push_back({2, ip, "SSH brute force", "failures: " + std::to_string(h.fails.size()) + ", peak per window: " + std::to_string(burst) + ", users: " + names});
        }
        for (auto& entry : h.failsByUser) std::sort(entry.second.begin(), entry.second.end());
        for (const auto& login : h.logins) {
            const auto it = h.failsByUser.find(login.user);
            if (it == h.failsByUser.end()) continue;
            const auto& failures = it->second;
            const auto lo = std::lower_bound(failures.begin(), failures.end(), login.t - cfg.window);
            const auto hi = std::lower_bound(failures.begin(), failures.end(), login.t);
            if (hi - lo >= cfg.threshold) {
                out.push_back({3, ip, "Login after brute force", "user " + clean(login.user, 32) + ", failures before login: " + std::to_string(hi - lo) + ". Review required: correlation does not prove compromise"});
                break;
            }
        }
        if (!h.attacks.empty()) {
            string list;
            for (const auto& [name, count] : h.attacks) list += (list.empty() ? "" : ", ") + name + " x" + std::to_string(count);
            if (h.attackOk) list += ". 2xx responses: " + std::to_string(h.attackOk) + ", review manually";
            for (const auto& s : h.samples) list += "\n      " + clean(s);
            out.push_back({2, ip, "Web attack indicators", list});
        }
        const int burst404 = peak(h.notFound, cfg.window);
        if (burst404 >= cfg.max404)
            out.push_back({1, ip, "Path enumeration", "404s per window: " + std::to_string(burst404) + ", total requests: " + std::to_string(h.requests)});
    }
    std::sort(out.begin(), out.end(), [](const Finding& a, const Finding& b) {
        if (a.level != b.level) return a.level > b.level;
        return a.ip != b.ip ? a.ip < b.ip : a.title < b.title;
    });
    return out;
}

static string jsonEscape(const string& s) {
    string out;
    for (char c : s) {
        if (c == '"' || c == '\\') { out += '\\'; out += c; }
        else if (static_cast<unsigned char>(c) < 0x20) { const char* hex = "0123456789abcdef"; out += "\\u00"; out += hex[static_cast<unsigned char>(c) >> 4]; out += hex[static_cast<unsigned char>(c) & 15]; }
        else out += c;
    }
    return out;
}

static const char* LEVELS[] = {"", "MEDIUM", "HIGH", "CRITICAL"};

static bool writeJson(const string& path, const vector<Finding>& findings, const Totals& total) {
    std::ofstream f(path, std::ios::binary);
    f << "{\n  \"lines\": " << total.lines << ",\n  \"findings\": [";
    for (size_t i = 0; i < findings.size(); ++i) {
        const Finding& x = findings[i];
        f << (i ? "," : "") << "\n    {\"level\": \"" << LEVELS[x.level] << "\", \"ip\": \"" << jsonEscape(clean(x.ip, 64))
          << "\", \"title\": \"" << jsonEscape(x.title) << "\", \"detail\": \"" << jsonEscape(x.detail) << "\"}";
    }
    f << "\n  ]\n}\n";
    f.flush();
    return f.good();
}

static void report(const vector<Finding>& findings, const Totals& total, size_t hostCount) {
    static const char* COLORS[] = {"", "\x1b[33m", "\x1b[31m", "\x1b[1;97;41m"};
bool color = false;
#ifdef _WIN32
DWORD mode = 0;
color = !std::getenv("NO_COLOR") && GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode) && (mode & 0x0004);
#else
const char* term = std::getenv("TERM");
color = !std::getenv("NO_COLOR") && term && string(term) != "dumb" && isatty(STDOUT_FILENO);
#endif
    std::cout << "\nLOGSCAN | Report\n" << "Lines: " << total.lines << " | web: " << total.web << " | sshd: " << total.ssh << " | unrecognized: " << total.skipped << "\n" << "Hosts: " << hostCount << " | findings: " << findings.size() << "\n\n";
    if (total.web + total.ssh == 0) std::cout << "No lines recognized. Check the input format.\n";
    else if (findings.empty()) std::cout << "No suspicious indicators found.\n";
    else {
        std::cout << "INDICATORS | Review required\n\n";
        for (size_t i = 0; i < findings.size(); ++i) {
            const auto& f = findings[i];
            std::cout << (i + 1) << ". " << (color ? COLORS[f.level] : "") << "[" << LEVELS[f.level] << "]"
        << (color ? "\x1b[0m" : "") << " " << f.title << "\n"
    << "   Address: " << clean(f.ip, 64) << "\n   " << f.detail << "\n\n";
        }
    }
}
static string demoLog() {
    std::ostringstream o;
    const char* names[] = {"root", "admin", "test", "oracle", "ubuntu", "git", "root", "root"};
    for (int i = 0; i < 8; ++i)
        o << "Dec 25 03:14:0" << i << " srv sshd[911]: Failed password for " << (i % 2 ? "invalid user " : "") << names[i]
          << " from 203.0.113.66 port " << 40000 + i << " ssh2\n";
    o << "Dec 25 03:14:30 srv sshd[915]: Accepted password for root from 203.0.113.66 port 40100 ssh2\n"
         "Dec 25 09:00:00 srv sshd[950]: Failed password for sanya from 192.0.2.10 port 51000 ssh2\n"
         "Dec 25 09:00:09 srv sshd[950]: Accepted password for sanya from 192.0.2.10 port 51000 ssh2\n";
    const string t = " - - [25/Dec/2026:04:00:00 +0500] \"GET ";
    o << "198.51.100.7" << t << "/item?id=1%27%20UNION/**/SELECT%20password%20FROM%20users HTTP/1.1\" 500 312 \"-\" \"sqlmap/1.8\"\n"
      << "198.51.100.7" << t << "/dl?f=%252e%252e%252f%252e%252e%252fetc%252fpasswd HTTP/1.1\" 403 153 \"-\" \"sqlmap/1.8\"\n"
      << "198.51.100.23" << t << "/.env HTTP/1.1\" 200 812 \"-\" \"curl/8.5\"\n"
      << "192.0.2.10" << t << "/catalog?q=select+a+gift HTTP/1.1\" 200 5120 \"-\" \"Mozilla/5.0\"\n";
    for (int i = 0; i < 25; ++i)
        o << "198.51.100.99" << t << "/dir" << i << " HTTP/1.1\" 404 153 \"-\" \"Mozilla/5.0\"\n";
    return o.str();
}

static int usage(int code) {
    (code ? std::cerr : std::cout) <<
        "logscan [options] FILE...  (- reads stdin)\n  --demo          run built-in example\n  --threshold N   failed logins for alert (5)\n  --window N      window in seconds (300)\n  --max404 N      404s for alert (20)\n  --ignore IP     exclude address; repeatable\n  --json FILE     save JSON report\nExit code: 0 clean, 1 findings, 2 error\n";
    (code ? std::cerr : std::cout) << "  --syslog-year N  year for yearless syslog (default 2000; no rollover)\n";
    return code;
}

int main(int argc, char** argv) {
#ifdef _WIN32
    struct ConsoleRestore {
        HANDLE con = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        UINT cp = GetConsoleOutputCP();
        bool hasMode = GetConsoleMode(con, &mode) != 0;
        ConsoleRestore() {
            if (cp) SetConsoleOutputCP(CP_UTF8);
            if (hasMode) SetConsoleMode(con, mode | 0x0004);
        }
        ~ConsoleRestore() {
            std::cout.flush();
            std::cerr.flush();
            if (hasMode) SetConsoleMode(con, mode);
            if (cp) SetConsoleOutputCP(cp);
        }
    } console;
    #endif
    std::ios::sync_with_stdio(false);

    Config cfg;
    bool demo = false;
    for (int i = 1; i < argc; ++i) {
        const string a = argv[i];
        if (a == "-h" || a == "--help") return usage(0);
        if (a == "--demo") { demo = true; continue; }
        if (a.rfind("--", 0) != 0) { cfg.files.push_back(a); continue; }
        if (i + 1 >= argc) return usage(2);
        const string v = argv[++i];
        if (a == "--ignore") cfg.ignore.insert(v);
        else if (a == "--json") cfg.json = v;
        else if (a == "--syslog-year") {
            const long n = std::strtol(v.c_str(), nullptr, 10);
            if (v.empty() || v.find_first_not_of("0123456789") != string::npos || n < 1 || n > 9999) { std::cerr << "Invalid syslog year (1-9999)\n"; return 2; }
            cfg.syslogYear = static_cast<int>(n);
        }
        else if (a == "--threshold" || a == "--window" || a == "--max404") {
            const long n = std::strtol(v.c_str(), nullptr, 10);
            if (v.empty() || v.find_first_not_of("0123456789") != string::npos || n < 1 || n > 1000000) { std::cerr << a << ": expected a number from 1 to 1000000\n"; return 2; }
            (a == "--threshold" ? cfg.threshold : a == "--window" ? cfg.window : cfg.max404) = static_cast<int>(n);
        } else return usage(2);
    }
    if (!demo && cfg.files.empty()) return usage(2);

    Hosts hosts;
    Totals total;
    if (!cfg.json.empty()) {
        std::error_code ec;
        const bool outputExists = std::filesystem::exists(cfg.json, ec);
        if (ec) { std::cerr << "Cannot check JSON path: " << cfg.json << "\n"; return 2; }
        if (outputExists) for (const auto& path : cfg.files) {
            if (path == "-") continue;
            const bool same = std::filesystem::equivalent(path, cfg.json, ec);
            if (ec) { std::cerr << "Cannot compare paths: " << path << "\n"; return 2; }
            if (same) { std::cerr << "JSON output is the input file: " << path << "\n"; return 2; }
        }
    }
    if (demo) { std::istringstream in(demoLog()); scan(in, hosts, cfg, total); }
    for (const auto& path : cfg.files) {
        if (path == "-") { scan(std::cin, hosts, cfg, total); if (std::cin.bad()) { std::cerr << "Read error or input limit exceeded (1 MiB/line, 64 MiB or 200000 nonempty lines total, 200000 expanded failures total, 10000 repeats/record) in stdin\n"; return 2; } continue; }
        std::ifstream in(path, std::ios::binary);
        if (!in) { std::cerr << "Cannot open: " << path << "\n"; return 2; }
        scan(in, hosts, cfg, total);
        if (in.bad()) { std::cerr << "Read error or input limit exceeded (1 MiB/line, 64 MiB or 200000 nonempty lines total, 200000 expanded failures total, 10000 repeats/record) in: " << path << "\n"; return 2; }
    }

    const auto findings = analyze(hosts, cfg);
    report(findings, total, hosts.size());
    if (!cfg.json.empty() && !writeJson(cfg.json, findings, total)) {
        std::cerr << "Cannot write: " << cfg.json << "\n";
        return 2;
    }
    return findings.empty() ? 0 : 1;
}