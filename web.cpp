#include "logscan.hpp"

#include <algorithm>
#include <initializer_list>

namespace logscan {
namespace {

void skipSpaces(string_view& s) {
    while (!s.empty() && s.front() == ' ') s.remove_prefix(1);
}

string_view field(string_view& s) {
    const auto token = s.substr(0, s.find(' '));
    s.remove_prefix(token.size());
    skipSpaces(s);
    return token;
}

bool quoted(string_view& s, string_view& out) {
    if (s.empty() || s.front() != '"') return false;
    for (size_t i = 1; i < s.size(); ++i) {
        if (s[i] == '\\') ++i;
        else if (s[i] == '"') {
            out = s.substr(1, i - 1);
            s.remove_prefix(i + 1);
            if (!s.empty() && s.front() != ' ') return false;
            skipSpaces(s);
            return true;
        }
    }
    return false;
}

int hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

string decoded(string_view text, bool form) {
    string out;
    out.reserve(text.size());
    bool query = false;
    for (size_t i = 0; i < text.size(); ++i) {
        char c = text[i];
        if (c == '?') query = form;
        if (c == '+' && query) c = ' ';
        else if (c == '%' && i + 2 < text.size()) {
            const int a = hex(text[i + 1]), b = hex(text[i + 2]);
            if (a >= 0 && b >= 0) {
                c = static_cast<char>(16 * a + b);
                i += 2;
            }
        }
        out += c;
    }
    return out;
}

string normalize(string_view raw, bool form = false) {
    string s = decoded(raw, form);
    if (s.find('%') != string::npos) s = decoded(s, false);
    return lower(s);
}

string sqlText(string_view s) {
    string out;
    out.reserve(s.size());
    bool comments = true;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (comments && c == '/' && s.substr(i, 2) == "/*") {
            const auto end = s.find("*/", i + 2);
            if (end == string_view::npos) comments = false; // No later opener can have a terminator either.
            else {
                i = end + 1;
                c = ' ';
            }
        }
        if (c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v') c = ' ';
        if (c != ' ' || out.empty() || out.back() != ' ') out += c;
    }
    return out;
}

bool word(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

bool token(string_view text, string_view needle) {
    size_t pos = 0;
    while ((pos = text.find(needle, pos)) != string_view::npos) {
        const size_t end = pos + needle.size();
        if ((!word(needle.front()) || !pos || !word(text[pos - 1])) &&
            (!word(needle.back()) || end == text.size() || !word(text[end]))) return true;
        pos = end;
    }
    return false;
}

bool anyToken(string_view text, std::initializer_list<string_view> values) {
    for (auto value : values)
        if (token(text, value)) return true;
    return false;
}

bool contains(string_view text, std::initializer_list<string_view> values) {
    for (auto value : values)
        if (text.find(value) != string_view::npos) return true;
    return false;
}

bool traversal(string_view target) {
    if (anyToken(target, {"/etc/passwd", "/etc/shadow", "/win.ini", "\\win.ini", "/proc/self"})) return true;
    for (size_t p = 0; (p = target.find("..", p)) != string_view::npos; ++p) {
        if ((p == 0 || string_view("/\\=:?&").find(target[p - 1]) != string_view::npos) &&
            (p + 2 == target.size() || target[p + 2] == '/' || target[p + 2] == '\\')) return true;
    }
    return false;
}

bool secret(string_view path) {
    for (size_t start = 0; start < path.size();) {
        const auto end = path.find_first_of("/\\", start);
        const auto part = path.substr(start, end - start);
        if (part == ".env" || part.substr(0, 5) == ".env." || part == ".git" || part == ".ssh" ||
            part == ".aws" || part == ".htpasswd" || part == "id_rsa" || part == "id_ed25519" ||
            part == "wp-config" || part.substr(0, 10) == "wp-config." || part == "phpmyadmin" ||
            part == "server-status" || part == "backup.sql" || part == "dump.sql") return true;
        if (end == string_view::npos) break;
        start = end + 1;
    }
    return token(path, "/actuator/env");
}

bool xss(string_view url) {
    if (anyToken(url, {"<script", "javascript:", "<svg", "<iframe"})) return true;
    if (!contains(url, {"<", "\"", "'"})) return false;
    return anyToken(url, {"onerror=", "onload=", "onfocus=", "onmouseover=",
                          "onerror =", "onload =", "onfocus =", "onmouseover ="});
}

void inspect(WebHost& host, int status, string_view method, string_view target,
             string_view referer, string_view agent) {
    const auto url = normalize(target, true);
    const auto path = string_view(url).substr(0, url.find_first_of("?#"));
    const auto sql = sqlText(url);
    const auto ua = normalize(agent);
    bool matched = false;
    const auto add = [&](const string& category) {
        ++host.indicators[category];
        matched = true;
    };
    if (anyToken(sql, {"union select", "union all select", "information_schema", "' or '1'='1", "or 1=1",
                       "or 1 = 1", "sleep(", "benchmark(", "waitfor delay", "xp_cmdshell"}))
        add("SQL injection");
    if (xss(url)) add("XSS");
    if (traversal(url)) add("Directory traversal");
    constexpr string_view lookup = "${jndi:";
    if (anyToken(url, {"/bin/sh", "/bin/bash", "cmd.exe", "powershell.exe", "php://input", "allow_url_include"}) ||
        contains(url, {"=powershell -", lookup, ";wget ", ";curl ", ";cat ", "|cat ", "$(id)", "`id`",
                       ";powershell ", "|powershell "}) ||
        contains(ua, {lookup}) || contains(normalize(referer), {lookup}))
        add("Command execution");
    if (secret(path)) add("Secret probing");

    constexpr string_view scanners[] = {"sqlmap", "nikto", "nuclei", "nmap", "masscan", "zgrab", "gobuster",
                                        "dirbuster", "wpscan", "ffuf", "acunetix", "feroxbuster"};
    for (const auto name : scanners) {
        if (token(ua, name)) {
            add("Scanner " + string(name));
            break;
        }
    }
    if (!matched) return;
    if (status >= 200 && status < 300) ++host.matched2xx;
    if (host.samples.size() < 3) {
        const auto end = target.find_first_of("?#");
        const string sample = target.substr(0, 1) == "/" ? clean(target.substr(0, end), 64) : "[target omitted]";
        host.samples.push_back("[" + std::to_string(status) + "] " + clean(method, 16) + " " +
                               sample + (end == string_view::npos ? "" : "?..."));
    }
}

} // namespace

bool Analyzer::parseWeb(string_view line) {
    const auto client = field(line);
    if (field(line).empty() || field(line).empty() || line.empty() || line.front() != '[') return false;
    const auto close = line.find("] ");
    Time time;
    if (close == string_view::npos || close < 2 || line[1] < '0' || line[1] > '9' ||
        !parseTime(line.substr(1, close - 1), time)) return false;
    line.remove_prefix(close + 2);
    skipSpaces(line);

    string_view request, referer, agent;
    if (!quoted(line, request) || request.empty()) return false;
    const auto code = field(line);
    int status;
    if (code.size() != 3 || !number(code, status) || status < 100 || status > 599) return false;
    if (!line.empty() && line.front() != '"') {
        const auto bytes = field(line);
        if (bytes != "-" && bytes.find_first_not_of("0123456789") != string_view::npos) return false;
    }
    if (!line.empty() && (!quoted(line, referer) || !quoted(line, agent))) return false;

    const auto method = field(request);
    const auto target = field(request);
    if (method.empty() || (target.empty() && method != "-")) return false;
    const string ip = address(client, true);
    if (ip.empty()) return false;
    if (cfg.ignore.count(ip)) return true;
    WebHost& h = web[ip];
    ++h.requests;
    if (status == 404) h.notFound.push_back(time);
    inspect(h, status, method, target, referer, agent);
    return true;
}

} // namespace logscan
