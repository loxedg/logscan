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

bool unionQuery(string_view sql, bool comments) {
    if (anyToken(sql, {"union select", "union all select"})) {
        if (anyToken(sql, {"from", "null"}) || contains(sql, {"--", ","})) return true;
        for (const string_view phrase : {"union select ", "union all select "}) {
            for (size_t pos = 0; (pos = sql.find(phrase, pos)) != string_view::npos; ++pos) {
                if (pos && word(sql[pos - 1])) continue;
                const auto tail = sql.substr(pos + phrase.size());
                if (!tail.empty() && string_view("*@0123456789'\"").find(tail.front()) != string_view::npos)
                    return true;
            }
        }
    }
    if (!comments) return false;
    // Block comments can separate tokens or split a single keyword into pieces.
    for (size_t start = 0; (start = sql.find('u', start)) != string_view::npos; ++start) {
        if (start && word(sql[start - 1])) continue;
        for (const string_view phrase : {"unionselect", "unionallselect"}) {
            size_t i = start;
            size_t j = 0;
            while (i < sql.size() && j < phrase.size()) {
                if (sql[i] == ' ') { ++i; continue; }
                if (sql[i++] != phrase[j]) break;
                ++j;
            }
            if (j == phrase.size() && (i == sql.size() || !word(sql[i]))) return true;
        }
    }
    return false;
}

bool quotedComparison(string_view sql) {
    for (size_t i = 0; (i = sql.find_first_of("'\"", i)) != string_view::npos; ++i) {
        const char quote = sql[i];
        auto rest = sql.substr(i + 1, 80);
        if (rest.substr(0, 5) == " and ") rest.remove_prefix(5);
        else if (rest.substr(0, 4) == " or ") rest.remove_prefix(4);
        else continue;
        if (rest.empty() || rest.front() != quote) continue;
        rest.remove_prefix(1);
        const auto end = rest.find(quote);
        if (!end || end == string_view::npos) continue;
        const auto lhs = rest.substr(0, end);
        rest.remove_prefix(end + 1);
        skipSpaces(rest);
        if (rest.empty() || rest.front() != '=') continue;
        rest.remove_prefix(1);
        skipSpaces(rest);
        if (!rest.empty() && rest.front() == quote && rest.substr(1, lhs.size()) == lhs &&
            (rest.size() == lhs.size() + 1 || !word(rest[lhs.size() + 1]))) return true;
    }
    return false;
}

bool shellCommand(string_view url) {
    for (size_t i = 0; (i = url.find_first_of(";|&", i)) != string_view::npos; ++i) {
        if (url[i] == '&' && (i == 0 || url[i - 1] != '&')) continue;
        auto rest = url.substr(i + 1);
        skipSpaces(rest);
        const auto end = rest.find_first_of(" \t\r\n;&|");
        const auto cmd = rest.substr(0, end);
        if (cmd == "id" || cmd == "whoami") return true;
        if (end != string_view::npos && (cmd == "cat" || cmd == "wget" || cmd == "curl" ||
                                          cmd == "powershell")) return true;
    }
    return false;
}

bool arithmeticTemplate(string_view url) {
    for (size_t pos = 0; (pos = url.find("{{", pos)) != string_view::npos; ++pos) {
        auto rest = url.substr(pos + 2);
        const auto operand = [&]() {
            skipSpaces(rest);
            const auto end = rest.find_first_not_of("0123456789");
            if (!end || end == string_view::npos) return false;
            rest.remove_prefix(end);
            skipSpaces(rest);
            return true;
        };
        if (operand() && !rest.empty() && rest.front() == '*') {
            rest.remove_prefix(1);
            if (operand() && rest.substr(0, 2) == "}}") return true;
        }
    }
    return false;
}

bool traversal(string_view target, string_view raw) {
    if (anyToken(target, {"/etc/passwd", "/etc/shadow", "/win.ini", "\\win.ini", "/proc/self",
                          "php://filter"})) return true;
    const auto query = target.find('?');
    const auto firstSegment = target.find('/', 1);
    const bool encoded = contains(raw.substr(0, raw.find('?')), {"%2e", "%2E", "%2f", "%2F", "%25"});
    for (size_t p = 0; (p = target.find("..", p)) != string_view::npos; ++p) {
        if ((p == 0 || string_view("/\\=:?&").find(target[p - 1]) != string_view::npos) &&
            (p + 2 == target.size() || target[p + 2] == '/' || target[p + 2] == '\\')) {
            // Keep traversal across the first route component, including a single alias escape.
            if (p <= 1 || p - 1 == firstSegment || p > query || encoded ||
                target[p - 1] == '\\' || target.substr(p, 5) == "../.." ||
                target.substr(p, 5) == "..\\.." || target.substr(p, 3) == "..\\") return true;
        }
    }
    return false;
}

bool directoryFilter(string_view url) {
    for (size_t pos = 0; (pos = url.find(")(", pos)) != string_view::npos; ++pos) {
        auto next = url.substr(pos + 2, 96);
        if (next.substr(0, 2) == "&(" || next.substr(0, 2) == "|(") next.remove_prefix(2);
        const auto close = next.find(')');
        if (close == string_view::npos) continue;
        const auto filter = next.substr(0, close);
        const auto eq = filter.find('=');
        if (!eq || eq == string_view::npos || eq > 40) continue;
        const auto key = filter.substr(0, eq);
        if (key.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_.") != string_view::npos) continue;
        const auto before = url.substr(pos > 96 ? pos - 96 : 0, std::min(pos, size_t{96}));
        const auto open = before.find_last_of('(');
        if (filter.find('*') != string_view::npos || (pos && url[pos - 1] == '*') ||
            (open != string_view::npos && before.find('=', open) != string_view::npos)) return true;
    }
    return false;
}

bool xpath(string_view url) {
    const bool axis = contains(url, {"child::", "descendant::", "ancestor::", "parent::"});
    const bool predicate = url.find('[') != string_view::npos && url.find(']') != string_view::npos;
    const bool function = contains(url, {"position()", "node()", "text()", "local-name()", "last()"});
    return (axis && (function || predicate)) ||
           (predicate && function && contains(url, {" or ", " and ", "//"}));
}

bool serverInclude(string_view url) {
    for (size_t pos = 0; (pos = url.find("<!--", pos)) != string_view::npos; ++pos) {
        auto directive = url.substr(pos + 4);
        skipSpaces(directive);
        if (directive.empty() || directive.front() != '#') continue;
        directive.remove_prefix(1);
        skipSpaces(directive);
        const auto name = directive.substr(0, directive.find_first_not_of("abcdefghijklmnopqrstuvwxyz"));
        if (name == "exec" || name == "include") return true;
    }
    return false;
}

bool backupFile(string_view path) {
    const auto name = path.substr(path.find_last_of('/') + 1);
    const auto dot = name.find_last_of('.');
    if (dot == string_view::npos || dot == 0) return false;
    const auto ext = name.substr(dot);
    return ext == ".bak" || ext == ".old" || ext == ".inc" || ext == ".orig" || ext == ".swp";
}

bool secret(string_view path) {
    for (size_t start = 0; start < path.size();) {
        const auto end = path.find_first_of("/\\", start);
        const auto part = path.substr(start, end - start);
        if (part == ".env" || part.substr(0, 5) == ".env." || part == ".git" || part == ".ssh" ||
            part == ".aws" || part == ".htpasswd" || part == "id_rsa" || part == "id_ed25519" ||
            part == "wp-config" || part.substr(0, 10) == "wp-config." || part == "phpmyadmin" ||
            part == "backup.sql" || part == "dump.sql") return true;
        if (end == string_view::npos) break;
        start = end + 1;
    }
    return token(path, "/actuator/env");
}

bool xss(string_view url) {
    if (anyToken(url, {"<script", "javascript:", "<svg", "<iframe"})) return true;
    if (url.find('&') != string_view::npos) {
        for (const string_view open : {"&lt;", "&#60;", "&#x3c;"}) {
            for (size_t i = 0; (i = url.find(open, i)) != string_view::npos; ++i) {
                const auto tag = url.substr(i + open.size());
                for (const string_view name : {"script", "svg", "iframe"})
                    if (tag.substr(0, name.size()) == name &&
                        (tag.size() == name.size() || !word(tag[name.size()]))) return true;
            }
        }
    }
    if (!contains(url, {"<", "\"", "'"})) return false;
    return anyToken(url, {"onerror=", "onload=", "onfocus=", "onmouseover=",
                          "onerror =", "onload =", "onfocus =", "onmouseover ="});
}

void inspect(WebHost& host, Time time, int status, string_view method, string_view target,
             string_view referer, string_view agent) {
    const auto url = normalize(target, true);
    auto path = string_view(url).substr(0, url.find_first_of("?#"));
    if (path.substr(0, 7) == "http://" || path.substr(0, 8) == "https://") {
        const auto slash = path.find('/', path.find(':') + 3);
        path = slash == string_view::npos ? string_view{} : path.substr(slash);
    }
    const auto sql = sqlText(url);
    const auto ua = normalize(agent);
    bool matched = false;
    const auto add = [&](const string& category) {
        ++host.indicators[category];
        matched = true;
    };
    if (unionQuery(sql, url.find("/*") != string::npos) || quotedComparison(sql) ||
        contains(sql, {";drop table ", "; drop table "}) ||
        anyToken(sql, {"information_schema", "or 1=1",
                       "or 1 = 1", "sleep(", "benchmark(", "waitfor delay", "xp_cmdshell"}))
        add("SQL injection");
    if (xss(url)) add("XSS");
    if (traversal(url, target)) add("Directory traversal");
    constexpr string_view lookup = "${jndi:";
    if (anyToken(url, {"/bin/sh", "/bin/bash", "cmd.exe", "powershell.exe", "php://input", "allow_url_include"}) ||
        contains(url, {"=powershell -", lookup, "$(id)", "`id`"}) || shellCommand(url) ||
        contains(ua, {lookup}) || contains(normalize(referer), {lookup}))
        add("Command execution");
    if (secret(path)) add("Secret probing");
    if (backupFile(path)) add("Backup or include file");
    if (serverInclude(url)) add("Server-side include");
    if (directoryFilter(url)) add("LDAP filter");
    if (xpath(url)) add("XPath expression");
    if (url.find('\0') != string::npos) add("Encoded null byte");
    if (arithmeticTemplate(url)) add("Template expression");
    auto endpoint = path;
    while (!endpoint.empty() && endpoint.back() == '/') endpoint.remove_suffix(1);
    const auto base = endpoint.substr(endpoint.find_last_of('/') + 1);
    const auto ext = base.find_last_of('.');
    if (ext != string_view::npos && contains(path, {"/uploads/", "/upload/"}) &&
        (base.substr(ext) == ".php" || base.substr(ext) == ".jsp" || base.substr(ext) == ".aspx" ||
         base.substr(ext) == ".phtml")) add("Executable upload path");
    if (method == "POST" &&
        (base == "login" || base == "signin" || base == "login.php" || base == "wp-login.php")) {
        host.loginPosts.push_back(time);
        if (status == 401) host.deniedLogins.push_back(time);
    }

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
    inspect(h, time, status, method, target, referer, agent);
    return true;
}

} // namespace logscan
