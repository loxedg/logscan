#include "logscan.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <stdexcept>
#include <tuple>
#ifdef _WIN32
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace logscan {

string clean(string_view text, size_t limit) {
    string out;
    for (unsigned char c : text.substr(0, limit)) out += c < 32 || c > 126 ? '?' : static_cast<char>(c);
    if (text.size() > limit) out += "...";
    return out;
}

string lower(string_view text) {
    string result(text);
    for (char& c : result)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    return result;
}

bool number(string_view text, int& value) {
    if (text.empty() || text.front() < '0' || text.front() > '9') return false;
    const auto end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

string address(string_view text, bool allowHostname) {
    if (text.empty() || text.size() > 254 || text.find('\0') != string_view::npos) return {};
    const int family = text.find(':') == string_view::npos ? AF_INET : AF_INET6;
    in6_addr bytes{};
    char result[INET6_ADDRSTRLEN]{};
    if (inet_pton(family, string(text).c_str(), &bytes) == 1) {
        if (family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&bytes)) {
            in_addr ipv4{};
            std::memcpy(&ipv4, reinterpret_cast<const unsigned char*>(&bytes) + 12, sizeof(ipv4));
            if (inet_ntop(AF_INET, &ipv4, result, sizeof(result))) return result;
        } else if (inet_ntop(family, &bytes, result, sizeof(result))) return lower(result);
        return {};
    }
    if (!allowHostname || family == AF_INET6 || text.find_first_not_of("0123456789.") == string_view::npos)
        return {};
    if (text.back() == '.') text.remove_suffix(1);
    if (text.empty() || text.size() > 253 || text.back() == '.') return {};
    const string name = lower(text);
    for (size_t pos = 0; pos < name.size();) {
        const auto end = name.find('.', pos);
        const auto label = string_view(name).substr(pos, end - pos);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-' ||
            label.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") != string_view::npos) return {};
        pos += label.size() + 1;
    }
    return name;
}

namespace {

int month(string_view name) {
    constexpr string_view names = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const auto pos = names.find(name);
    return name.size() == 3 && pos != string_view::npos && pos % 3 == 0 ? static_cast<int>(pos / 3) + 1 : 0;
}

struct Stamp {
    int year = 0, mon = 0, day = 0, hour = 0, minute = 0, second = 0, offset = 0;

    bool timestamp(Time& t) const {
        constexpr int days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
        const bool leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        if (year < 1 || year > 9999 || mon < 1 || mon > 12 || day < 1 ||
            day > days[mon - 1] + (mon == 2 && leap) || hour > 23 || minute > 59 || second > 59)
            return false;

        // Counting from March puts the leap day at the end of the 400-year cycle.
        const int y = year - (mon <= 2);
        const int era = y / 400, yoe = y % 400;
        const int doy = (153 * (mon + (mon > 2 ? -3 : 9)) + 2) / 5 + day - 1;
        const Time date = era * 146097LL + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
        t = date * 86400 + hour * 3600 + minute * 60 + second - offset;
        return true;
    }

    bool clock(string_view time) {
        return time.size() == 8 && time[2] == ':' && time[5] == ':' &&
               number(time.substr(0, 2), hour) && number(time.substr(3, 2), minute) &&
               number(time.substr(6), second);
    }

    bool zone(string_view s) {
        if (s.empty()) return true;
        if (s.front() == ' ') s.remove_prefix(1);
        if (s == "Z") return true;
        if (s.size() != 5 && !(s.size() == 6 && s[3] == ':')) return false;
        int h, m;
        if ((s[0] != '+' && s[0] != '-') || !number(s.substr(1, 2), h) ||
            !number(s.substr(s.size() - 2), m) || h > 23 || m > 59) return false;
        offset = (s[0] == '+' ? 1 : -1) * (3600 * h + 60 * m);
        return true;
    }

    bool yearless(string_view s) {
        if ((s.size() != 15 && s.size() != 14) || s[3] != ' ' || s[s.size() - 9] != ' ') return false;
        mon = month(s.substr(0, 3));
        auto d = s.substr(4, s.size() - 13);
        if (d.front() == ' ') d.remove_prefix(1);
        return number(d, day) && clock(s.substr(s.size() - 8));
    }
};

bool dated(string_view s, Time& result) {
    Stamp date;
    if (s.size() >= 19 && s[4] == '-' && s[7] == '-' && (s[10] == 'T' || s[10] == ' ')) {
        if (!number(s.substr(0, 4), date.year) || !number(s.substr(5, 2), date.mon) ||
            !number(s.substr(8, 2), date.day) || !date.clock(s.substr(11, 8))) return false;
        s.remove_prefix(19);
        if (!s.empty() && s.front() == '.') {
            s.remove_prefix(1);
            const auto n = s.find_first_not_of("0123456789");
            if (s.empty() || n == 0) return false;
            s.remove_prefix(std::min(n, s.size()));
        }
    } else if (s.size() >= 20 && s[2] == '/' && s[6] == '/' && s[11] == ':') {
        date.mon = month(s.substr(3, 3));
        if (!number(s.substr(0, 2), date.day) || !number(s.substr(7, 4), date.year) ||
            !date.clock(s.substr(12, 8))) return false;
        s.remove_prefix(20);
    } else return false;
    return date.zone(s) && date.timestamp(result);
}

string_view take(string_view& text) {
    const auto word = text.substr(0, text.find(' '));
    text.remove_prefix(word.size());
    while (!text.empty() && text.front() == ' ') text.remove_prefix(1);
    return word;
}

bool sshTag(string_view word) {
    if (word.empty() || word.back() != ':') return false;
    word.remove_suffix(1);
    const auto bracket = word.find('[');
    if (bracket != string_view::npos) {
        if (word.back() != ']') return false;
        int pid;
        if (!number(word.substr(bracket + 1, word.size() - bracket - 2), pid)) return false;
        word = word.substr(0, bracket);
    }
    return word == "sshd" || word == "sshd-session";
}

bool printable(string_view text) {
    return std::all_of(text.begin(), text.end(), [](unsigned char c) { return c >= 32 && c != 127; });
}

bool summary(string_view& msg, int& repeat) {
    constexpr string_view prefix = "message repeated ";
    if (msg.substr(0, prefix.size()) != prefix) return true;
    msg.remove_prefix(prefix.size());
    const auto count = take(msg);
    if (count.empty() || count.find_first_not_of("0123456789") != string_view::npos) return false;
    if (!number(count, repeat) || repeat < 1 || repeat > maxRepeat)
        throw std::runtime_error("SSH repeat count outside 1..10000");
    if (take(msg) != "times:" || msg.size() < 3 || msg.front() != '[' || msg.back() != ']') return false;
    msg.remove_prefix(1);
    msg.remove_suffix(1);
    while (!msg.empty() && msg.front() == ' ') msg.remove_prefix(1);
    return !msg.empty();
}

bool authFields(string_view msg, bool failed, string& ip, string& user) {
    const auto method = take(msg);
    if (method.empty() || !printable(method) || take(msg) != "for") return false;
    if (msg.substr(0, 13) == "invalid user ") {
        if (!failed) return false;
        msg.remove_prefix(13);
    }
    const auto from = msg.rfind(" from ");
    if (from == string_view::npos || from == 0 || from > 256) return false;
    const auto name = msg.substr(0, from);
    if (!printable(name) || name.find_first_not_of(' ') == string_view::npos) return false;
    msg.remove_prefix(from + 6);
    ip = address(take(msg), false);
    if (ip.empty()) return false;
    if (msg.substr(0, 5) == "port ") {
        msg.remove_prefix(5);
        int port;
        if (!number(take(msg), port) || port < 1 || port > 65535) return false;
    }
    user.assign(name);
    return true;
}

} // namespace

bool parseTime(string_view text, Time& result, int syslogYear) {
    Stamp date;
    date.year = syslogYear;
    return (date.yearless(text) && date.timestamp(result)) || dated(text, result);
}

bool Analyzer::parseSsh(string_view line) {
    if (line.size() < 16) return false;
    const bool yearless = line[3] == ' ';
    auto end = line.find(' ', yearless ? 13 : 11);
    if (end == string_view::npos || end + 1 == line.size()) return false;
    if (!yearless && (line[end + 1] == '+' || line[end + 1] == '-')) {
        end = line.find(' ', end + 1);
        if (end == string_view::npos) return false;
    }
    const auto date = line.substr(0, end);
    line.remove_prefix(end + 1);
    auto server = take(line);
    if (sshTag(server)) server = {};
    else if (server.empty() || server.size() > 253 || !printable(server) || !sshTag(take(line))) return false;
    if (line.empty()) return false;

    Time t;
    Stamp stamp;
    const string source = lower(server);
    bool boundary = false, overflow = false;
    const auto previous = calendars.find(source);
    if (yearless) {
        if (!stamp.yearless(date)) return false;
        stamp.year = cfg.syslogYear;
        if (previous != calendars.end()) {
            const auto& last = previous->second;
            boundary = last.month == 12 && stamp.mon == 1;
            stamp.year = last.year;
            if (boundary && cfg.rollover) {
                if (stamp.year == 9999) overflow = true;
                else ++stamp.year;
            }
        }
        if (!stamp.timestamp(t)) return false;
    } else if (!dated(date, t)) return false;

    int repeat = 1;
    if (!summary(line, repeat)) return false;
    const auto action = take(line);
    const bool failed = action == "Failed";
    const bool auth = failed || action == "Accepted";
    string ip, user;
    if (auth && !authFields(line, failed, ip, user)) return false;

    if (yearless) {
        if (overflow) throw std::runtime_error("Syslog rollover would exceed year 9999");
        if (cfg.rollover && previous != calendars.end() && t < previous->second.last)
            throw std::runtime_error("Yearless sshd records out of order for --syslog-rollover");
        if (boundary) {
            if (cfg.rollover) ++total.rollovers;
            else total.yearBoundary = true;
        }
        calendars[source] = {stamp.year, stamp.mon, t};
    }

    if (!auth || cfg.ignore.count(ip)) return true;
    const int count = failed ? repeat : 0;
    if (static_cast<size_t>(count) > maxFailures - total.failures)
        throw std::runtime_error("More than 200000 expanded SSH failures");
    total.failures += count;
    ssh[{ip, source}].push_back({t, std::move(user), count});
    return true;
}

void Analyzer::scan(std::istream& in) {
    string_view line;
    bool first = true;
    while (true) {
        in.getline(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        if (in.bad() || (in.fail() && !in.eof())) throw std::runtime_error("Read error or line over 1 MiB");
        const auto bytes = static_cast<size_t>(in.gcount());
        if (bytes == 0) break;
        if (bytes > maxBytes - total.bytes) throw std::runtime_error("Input exceeds 64 MiB");
        total.bytes += bytes;
        line = string_view(buffer.data(), bytes - (in.eof() ? 0 : 1));
        if (!in.eof() && !line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (line.size() > maxLine) throw std::runtime_error("Line exceeds 1 MiB");
        if (first && line.substr(0, 3) == "\xef\xbb\xbf") line.remove_prefix(3);
        first = false;
        if (line.empty()) continue;
        if (total.lines >= maxLines) throw std::runtime_error("More than 200000 nonempty lines");
        ++total.lines;
        if (line.find('\0') != string_view::npos) ++total.skipped;
        else if (parseWeb(line)) ++total.web;
        else if (parseSsh(line)) ++total.ssh;
        else ++total.skipped;
    }
}

size_t Analyzer::hostCount() const {
    size_t count = web.size();
    string_view previous;
    for (const auto& entry : ssh) {
        const auto& ip = entry.first.first;
        if (ip != previous && !web.count(ip)) ++count;
        previous = ip;
    }
    return count;
}

namespace {

template<typename Events, typename Timestamp, typename Weight>
int peak(const Events& events, int window, Timestamp time, Weight weight) {
    int best = 0, current = 0;
    size_t left = 0;
    for (const auto& event : events) {
        current += weight(event);
        while (time(event) - time(events[left]) > window) current -= weight(events[left++]);
        best = std::max(best, current);
    }
    return best;
}

// Events are ordered by account, then time, with successes first at a tied second.
int sustainedFailures(const Config& cfg, const vector<Auth>& events, string& user) {
    vector<Time> attempts;
    size_t left = 0;
    int best = 0;
    string_view account;
    Time accepted = 0;
    bool haveAcceptance = false;
    for (const auto& event : events) {
        if (event.user != account || !event.failures) {
            account = event.user;
            attempts.clear();
            left = 0;
            haveAcceptance = !event.failures;
            accepted = event.time;
        }
        // Summaries have only one known timestamp. They cannot establish a sustained pattern.
        if (!event.failures || (haveAcceptance && event.time == accepted) ||
            (!attempts.empty() && event.time == attempts.back())) continue;
        attempts.push_back(event.time);
        while (event.time - attempts[left] > 12 * cfg.window) ++left;
        const int count = static_cast<int>(attempts.size() - left);
        if (count > best && event.time - attempts[left] >= 2 * cfg.window) {
            best = count;
            user = clean(event.user, 32);
        }
    }
    return best;
}

// A login interrupts the sequence. Count a summary once because its event times are unknown.
string multiAccountFailures(const vector<Auth>& events, int window, int minUsers, int minRecords, int span) {
    std::map<string_view, int> users;
    size_t left = 0;
    Time lastLogin = 0;
    bool loggedIn = false;
    for (size_t i = 0; i < events.size(); ++i) {
        const auto& event = events[i];
        if (!event.failures) {
            lastLogin = event.time;
            loggedIn = true;
        }
        if (loggedIn && lastLogin == event.time) {
            users.clear();
            left = i + 1;
            continue;
        }
        ++users[event.user];
        while (event.time - events[left].time > window) {
            const auto it = users.find(events[left++].user);
            if (--it->second == 0) users.erase(it);
        }
        const auto count = i + 1 - left;
        if (users.size() >= static_cast<size_t>(minUsers) && count >= static_cast<size_t>(minRecords) &&
            event.time - events[left].time >= span) {
            return "Failure records: " + std::to_string(count) + " | users: " + std::to_string(users.size()) +
                   " | span: " + std::to_string(event.time - events[left].time) + "s";
        }
    }
    return {};
}

void analyzeSsh(const Config& cfg, const string& ip, const string& server,
                vector<Auth>& events, vector<Finding>& results) {
    std::sort(events.begin(), events.end(), [](const Auth& a, const Auth& b) {
        return std::tie(a.time, a.failures, a.user) < std::tie(b.time, b.failures, b.user);
    });
    const int burst = peak(events, cfg.window, [](const Auth& a) { return a.time; },
                           [](const Auth& a) { return a.failures; });
    const string source = server.empty() ? "" : "Server: " + clean(server, 253) + "\n   ";
    const int sustainedThreshold = std::max(15, 3 * cfg.threshold);
    if (burst < cfg.threshold) {
        const int distinct = std::max(10, 2 * cfg.threshold);
        if (events.size() < static_cast<size_t>(distinct)) return;
        auto detail = multiAccountFailures(events, 12 * cfg.window, distinct, distinct, 0);
        const int slow = std::max(25, 5 * cfg.threshold);
        if (detail.empty() && events.size() >= static_cast<size_t>(slow))
            detail = multiAccountFailures(events, 72 * cfg.window, 3, slow, 12 * cfg.window);
        if (!detail.empty()) {
            results.push_back({1, ip, "SSH failures across accounts", source + detail});
            return;
        }
        if (events.size() < static_cast<size_t>(sustainedThreshold)) return;
    }

    // Accepted logins sort first at a tied second. Failures then count only toward later seconds.
    std::sort(events.begin(), events.end(), [](const Auth& a, const Auth& b) {
        return std::tie(a.user, a.time, a.failures) < std::tie(b.user, b.time, b.failures);
    });
    if (burst < cfg.threshold) {
        string user;
        const int count = sustainedFailures(cfg, events, user);
        if (count >= sustainedThreshold) {
            results.push_back({1, ip, "Sustained SSH failures", source + "User: " + user +
                " | distinct failure seconds: " + std::to_string(count) +
                " in " + std::to_string(12 * cfg.window) + "s"});
        }
        return;
    }
    const Auth* login = nullptr;
    int beforeLogin = 0, failures = 0, pending = 0, names = 0;
    size_t left = 0;
    string users;
    bool listed = false;
    for (size_t i = 0; i < events.size(); ++i) {
        const auto& event = events[i];
        if (i == 0 || event.user != events[i - 1].user) {
            left = i;
            pending = 0;
            listed = false;
        }
        while (event.time - events[left].time > cfg.window) pending -= events[left++].failures;
        if (event.failures) {
            failures += event.failures;
            pending += event.failures;
            if (!listed) {
                if (++names <= 5) users += (names == 1 ? "" : ", ") + clean(event.user, 24);
                else if (names == 6) users += ", ...";
                listed = true;
            }
        } else if (pending >= cfg.threshold && (!login || event.time < login->time)) {
            login = &event;
            beforeLogin = pending;
        }
    }
    results.push_back({2, ip, "SSH failure burst", source + "Failures: " + std::to_string(failures) +
        " | peak: " + std::to_string(burst) + "\n   Users: " + users});
    if (login) {
        results.push_back({3, ip, "SSH login after repeated failures", source + "User: " +
            clean(login->user, 32) + " | preceding failures: " + std::to_string(beforeLogin) +
            "\n   Verify the login with the account owner."});
    }
}

} // namespace

Report Analyzer::finish() {
    Report report{total, hostCount(), {}};
    auto& out = report.findings;
    total = {};
    calendars.clear();
    // Release each group before assembling the rest of a potentially large report.
    while (!ssh.empty()) {
        auto group = ssh.extract(ssh.begin());
        analyzeSsh(cfg, group.key().first, group.key().second, group.mapped(), out);
    }
    while (!web.empty()) {
        auto group = web.extract(web.begin());
        const auto& ip = group.key();
        auto& h = group.mapped();
        if (!h.indicators.empty()) {
            string detail;
            for (const auto& [name, count] : h.indicators)
                detail += (detail.empty() ? "" : ", ") + name + " x" + std::to_string(count);
            if (h.matched2xx) detail += "\n   Matched requests with 2xx: " + std::to_string(h.matched2xx);
            for (const auto& sample : h.samples) detail += "\n   " + sample;
            out.push_back({2, ip, "Web request indicators", std::move(detail)});
        }
        const auto httpPeak = [&](vector<Time>& times) {
            std::sort(times.begin(), times.end());
            return peak(times, cfg.window, [](Time t) { return t; }, [](Time) { return 1; });
        };
        const int denied = httpPeak(h.deniedLogins);
        if (denied >= cfg.threshold)
            out.push_back({1, ip, "HTTP login failures", "Peak login POSTs with status 401: " +
                           std::to_string(denied)});
        else {
            const int posts = httpPeak(h.loginPosts);
            if (posts >= std::max(20, 4 * cfg.threshold))
                out.push_back({1, ip, "HTTP login request burst", "Peak login POSTs: " +
                               std::to_string(posts) + ". Response codes do not establish login outcomes."});
        }
        const int burst = httpPeak(h.notFound);
        if (burst >= cfg.max404)
            out.push_back({1, ip, "HTTP 404 burst", "Peak 404s: " + std::to_string(burst) +
                " | total requests: " + std::to_string(h.requests)});
    }
    std::sort(out.begin(), out.end(), [](const Finding& a, const Finding& b) {
        if (a.level != b.level) return a.level > b.level;
        return std::tie(a.ip, a.title, a.detail) < std::tie(b.ip, b.title, b.detail);
    });
    return report;
}

} // namespace logscan
