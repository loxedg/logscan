#include "logscan.hpp"

#include <algorithm>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace {
using namespace logscan;

void check(bool condition, string_view name) {
    if (!condition) throw std::runtime_error(string(name));
}

template<class Action>
void rejects(Action action, string_view reason) {
    try {
        action();
    } catch (const std::runtime_error& e) {
        check(string_view(e.what()).find(reason) != string_view::npos, e.what());
        return;
    }
    throw std::runtime_error("Expected error containing " + string(reason));
}

void feed(Analyzer& analyzer, const string& text) {
    std::istringstream in(text);
    analyzer.scan(in);
    check(in.eof() && !in.bad(), "stream was not consumed");
}

string auth(string time, bool accepted = false, string name = "root", string ip = "192.0.2.1",
            string host = "srv") {
    return time + " " + host + " sshd[123]: " + (accepted ? "Accepted" : "Failed") +
           " password for " + name + " from " + ip + " port 22 ssh2\n";
}

string repeated(string n) {
    return "Dec 25 12:00:00 srv sshd: message repeated " + n +
           " times: [ Failed password for root from 192.0.2.1 port 22 ssh2]\n";
}

string web(string target, string status = "200", string agent = "Mozilla/5.0", string ref = "-",
           string time = "25/Dec/2026:12:00:00 +0000") {
    return "Example.org - - [" + time + "] \"GET " + target + " HTTP/1.1\" " + status +
           " 10 \"" + ref + "\" \"" + agent + "\"\n";
}

void timeTests() {
    Time a = 0, b = 0;
    check(parseTime("1970-01-01T00:00:00Z", a) && a == 0, "epoch");
    check(parseTime("2026-01-01T12:00:00+02:00", a), "ISO offset");
    check(parseTime("2026-01-01 10:00:00Z", b) && a == b, "UTC equality");
    check(parseTime("01/Jan/2026:05:30:00 -0430", b) && a == b, "Apache offset");
    check(parseTime("2026-01-01T10:00:00.123Z", b) && a == b, "subseconds floor");
    check(parseTime("0001-01-01T00:00:00Z", a) && parseTime("Jan 1 00:00:00", b, 1) && a == b, "first year");
    check(parseTime("Dec 31 23:59:59", a, 9999), "last year");
    check(parseTime("Feb 29 12:00:00", a) && parseTime("Feb 29 12:00:00", b, 2000) && a == b, "default year");
    check(parseTime("Feb 29 12:00:00", a, 2024), "leap year");
    check(!parseTime("Feb 29 12:00:00", a, 1900) && !parseTime("Feb 29 12:00:00", a, 2025), "non-leap year");
    check(parseTime("2024-02-29T23:59:59Z", a) && parseTime("2024-03-01T00:00:00Z", b) && b - a == 1,
          "leap day boundary");
    for (auto bad : {"2025-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-01-01T02:00:00+02:75",
                     "2026-01-01T02:00:00+2:00", "2026-01-01T02:00:00+2400", "2026-01-01T02:00:00.Z",
                     "2026-01-01T02:00:00Zx", "2026-01-01T02:00:000", "2026-01-01T02:00:00trash",
                     "2026-1-01T02:00:00Z", "0000-01-01T00:00:00Z", "Mar 00 00:00:00", "Apr 31 12:00:00",
                     "Feb  1 24:00:00", "Dec 25 03:14:00x", "Dec 25 03:14:60", "Dec 25 03:60:00",
                     "01/J/2024:00:00:00", "01/Jan/2024:00:00:00 -0000 garbage"})
        check(!parseTime(bad, a), bad);
}

void rolloverTests() {
    Config cfg;
    cfg.threshold = 1;
    cfg.window = 1;
    cfg.syslogYear = 2023;
    const auto dec = auth("Dec 31 23:59:59");
    const auto jan = auth("Jan  1 00:00:00", true);
    Analyzer fixed(cfg);
    feed(fixed, dec + jan);
    check(fixed.totals().rollovers == 0 && fixed.totals().yearBoundary &&
          fixed.finish().findings.size() == 1, "fixed year by default");
    cfg.rollover = true;
    Analyzer ordered(cfg);
    feed(ordered, dec);
    feed(ordered, auth("Jan 32 00:00:00") + auth("Jan 01 00:00:00", false, "", "bad") + jan);
    check(ordered.totals().skipped == 2 && ordered.totals().rollovers == 1, "cross-input rollover after invalid records");
    feed(ordered, auth("Feb 29 12:00:00"));
    check(ordered.totals().ssh == 3, "new leap year");
    feed(ordered, dec + jan + auth("Feb 29 12:00:00"));
    check(ordered.totals().rollovers == 2 && ordered.totals().skipped == 3, "second rollover to non-leap year");
    check(ordered.finish().findings.size() == 2, "cross-year correlation");
    Analyzer separate(cfg);
    feed(separate, dec + auth("Jan 01 00:00:00", true, "root", "192.0.2.1", "other") +
                   auth("2026-01-01T00:00:00Z", true) + jan);
    check(separate.totals().rollovers == 1 && separate.finish().findings.size() == 2, "per-server clock and explicit dates");
    Analyzer excluded(cfg);
    feed(excluded, "Dec 31 23:59:59 srv sshd: Connection closed\n" + jan);
    check(excluded.totals().rollovers == 1, "non-auth sshd advances clock");
    Analyzer backwards(cfg);
    feed(backwards, auth("Mar 01 00:00:02"));
    rejects([&] { feed(backwards, auth("Mar 01 00:00:01")); }, "out of order");
    Analyzer gap(cfg);
    rejects([&] { feed(gap, auth("Nov 30 23:59:59") + jan); }, "out of order");
    cfg.syslogYear = 9999;
    Analyzer last(cfg);
    feed(last, dec + auth("Jan 32 00:00:00") + auth("Jan 01 00:00:00", false, "", "bad"));
    rejects([&] { feed(last, jan); }, "9999");
}

void sshTests() {
    Config cfg;
    cfg.threshold = 2;
    cfg.window = 10;
    const auto start = auth("Dec 25 12:00:00");
    const auto end = auth("Dec 25 12:00:10", true);
    auto count = [&](const string& data) {
        Analyzer a(cfg);
        feed(a, data);
        return a.finish().findings.size();
    };
    check(count(start) == 0, "threshold minus one");
    check(count(end + start + start) == 2, "unsorted inclusive window");
    check(count(start + start + auth("Dec 25 12:00:11", true)) == 1, "window plus one");
    check(count(start + auth("Dec 25 12:00:10")) == 1, "peak equality");
    check(count(start + auth("Dec 25 12:00:11")) == 0, "no burst outside window");
    check(count(start + start + auth("Dec 25 11:59:59", true)) == 1, "earlier login");
    check(count(start + auth("Dec 25 12:00:10") + end) == 1, "same-second failure excluded");
    check(count(start + start + auth("Dec 25 12:00:10", true, "Root")) == 1, "different user");
    check(count(start + start + auth("Dec 25 12:00:10", true, "root", "192.0.2.2")) == 1, "different IP");
    check(count(start + start + auth("Dec 25 12:00:10", true, "root", "192.0.2.1", "other")) == 1,
          "different server");
    check(count(start + auth("Dec 25 12:00:00", false, "root", "192.0.2.1", "other")) == 0,
          "bursts kept separate");
    check(count(start + auth("Dec 25 12:00:00", false, "guest") + end) == 1, "per-user threshold");
    check(count(repeated("2") + end + end) == 2, "weighted summary, single login alert");
    check(count(auth("2024-02-29T12:00:00+01:00") + auth("2024-02-29T11:00:00.900Z") +
                auth("2024-02-29T11:00:00.999Z", true)) == 1, "zone and subsecond ambiguity");
    check(count(auth("Dec 25 12:00:00", false, "root", "2001:0DB8:0:0:0:0:0:1") +
                auth("Dec 25 12:00:01", false, "root", "2001:db8::1") +
                auth("Dec 25 12:00:02", true, "root", "2001:DB8::1")) == 2, "canonical IPv6");
    check(count(auth("2024-03-01T12:00:00 +0100") + auth("2024-03-01T11:00:00Z") +
                auth("2024-03-01T11:00:01Z", true, "root", "::ffff:192.0.2.1")) == 2,
          "separate offset and IPv4-mapped address");
    Analyzer invalid;
    feed(invalid, auth("Dec 25 12:00:00", false, "") + auth("Dec 25 12:00:00", false, "root", "1.2.3.999") +
                  "Dec 25 12:00:01 srv sshd-fake: Failed password for root from 192.0.2.1\n"
                  "Dec 25 12:00:01 srv app: sshd: Failed password for root from 192.0.2.1\n"
                  "Dec 25 12:00:00 srv sshd[abc]: text\n" + repeated("3x") +
                  "Dec 25 12:00:00 srv sshd: message repeated 3 times: [ Failed password for root from 192.0.2.1\n");
    check(invalid.totals().skipped == 7 && invalid.hostCount() == 0, "bad SSH fields");
    Analyzer session;
    feed(session, "Dec 25 12:00:00 srv sshd-session[1]: Failed publickey for invalid user root from ::1 port 223\n");
    check(session.totals().failures == 1, "sshd-session public key");

    auto series = [](int n, int spacing) {
        string rows;
        for (int i = 0; i < n; ++i) {
            int secs = i * spacing;
            auto pad = [](int k) { return (k < 10 ? "0" : "") + std::to_string(k); };
            rows += auth("Dec 25 " + pad(secs / 3600) + ":" + pad(secs / 60 % 60) + ":" + pad(secs % 60));
        }
        return rows;
    };
    auto sustained = [](const string& rows) {
        Analyzer a;
        feed(a, rows);
        return a.finish().findings;
    };
    const auto longRun = sustained(series(15, 240));
    check(longRun.size() == 1 && longRun[0].level == 1 &&
          longRun[0].title == "Sustained SSH failures", "slow failures");
    check(sustained(series(14, 240)).empty(), "slow threshold minus one");
    check(sustained(series(14, 240) + auth("Dec 25 01:00:00")).size() == 1, "inclusive sustained window");
    check(sustained(series(14, 240) + auth("Dec 25 01:00:01")).empty(), "outside sustained window");
    check(sustained(series(14, 240) + auth("Dec 25 00:56:00", false, "guest")).empty(), "slow account isolation");
    check(sustained(series(15, 240) + auth("Dec 25 00:26:00", true)).empty(), "success breaks a slow run");
    check(sustained(series(15, 240) + auth("Dec 25 00:28:00", true)).empty(), "ambiguous second breaks run");
    check(sustained(series(15, 1)).size() == 1, "avoid duplicate burst alert");
    check(sustained(series(14, 240) + auth("Dec 25 00:52:00")).empty(), "count distinct seconds");
    Config strict;
    strict.threshold = 6;
    Analyzer highThreshold(strict);
    feed(highThreshold, series(17, 200));
    check(highThreshold.finish().findings.empty(), "sustained threshold scales with CLI");
    check(sustained(auth("Dec 25 03:00:00", true)).empty(), "isolated night login");
    auto accounts = [](int n, int users, int minutes) {
        string rows;
        for (int i = 0; i < n; ++i) {
            const auto pad = [](int k) { return (k < 10 ? "0" : "") + std::to_string(k); };
            rows += auth("Dec 25 " + pad(i * minutes / 60) + ":" + pad(i * minutes % 60) + ":00",
                         false, "u" + std::to_string(i % users));
        }
        return rows;
    };
    check(sustained(accounts(10, 10, 6)).at(0).title == "SSH failures across accounts",
          "many accounts in one hour");
    check(sustained(accounts(10, 9, 6)).empty(), "repeated name counted once");
    check(sustained(accounts(10, 10, 7)).empty(), "account spread beyond window");
    check(sustained(accounts(25, 3, 15)).at(0).level == 1, "six-hour sustained failures");
    check(sustained(accounts(25, 2, 15)).empty(), "minimum account breadth");
    check(sustained(accounts(25, 3, 16)).empty(), "limited long horizon");
    check(sustained(accounts(25, 3, 15) + auth("Dec 25 03:00:00", true)).empty(),
          "successful login interrupts multi-account sequence");
    cfg.ignore.insert("192.0.2.1");
    check(count(start + start + end) == 0, "ignored host");
}

void webTests() {
    auto expect = [](const string& line, string_view match) {
        Analyzer a;
        feed(a, line);
        const auto report = a.finish();
        check(report.totals.web == 1 && report.findings.size() == 1 && report.findings[0].level == 2 &&
              report.findings[0].detail.find(match) != string::npos, match);
    };
    expect(web("/.env.local"), "Secret probing x1");
    expect(web("/.GIT/config"), "Secret probing x1");
    expect(web("/?q=UnIon/**/ALL+select+1"), "SQL injection x1");
    expect(web("/?q=%27+OR+1%3D1"), "SQL injection x1");
    expect(web("/?q=%27+OR+%271%27%3D%271%27"), "SQL injection x1");
    expect(web("/?cmd=powershell+-version"), "Command execution x1");
    expect(web("/?q=%253Cscript%253E"), "XSS x1");
    expect(web("/?q=%3Cimg%20onerror%3Dtest%3E"), "XSS x1");
    expect(web("/?p=%252E%252e%252fetc%252fpasswd"), "Directory traversal x1");
    expect(web("/?p=..%5ctest"), "Directory traversal x1");
    expect(web("/?v=%24%28id%29"), "Command execution x1");
    expect(web("/", "200", "SqlMap/1.8"), "Matched requests with 2xx: 1");
    expect(web("/", "403", "browser Nikto/1"), "Scanner nikto x1");
    expect(web("/", "404", "sqlmap", "a\\\"b"), "Scanner sqlmap x1");
    const auto lookup = "%24%7Bjndi%3Atest%7D";
    Analyzer one;
    feed(one, web(string("/?secret=hidden&value=") + lookup, "299", lookup, lookup));
    const auto hit = one.finish().findings.at(0);
    check(hit.detail.find("Command execution x1") != string::npos && hit.detail.find("2xx: 1") != string::npos &&
          hit.detail.find("hidden") == string::npos && hit.level == 2, "one category, one 2xx, no query in sample");
    Analyzer cleanWeb;
    feed(cleanWeb, web("/?q=%27red%27+or+%27blue%27") + web("/.environment.txt") + web("/manual/powershell") + web("/?download=on&onload=fast") +
                   web("/?q=union+selection") + web("/?q=family+reunion+select") + web("/api/foo../bar") +
                   web("/a?url=/.env") + web("/?term=select+a+gift") + web("/shell/bin/shoes") +
                   web("/", "200", "customnmapper/1.0", "https://docs.test/sqlmap/guide"));
    check(cleanWeb.totals().web == 11 && cleanWeb.finish().findings.empty(), "ordinary text and referrer");
    Analyzer invalid;
    for (auto code : {"404x", "4040", "00", "-10", "099", "600", "99999999999999999999999999999999"})
        feed(invalid, web("/.env", code));
    feed(invalid, web("/.env", "404", "agent", "-", "31/Feb/2001:00:00:00 +0000") +
                  "example.org - - [01/Jan/2000:00:00:00 +0000] \"GET / HTTP/1.1 404 0\n");
    check(invalid.totals().skipped == 9 && !invalid.hostCount(), "invalid web syntax");
    Config cfg;
    cfg.max404 = 2;
    cfg.window = 10;
    Analyzer burst(cfg);
    feed(burst, web("/a", "404") + web("/b", "404", "-", "-", "25/Dec/2026:13:00:10 +0100") +
                web("/c", "404", "-", "-", "25/Dec/2026:12:00:21 +0000"));
    const auto results = burst.finish().findings;
    check(results.size() == 1 && results[0].level == 1 && results[0].detail.find("Peak 404s: 2") != string::npos,
          "404 window across zones");
    cfg.ignore.insert("example.org");
    Analyzer ignored(cfg);
    feed(ignored, web("/.env"));
    check(ignored.totals().web == 1 && !ignored.hostCount(), "ignored DNS host");
    expect(web("/?v=%26lt%3Bscript%26gt%3B"), "XSS x1");
    expect(web("/?v=%26%2360%3Bsvg%26gt%3B"), "XSS x1");
    expect(web("/?a=4/**/un/**/ion/**/sel/**/ect/**/b"), "SQL injection x1");
    expect(web("/?x=10%3Bdrop+table+example"), "SQL injection x1");
    expect(web("/?v=1+union+select+2"), "SQL injection x1");
    expect(web("/?template=%7B%7B23*19%7D%7D"), "Template expression x1");
    expect(web("/?v=%26%26whoami"), "Command execution x1");
    expect(web("/uploads/example.php?cmd=status"), "Executable upload path x1");
    expect(web("/a/../../b"), "Directory traversal x1");
    expect(web("/%2e%2e/readme"), "Directory traversal x1");
    expect(web("/assets/%2e%2e/readme"), "Directory traversal x1");
    Analyzer neutral;
    feed(neutral, web("/?q=union+select+examples") + web("/help/a/../b.svg") +
                  web("/server-status", "404") + web("/?v=%7B%7Bname%7D%7D") +
                  web("/upload.php") + web("/uploads/profile.jpg") + web("/?v=&&whoami2") + web("/?x=1&&id=4"));
    check(neutral.totals().web == 8 && neutral.finish().findings.empty(), "avoid benign matches");

    auto login = [](string path, string status, string time) {
        string row = web(path, status, "-", "-", "25/Dec/2026:" + time + " +0000");
        row.replace(row.find("GET "), 3, "POST");
        return row;
    };
    const auto denied = login("/login", "401", "00:00:00");
    const auto four = denied + denied + denied + denied;
    Analyzer loginBurst;
    feed(loginBurst, four + login("/login?next=/home", "401", "00:05:00"));
    const auto deniedResults = loginBurst.finish().findings;
    check(deniedResults.size() == 1 && deniedResults[0].level == 1 &&
          deniedResults[0].title == "HTTP login failures", "HTTP login threshold and window");
    feed(loginBurst, four + login("/login", "401", "00:05:01") + login("/login", "200", "00:00:00") +
                     login("/catalog", "401", "00:00:00") + web("/login", "401"));
    check(loginBurst.finish().findings.empty(), "late, success, unrelated POST and GET");
    Config custom;
    custom.threshold = 2;
    Analyzer customLimit(custom);
    feed(customLimit, denied + login("/login/", "401", "00:00:01"));
    check(customLimit.finish().findings.size() == 1, "custom login threshold");
    Analyzer volume;
    const auto post = login("/login", "200", "12:00:00");
    for (int i = 0; i < 19; ++i) feed(volume, post);
    check(volume.finish().findings.empty(), "HTTP volume threshold minus one");
    for (int i = 0; i < 20; ++i) feed(volume, post);
    const auto frequent = volume.finish().findings;
    check(frequent.size() == 1 && frequent[0].level == 1 && frequent[0].title == "HTTP login request burst",
          "login POST volume without assuming a login result");
    for (int i = 0; i < 20; ++i) feed(volume, denied);
    check(volume.finish().findings.size() == 1, "avoid double counting 401 burst");
    expect(web("/settings.php.BAK"), "Backup or include file x1");
    expect(web("/?p=php%3A%2F%2Ffilter/resource"), "Directory traversal x1");
    expect(web("/?value=%3C%21--%23include+test"), "Server-side include x1");
    expect(web("/?p=%27+and+%27a%27%3D%27a"), "SQL injection x1");
    feed(volume, web("/doc.old.html") + web("/?q=%27+and+%27a%27%3D%27b") +
                 web("/?q=%3C%21--note--%3E") + web("http://example.old/index"));
    check(volume.finish().findings.empty(), "benign file, comparison, comment and host");
    expect(web("/alias/../files/a.txt"), "Directory traversal x1");
    expect(web("/?p=child::item[position()=1]"), "XPath expression x1");
    expect(web("/?p=(team=test)(uid=*)"), "LDAP filter x1");
    expect(web("/?q=x%2500y"), "Encoded null byte x1");
    expect(web("/?q=%3C!--+%23include+item"), "Server-side include x1");
    feed(volume, web("/alias/doc/../files/a.txt") + web("/?term=position()") +
                 web("/?term=child::user") + web("/?p=(a)(b=c)") + web("/?note=%3C!--+hello"));
    check(volume.finish().findings.empty(), "avoid isolated syntax matches");
    Analyzer comments;
    string unmatched = "/?q=";
    for (int i = 0; i < 100000; ++i) unmatched += "/*a";
    feed(comments, web(unmatched));
    check(comments.totals().web == 1 && comments.finish().findings.empty(), "unclosed comments");
    Analyzer capped;
    for (int i = 0; i < 4; ++i) feed(capped, web("/.env." + string(4096, 'a'), "300"));
    const auto detail = capped.finish().findings.at(0).detail;
    check(detail.size() < 350 && std::count(detail.begin(), detail.end(), '\n') == 3 &&
          detail.find("2xx") == string::npos, "bounded samples and 300 response");
}

void inputTests() {
    Analyzer edge;
    feed(edge, "a\n\nb");
    check(edge.totals().bytes == 4 && edge.totals().lines == 2, "unterminated final line and empty line");
    feed(edge, "\xef\xbb\xbf" + auth("Dec 25 12:00:00") + string("x\0y\n", 4));
    check(edge.totals().ssh == 1 && edge.totals().skipped == 3, "per-input BOM and NUL");
    feed(edge, string(maxLine, 'x') + "\r\n");
    feed(edge, string(maxLine, 'x'));
    rejects([&] { feed(edge, string(maxLine + 1, 'x') + "\n"); }, "1 MiB");
    rejects([&] { feed(edge, string(maxLine + 1, 'x')); }, "1 MiB");
    std::istringstream broken;
    broken.setstate(std::ios::badbit);
    rejects([&] { edge.scan(broken); }, "Read error");
    Analyzer bytes;
    const string chunk(maxLine, 'x');
    for (size_t i = 0; i < maxBytes / maxLine; ++i) feed(bytes, chunk);
    check(bytes.totals().bytes == maxBytes, "exact cumulative bytes");
    rejects([&] { feed(bytes, "\n"); }, "64 MiB");
    Analyzer lines;
    string data;
    for (size_t i = 0; i < maxLines; ++i) data += "a\n";
    feed(lines, data + "\r\n");
    check(lines.totals().lines == maxLines, "exact nonempty line count");
    rejects([&] { feed(lines, "a"); }, "200000 nonempty");
    Analyzer counts;
    for (int i = 0; i < 20; ++i) feed(counts, repeated("10000"));
    check(counts.totals().failures == maxFailures, "maximum repeats and expanded total");
    rejects([&] { feed(counts, repeated("1")); }, "200000 expanded");
    check(counts.finish().findings.at(0).detail.find("peak: 200000") != string::npos,
          "overflow record did not change the peak");
    for (auto n : {"0", "10001", "999999999999999999999"})
        rejects([&] { feed(counts, repeated(n)); }, "1..10000");
}

void reportTests() {
    check(jsonEscape(string("\0\t\r\n", 4)) == "\\u0000\\u0009\\u000d\\u000a", "JSON controls");
    check(jsonEscape("\"\\\x1b\xff") == "\\\"\\\\\\u001b\\u00ff", "JSON escape and arbitrary bytes");
    check(clean("s\x1b[31m") == "s?[31m", "terminal escapes");
    Config cfg;
    cfg.threshold = 1;
    Analyzer a(cfg);
    feed(a, auth("Dec 25 12:00:00") + auth("Dec 25 12:00:01", true) + web("/.env") +
            "192.0.2.1 - - [25/Dec/2026:12:00:00 +0000] \"GET / HTTP/1.1\" 200 0\n");
    const auto report = a.finish();
    const auto& items = report.findings;
    check(report.hosts == 2 && items.size() == 3 && items[0].level == 3 && items[1].ip == "192.0.2.1" &&
          items[2].ip == "example.org", "distinct addresses and stable order");
    check(a.hostCount() == 0 && a.totals().lines == 0 && a.finish().findings.empty(), "finish releases groups");
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    try {
        const std::map<std::string, void(*)()> groups = {
            {"time", timeTests}, {"rollover", rolloverTests}, {"ssh", sshTests},
            {"web", webTests}, {"input", inputTests}, {"report", reportTests}};
        groups.at(argv[1])();
        std::cout << argv[1] << " passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << argv[1] << " failed: " << e.what() << '\n';
        return 1;
    }
}
