#define main logscan_app_main
#include "../cry.cpp"
#undef main
#include <cstdlib>

static void check(bool condition, const char* message) {
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; std::exit(1); }
}

int main() {
    vector<char> buf(1024 * 1024 + 2); string line;
    std::istringstream lines("a\n\nb");
    check(readLine(lines, line, buf) && line == "a", "line with delimiter");
    check(readLine(lines, line, buf) && line.empty(), "empty line");
    check(readLine(lines, line, buf) && line == "b", "final line without delimiter");
    check(!readLine(lines, line, buf) && !lines.bad(), "end of stream");
    std::istringstream edge(string(1024 * 1024, 'x') + "\n");
    check(readLine(edge, line, buf) && line.size() == 1024 * 1024, "line size limit");
    std::istringstream oversized(string(1024 * 1024 + 1, 'x') + "\n");
    check(!readLine(oversized, line, buf) && oversized.bad(), "oversized line rejected");
    long long a = 0, b = 0;
    check(parseTime("2026-01-01T12:00:00+02:00 host", a), "ISO offset parse");
    check(parseTime("2026-01-01T10:00:00Z host", b) && a == b, "ISO UTC equality");
    check(parseTime("01/Jan/2026:05:30:00 -0430", b) && a == b, "Apache offset equality");
    check(parseTime("2026-01-01T10:00:00.123Z", b) && a == b, "fractional second");
    check(parseTime("2024-02-29T00:00:00Z", b), "leap day");
    check(!parseTime("2025-02-29T00:00:00Z", b), "invalid leap day");
    check(!parseTime("2026-13-01T00:00:00Z", b), "invalid month");
    check(!parseTime("2026-01-01T02:00:00+02:75", b), "invalid zone");
    check(!parseTime("2026-01-01T02:00:00+2:00", b), "short zone");
    check(parseTime("Feb 29 12:00:00", a, 2024), "syslog leap year");
    check(!parseTime("Feb 29 12:00:00", a, 2025), "syslog non-leap year");
    check(parseTime("Jan 01 00:00:00", a, 2026) && parseTime("2026-01-01T00:00:00Z", b) && a == b, "syslog selected year");
    vector<long long> events{0, 10, 11, 500};
    check(peak(events, 10) == 2, "sliding window");
    Hosts hosts;
    Config cfg;
    Totals budget; Hosts bounded;
    std::istringstream bytesOk("a\n");
    budget.inputBytes = MAX_INPUT_BYTES - 2;
    scan(bytesOk, bounded, cfg, budget);
    check(!bytesOk.bad() && budget.inputBytes == MAX_INPUT_BYTES, "byte boundary");
    std::istringstream bytesOver("a\n");
    scan(bytesOver, bounded, cfg, budget);
    check(bytesOver.bad(), "cumulative byte limit");
    Totals lineBudget; lineBudget.lines = MAX_INPUT_LINES;
    std::istringstream tooMany("a\n");
    scan(tooMany, bounded, cfg, lineBudget);
    check(tooMany.bad(), "line count limit");
    const string rep = "Dec 25 03:14:00 srv sshd: message repeated 3 times: \x5B Failed password for root from 203.0.113.66 port 1 ssh2";
    Totals repTotal; Hosts repHosts;
    check(parseSsh(rep, repHosts, cfg, repTotal) && repHosts.at("203.0.113.66").fails.size() == 3, "repeat expansion");
    Totals exhausted; exhausted.expanded = MAX_INPUT_LINES - 2;
    std::istringstream repStream(rep + "\n");
    scan(repStream, bounded, cfg, exhausted);
    check(repStream.bad() && exhausted.limitExceeded, "expanded event limit");
    string giant = rep; giant.replace(giant.find("3 times"), 1, "10001");
    Totals giantTotal; std::istringstream giantStream(giant + "\n");
    scan(giantStream, bounded, cfg, giantTotal);
    check(giantStream.bad(), "oversized repeat rejected");
    Host& host = hosts["203.0.113.1"];
    host.fails = {10, 20, 30, 40, 50};
    host.failsByUser["root"] = host.fails;
    host.users.insert("root");
    host.logins.push_back({60, "admin"});
    check(analyze(hosts, cfg).size() == 1, "different user not correlated");
    host.logins.push_back({60, "root"});
    check(analyze(hosts, cfg).size() == 2, "same user correlated");
    Hosts simultaneous;
    Host& same = simultaneous["203.0.113.2"];
    same.fails = {60, 60, 60, 60, 60};
    same.failsByUser["root"] = same.fails;
    same.logins.push_back({60, "root"});
    check(analyze(simultaneous, cfg).size() == 1, "same second remains ambiguous");
    char name[] = "logscan", option[] = "--threshold", value[] = "5abc";
    char* args[] = {name, option, value, nullptr};
    check(logscan_app_main(3, args) == 2, "CLI rejects trailing text");
    char yearOption[] = "--syslog-year", badYear[] = "2024x";
    char* yearArgs[] = {name, yearOption, badYear, nullptr};
    check(logscan_app_main(3, yearArgs) == 2, "invalid syslog year rejected");
    check(jsonEscape(string("\0\t\r\n", 4)) == "\\u0000\\u0009\\u000d\\u000a", "JSON control characters");
    const std::filesystem::path dir = "logscan-guard-test-dir";
    check(std::filesystem::create_directory(dir), "test directory must be new");
    string input = (dir / "input.log").string();
    { std::ofstream out(input); out << "sentinel"; out.close(); check(out.good(), "create input"); }
    string alias = (dir / "." / "input.log").string();
    char jsonOpt[] = "--json";
    char* guardArgs[] = {name, jsonOpt, alias.data(), input.data(), nullptr};
    check(logscan_app_main(4, guardArgs) == 2, "reject JSON input alias");
    std::ifstream guardInput(input);
    string contents;
    std::getline(guardInput, contents);
    guardInput.close();
    check(contents == "sentinel", "preserve input");
    check(std::filesystem::remove(input), "remove test input");
    check(std::filesystem::remove(dir), "remove test directory");
    char dash[] = "-";
    char* stdinArgs[] = {name, dash, nullptr};
    const auto previousState = std::cin.rdstate();
    std::cin.setstate(std::ios::badbit);
    const int stdinResult = logscan_app_main(2, stdinArgs);
    std::cin.clear(previousState);
    check(stdinResult == 2, "stdin read error");
    std::cout << "All tests passed\n";
    return 0;
}