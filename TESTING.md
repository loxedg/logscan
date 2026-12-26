# Testing logscan

[Labeled results](#labeled-data) compare the parser and detection rules across public datasets. [Automated checks](#reproduce-the-automated-checks) verify individual behaviors. The [OpenSSH and NASA checks](#reproduce-the-public-sample-checks) verify parsing and reporting on two additional samples without attack labels.

## Labeled data

We measured precision and recall on public SSH and web datasets on 26 December 2026. **These results apply to the listed files and scoring rules.** Most inputs are synthetic or lab traffic. Some informed the fixes. We have no representative, independently labeled production sample.

Each row compares the current Release executable with [`e67d0b8`](https://github.com/loxedg/logscan/commit/e67d0b80c591f59d38888591bc32424f905a60c2) using default settings. [Machine-readable results](tests/metrics.csv) include two intermediate builds, raw counts and unrecognized lines. P is precision, TP / (TP + FP). R is recall, TP / (TP + FN). F1 is 2TP / (2TP + FP + FN). Percentages are rounded to two decimals. A missing class or zero denominator can make a metric unavailable (`n/a`).

### SSH results

| Dataset / unit | N | TP | FP | FN | TN | P % | R % | F1 % | Baseline P / R % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| standard / source | 44 | 4 | 0 | 1 | 39 | 100.00 | 80.00 | 88.89 | 100.00 / 60.00 |
| evasive / source | 44 | 3 | 0 | 2 | 39 | 100.00 | 60.00 | 75.00 | 100.00 / 20.00 |
| warden / source | 20 | 2 | 0 | 1 | 17 | 100.00 | 66.67 | 80.00 | 100.00 / 66.67 |
| scenarios / source | 26 | 5 | 1 | 1 | 19 | 83.33 | 83.33 | 83.33 | 80.00 / 66.67 |
| extra / source | 10 | 3 | 0 | 1 | 6 | 100.00 | 75.00 | 85.71 | 100.00 / 75.00 |
| lab / interval | 7 | 7 | n/a | 0 | n/a | n/a | 100.00 | n/a | n/a / 100.00 |

- [Standard and evasive samples](https://github.com/rolllingsonyango-beep/log-anomaly-detection/tree/4e0aaf72df538a38facf3dedfb4a237135dda09b/data) share 823 exact lines. For each client in a Failed or Accepted record, any attack label makes that client positive. The two samples are related tests. Do not pool them as independent observations.
- [Logwarden](https://github.com/WILFREDSOH/logwarden/tree/e6969b87e6e03505f0e49c4df84e19350dfaa389/data/samples) marks sources in malicious SSH scenarios. [SSH scenarios](https://github.com/jzzzzjazzzz1/ssh-bruteforce-detector/tree/8cd2332e7442b8acbf5e4e5fe977f16b4053a257) explicitly labels attackers and benign clients. [Extra SSH sample](https://github.com/Shadman-Rashik/ssh-bruteforce-detector/tree/372d1e4f133656b24b8ed576e589314645101c70) lists attackers. Where only attackers are listed, we treat other authentication sources as negative. Results depend on the completeness of those lists.
- [The VirtualBox lab](https://github.com/sosa-stack/SIEM-ML-anomaly-detection/tree/575d678ac92478a3dd9c1eef158243f16a54fc4c/data) supplies an attack schedule. We replayed direct authentication records from the specified source in each of seven inclusive SSH brute-force intervals on July 19, separately. Other times contain activity without exhaustive negative labels. All seven intervals triggered alerts in both builds. Precision cannot be inferred.

**What changed.** The new slower SSH checks recognize repeated failures over longer windows, including attempts across accounts. A successful login interrupts the relevant sequence. On the separate scenarios sample the new rules recovered one of six positive clients. The remaining false alarm was a service with stale credentials and 61 failures in ten minutes. Suppressing regular retries could also hide automated attacks.

**What remains.** One scenarios client had 12 failures over about 22 hours. One extra client had 12 over 44 minutes. Other misses included four failures before a login and successful use of credentials without sufficient preceding failures. The log alone cannot establish whether the account owner signed in.

### Web results

| Dataset / unit | N | TP | FP | FN | TN | P % | R % | F1 % | Baseline P / R % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| multi / request | 3,377 | 85 | 2 | 15 | 3,275 | 97.70 | 85.00 | 90.91 | 89.19 / 66.00 |
| multi / source | 572 | 37 | 0 | 3 | 532 | 100.00 | 92.50 | 96.10 | 81.25 / 65.00 |
| access / request | 2,930 | 285 | 0 | 45 | 2,600 | 100.00 | 86.36 | 92.68 | 100.00 / 84.85 |
| access / source | 51 | 6 | 0 | 0 | 45 | 100.00 | 100.00 | 100.00 | 100.00 / 83.33 |
| csic / request | 61,065 | 3,781 | 0 | 21,284 | 36,000 | 100.00 | 15.08 | 26.22 | 100.00 / 5.59 |
| csic-get / request | 43,088 | 3,781 | 0 | 11,307 | 28,000 | 100.00 | 25.06 | 40.08 | 100.00 / 9.29 |
| ecml / request | 25,612 | 6,238 | 0 | 8,872 | 10,502 | 100.00 | 41.28 | 58.44 | 100.00 / 22.48 |
| ecml-unseen / request | 24,504 | 0 | 0 | 0 | 24,504 | n/a | n/a | n/a | n/a / n/a |

- **Log-IDS** (`multi`). Of 3,403 [mixed records](https://github.com/Vincent000001/log-intrusion-detection/tree/c323bb096170444c4eb16531600e2832810b3245/data), we kept 3,377 HTTP requests. We excluded 22 firewall records and four invalid records. Combined lines were replayed directly. For JSON and space-delimited records we mapped the timestamp, client, method, target, status and User-Agent to access-log fields. Any listed label counts as positive, including blacklist and rate labels. Unlisted rows count as negative.
- **LogAnalyzer** (`access`). We used 2,930 of 2,933 [access records](https://github.com/DD-1103/LogAnalyzer/tree/eed8698aabdb1b717e6a2151160d2c5b2726fc8a/samples), excluding three labeled malformed. Every label other than normal in the retained rows counts as positive.
- **CSIC 2010**. We scored both [test files](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets/csic_2010), with 36,000 normal and 25,065 anomalous requests. The [dataset description](https://petescully.co.uk/wp-content/uploads/2018/04/http_dataset_csic_2010.pdf) includes anomalies that need not be attacks. The GET row is a subset of the full row. All 9,580 anomalous POSTs have the same method and target as at least one normal request. Flagging those pairs would also flag normal traffic.
- **ECML/PKDD 2007**. We used the class fields from the [challenge files](https://github.com/msudol/Web-Application-Attack-Datasets/tree/424c6e1c1951570473d9d6c0227eaaac6fdd6d02/OriginalDataSets/ecml_pkdd/dataset_ecml_pkdd_train_test) ([workshop proceedings](https://fileadmin.cs.lth.se/ai/Proceedings/ECML-PKDD%202007/DC/workshop_print.pdf)). In `xml_test.txt`, 15,110 requests carry attack labels and 10,502 are Valid. The separate `xml_train.txt` file contains only Valid examples. After excluding method and target pairs already seen in the other web sets, all 24,504 remained. Zero alerts on this last file provide a negative check only.

**What changed.** On Log-IDS, all eight earlier false alarms disappeared after tightening matches on SQL tutorial text, ordinary relative paths and the bare server status endpoint. Two different requests for `/config.php.bak` now trigger the backup-file rule. Neither has a positive row label, so both count as false positives. The 15 missed rows include five blacklist labels, three uploads, three login attempts, two scanner and two burst labels. In LogAnalyzer the 45 remaining request misses are login POSTs with status 200. Replaying them with their original IPs and times reveals a burst. The status alone says nothing conclusive about login success.

**Limits of request matching.** CSIC and ECML contain raw HTTP. We used only the method and request target, with fixed neutral time, status 200, zero bytes and no headers or bodies. We escaped literal spaces, tabs and double quotes in ECML targets to fit a quoted log field. This tests what logscan can see in that projection. We kept all labeled requests, even if evidence was in an omitted field. Recall remains low, with 21,284 CSIC and 8,872 ECML misses. On ECML, the final build flagged 392 of 2,279 LDAP cases and 559 of 2,274 SQL cases. A hit means any finding on the request, regardless of the category named in the report.

### Scoring and reuse of data

- **Source** means one client IP per corpus. Any positive event makes a source positive. Any finding for the source counts once. One correctly flagged client can mask several missed events or an unrelated alert. SSH uses the single-server samples. The client list comes from direct authentication records or the scenario labels.
- **Request** means one HTTP row. We assigned a unique synthetic client hostname to each row to keep neighboring activity from creating a hit. This deliberately disables rate-based evidence at the default thresholds. We also ran both access-log corpora with original clients and timestamps for the source rows. Never add request and source counts together.
- **Coverage** is recorded separately. A missed positive stays in the denominator even when parsing fails. The three nonzero unrecognized counts include 107 and 106 sudo lines in standard and evasive respectively, and 102 records in Logwarden including cron, malformed text and an invalid February 30 timestamp. No projected web row was skipped.
- **Order of evaluation** matters. We used `standard` and `multi` during development, then recorded [`0c8bac5`](https://github.com/loxedg/logscan/commit/0c8bac502ed7372ae6b5c5cffdfc86e2f4473592). After reviewing the control group we recorded [`be22ccb`](https://github.com/loxedg/logscan/commit/be22ccb05eaf9fa7cf7fa7ca816bca3d26257127). That version first scored the external SSH samples and ECML. Its ECML precision and recall were 100.00% and 24.42%. Comparing individual requests with the baseline revealed 63 lost traversal detections despite the net gain.
- **After review**, we restored all 63 detections while retaining the narrower rule for ordinary path navigation. We also added checks for structured LDAP filters, XPath expressions, server-side includes and encoded null bytes. The 41.28% ECML recall is a retest on reviewed data. The SSH rules stayed fixed for the external cases. The last `replica` check used the all-negative ECML file after the detector was fixed. No positive web sample remained untouched for a final independent estimate.

### Reproduce the measurements

From the project root after building Release, use Python 3.8+ with the standard library. The first command downloads missing files from the pinned URLs in [datasets.csv](tests/datasets.csv) and checks every SHA-256 digest before evaluating. The second command runs offline. Raw files stay under ignored `work/corpora`. Check the upstream terms before redistributing data.

```bat
python tests\evaluate.py cmake-build\Release\logscan.exe --download
python tests\evaluate.py cmake-build\Release\logscan.exe --breakdown
```

[The evaluator](tests/evaluate.py) checks line and label alignment where available, JSON, process status and prediction keys. Use `--data DIR` to select a different cache. `--split development`, `control`, `external` or `replica` selects which results to compute after verifying the complete cache. No test downloads anything during CTest. On single-configuration builds use `./cmake-build/logscan` as the executable.

To compare an earlier revision, use the **current evaluator** with that executable. For example, in a clone with the full history and a fresh output directory on Windows, run the following after preparing the data.

```bat
git worktree add --detach work/baseline e67d0b8
cmake -S work/baseline -B work/baseline-build -DCMAKE_BUILD_TYPE=Release
cmake --build work/baseline-build --config Release
python tests\evaluate.py work\baseline-build\Release\logscan.exe
```

## Reproduce the automated checks

```sh
cmake -S . -B cmake-build -DCMAKE_BUILD_TYPE=Release
cmake --build cmake-build --config Release --clean-first
cmake -E chdir cmake-build ctest -C Release -V --output-on-failure
```

On 26 December 2026, a clean Windows x64 Release build with MSVC 19.44.35228 and CMake 3.31.6 completed without compiler warnings. **CTest passed 8/8 groups**. A second Release build using `/WX /fsanitize=address /Zi` and linker flags `/DEBUG /INCREMENTAL:NO` passed all eight groups and reproduced all 14 rows of the labeled evaluation without an AddressSanitizer diagnostic.

Six groups use [tests/test.cpp](tests/test.cpp). Python 3.8+ enables [CLI integration tests](tests/cli.py) and [offline scoring tests](tests/test_evaluation.py). Without Python, CMake registers only the six C++ groups. On the local Windows run, 10 CLI cases passed and one was skipped because Windows denied permission to create symlinks. The hard-link, redirected-input and concurrent-writer cases ran. A simulated file-size write failure runs on POSIX only.

| Group | Examples of checks |
| --- | --- |
| `time` | Leap years including 1900 and 2000, year endpoints, offset equality, fractions, invalid dates and trailing text |
| `rollover` | Fixed-year warning, December to January across files, multiple years, per-server state, invalid records, other time reversals and overflow at 9999 |
| `ssh` | Exact threshold and window, one second outside, earlier and simultaneous logins, other usernames, IPs and servers, IPv6 aliases, repeats, slower failures across accounts, threshold boundaries and reset after a login |
| `web` | Encoded and relative paths, SQL tutorials, markup, LDAP, XPath, server-side includes, malformed statuses, login POST and 404 windows, 2xx handling and sample length |
| `input` | LF and CRLF, UTF-8 BOM, unterminated lines, read errors, exact and exceeded line, byte and repeat budgets |
| `report` | JSON escaping, terminal control bytes, unique clients across protocols, ordering and state release |
| `cli` | Option ranges, missing inputs, Unicode paths, binary stdin, CLI and JSON output, exit codes, file preservation and a seeded comparison against exhaustive counts for 1,600 shuffled events across 100 IPs |
| `evaluation` | Confusion counts, unavailable metrics, label alignment, unknown predictions, client vs request isolation and skipped rows |

For the four screenshots, a Windows pseudoterminal ran the Release executable. Playwright captured the output in xterm.js and checked the displayed lines against redirected stdout. Severity colors were present in the interactive reports and absent under `NO_COLOR` and redirection. Help exited 0. The reports contained no ANSI escapes in redirected output or JSON. Reusing each report path exited 2 and preserved the first JSON report.

### Resource checks

A previous Windows run at `e67d0b8` fed synthetic data through binary stdin with stdout discarded. Peak working set was about 23 MiB for 200,000 distinct usernames failing from one IP, and 93 MiB for 200,000 distinct web hosts each requesting `/.env` once with status 200. A comparison run on the same web input before releasing groups during report generation reached about 145 MiB. The new rules may change memory use. These historical measurements do not set a bound. Host cardinality, path lengths, allocator behavior and the number of findings all affect the peak.

## Reproduce the public sample checks

Obtain [OpenSSH_2k.log from Loghub](https://github.com/logpai/loghub/tree/master/OpenSSH) and [NASA_Aug95_100.txt from the August 1995 archive sample](https://github.com/derwei/ScalableML/blob/master/Data/NASA_Aug95_100.txt) separately. The repository contains no input logs. From the project root, use paths to the local files.

```bat
python tests\check_samples.py cmake-build\Release\logscan.exe OpenSSH_2k.log NASA_Aug95_100.txt
```

[tests/check_samples.py](tests/check_samples.py) runs both files with default settings and fresh temporary JSON destinations. It checks exit status, JSON, CLI totals and the absence of ANSI escapes. It uses its own parsing and counting logic. It expects these specific fixtures and does not download anything.

| Input | Nonempty lines | sshd | Web | Unrecognized | Clients | Findings | Exit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Synthetic `--demo` | 40 | 11 | 29 | 0 | 5 | 5 | 1 |
| OpenSSH 2k | 2,000 | 2,000 | 0 | 0 | 25 | 11 | 1 |
| NASA August 1995 | 100 | 0 | 100 | 0 | 19 | 0 | 0 |

SHA-256 of the local inputs, including their original line endings

```text
1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f  OpenSSH_2k.log
84398ad87b763591006ece35c9b52cb9cfbe1cc5ab413fac08af4ce6af1e6eb0  NASA_Aug95_100.txt
```

### OpenSSH laboratory server

The 2,000 records contain 522 direct failure lines and two summaries of five failures each. The independent check expanded these to 532 failures. It enumerated every 300-second window starting at a failure and matched all 11 reported IPs, totals and peaks. For example, `103.99.0.122` had 46 failures with a peak of 30, and `183.62.140.253` had 286 with a peak of 147. The one accepted login did not meet the same-user threshold. The sample covers one December date, so the year-boundary tests use synthetic input.

![Complete report for the public OpenSSH sample](openssh-test.png)

### NASA HTTP access log

An independent parser counted 19 distinct first fields, 83 responses with status 200, one with 302 and 16 with 304. There were no 404 responses. The analyzer returned an empty findings array. These 100 lines do not exercise the full range of modern URLs, agents or server configurations.

![Report for the public NASA HTTP sample](nasa-test.png)

## Interpretation limits

- The synthetic demo intentionally includes a matching login. It exercises a rule and gives no estimate of the probability of compromise.
- Shared IPs, legitimate automation, scanners operated by the site owner and broken links can produce findings. Distributed activity, unsupported log formats and obfuscation can go undetected. URL normalization performs at most two percent-decoding passes.
- Repeated-message summaries have one timestamp. A missing year or zone, merged servers, clock changes and overlapping input files can distort counts. Review the [time assumptions and input limits](README.md#time-and-year-boundaries) before interpreting results.
- Treat benchmark results as regression measurements. A deployment estimate needs a fresh sample from the intended environment, independent labels and a definition of what counts as a detection. A zero false-positive count on a small sample does not guarantee the same result on a live service.
