# DFIR Log Parser & Triage Engine

A console program written in C++ that utilizes various data structures and algorithms learned throughout the semester to parse network logs, filter out trusted traffic, detect known attack patterns and traffic floods, and produce a final incident report.

## Features

- **Allowlist filtering:** removes traffic from trusted source IPs.
- **Payload inspection:** matches payloads against weighted attack signatures, such as injection attacks, C2 beaconing and directory traversal.
- **Flood detection:** identifies DoS and DDoS targets using a 60-second burst window.
- **Priority triage:** ranks the top threats by score and orders them by first-seen time.
- **Incident report:** shown on screen and saved to a text file.
- **Configurable:** supports custom allowlist and signature files.

## How it works

| Phase | Task | Data structure / algorithm |
|---|---|---|
| 1 | Read and parse logs | Doubly linked list |
| 2 | Filter allowlisted IPs | AVL tree |
| 3 | Scan payloads | Boyer-Moore (bad-character rule) |
| 4 | Profile sources and targets | Chained hash tables |
| 5 | Rank threats and build timeline | Max-heap and quicksort |

## Getting started

Requires the GCC compiler. From the project's root folder:

```bash
g++ *.cpp -o TriageEngine
./TriageEngine
```

Then select **Run Threat Analysis** and enter a log file path relative to the program's folder, for example:

```
log_files/traffic_log1.txt
```

## Supporting files

| Path | Contents |
|---|---|
| `log_files/` | Four sample logs |
| `setup_files/allowlist.txt` | Default trusted IP addresses |
| `setup_files/signatures.txt` | Default attack signatures |
| `incident_report/incident_report.txt` | Generated report (overwritten on each run) |

## Input formats

Custom files must follow these formats.

**Log file:** one entry per line.

```
YYYY-MM-DD HH:MM:SS | Source IP | Destination IP | Protocol | Payload
```

```
2026-10-26 09:46:14 | 192.168.1.116 | 10.0.0.10 | HTTP | GET /products/view?id=475 HTTP/1.1
```

**Allowlist:** one IP address per line.

```
192.168.100.1
192.168.100.2
```

**Signatures:** pattern, attack type and severity score, separated by tabs.

```
OR+1=1	SQLI	8
<script>	XSS	6
```

## Limitations

- Log files must follow the mentioned pattern.
- Only exact signature matching is used, so new or modified attacks can be missed.
- The allowlist and signature files are updated manually.
- Traffic from allowlisted sources is not inspected.
