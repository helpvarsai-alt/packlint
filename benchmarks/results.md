# packlint benchmark results

- Generated: 2026-12-23 14:20 UTC
- Tool: packlint 0.1.0
- Machine: Linux 4.19.0-gvisor x86_64, 2 logical CPUs
- Commands: `check --preset generic --format json` and `stats --json`

| Archive | Compressed (MiB) | Uncompressed (MiB) | Entries | Command | Wall time (s) | Peak RSS (MiB) | Exit |
|---|---:|---:|---:|---|---:|---:|---:|
| small | 1.4 | 2.0 | 157 | check | 0.022 | 23.4 | 0 |
| small | 1.4 | 2.0 | 157 | stats | 0.022 | 23.4 | 0 |
| medium | 16.4 | 23.9 | 1207 | check | 0.214 | 24.9 | 0 |
| medium | 16.4 | 23.9 | 1207 | stats | 0.126 | 24.9 | 0 |
| large | 87.5 | 123.9 | 5007 | check | 0.740 | 27.9 | 0 |
| large | 87.5 | 123.9 | 5007 | stats | 0.491 | 27.9 | 0 |
