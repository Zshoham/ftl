# ftlbench

`ftlbench` benchmarks and compares file-transfer protocols under controlled network conditions.

An experiment document names a set of generated files, a set of candidate protocol configurations and the link between sender and receiver (rate, one-way latency, loss and queue size in each direction). Files can be offered up front or released gradually on a seeded arrival schedule. `ftlbench run` transfers the files with every candidate's real implementation, repeatedly, each trial in fresh Linux network namespaces with `tc netem` shaping the link, captures both ends of the link, verifies every received file by SHA-256, and writes the raw results, statistics and a self-contained HTML report.

Protocols are plugins. The default set in `protocols/` (HTTP, rsync, SCP, FTP, Kermit, three UDP reliability strategies, Sprint and RaptorQ) is installed alongside ftlbench and registers the same way any other protocol package does; your own protocols can live anywhere (see [Protocols](#protocols)).

## Requirements

- Linux with unprivileged user and network namespaces, and `unshare`, `ip`, `tc`, `tcpdump`, `ethtool` and `sh` on `PATH`.
- Python 3.11 or newer.
- rsync and SCP candidates additionally need `ssh`, `scp`, `rsync` and `ssh-keygen`; FTP, rsync and SCP receivers and both RaptorQ endpoints need the `lab` extra (`paramiko`, `pyftpdlib`, `raptorq`).
- Kermit candidates need the native C-Kermit `kermit` executable for both sender and receiver.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[lab]'   # ftlbench and the default protocol set
```

The Python extra does not install the operating-system commands; install those with the host package manager (or use the included `devenv.nix`).

## Quick start

```bash
ftlbench run --experiment configs/lan.json --output results/lan
```

Each finished trial prints one progress line; the command ends with the path of `results/lan/report.html`. The output directory must not exist, and the command exits nonzero if any trial failed.

## Scenarios

`configs/` holds six streaming scenarios, each running all ten default protocols. Four share one mixed workload, 1,900,544 B in 14 files (a 1 MiB archive, four 200 KiB photos, eight 4 KiB notes and an empty file), so they compare the same offered workload across networks; `small-files.json` changes the workload instead.

| Config | Scenario | Forward / reverse link | Latency (one way) | Loss | Historical batch run time |
|---|---|---|---|---|---|
| `lan.json` | baseline: protocol and CPU overhead on a fast, clean network | 12,500,000 / 12,500,000 B/s | 0.5 ms | 0% | ~2 min |
| `broadband.json` | upload over a home connection | 1,250,000 / 6,250,000 B/s | 15 ms | 0.1% | ~5 min |
| `lossy-radio.json` | heavy random loss | 1,000,000 / 250,000 B/s | 40 ms | 3% | ~15 min |
| `long-haul.json` | long-delay satellite path with a very narrow return channel | 4,000,000 / 8,750 B/s | 300 ms | 1% | ~20 min |
| `small-files.json` | per-file cost: 25 passes of six files from 0 to 64 KiB (2,726,400 B in 150 files) | 2,500,000 / 2,500,000 B/s | 25 ms | 0.01% | ~10 min |

These run-time estimates were measured with the earlier upfront workloads and nine-protocol set, before Kermit was added; they are not measurements of Kermit or the current ten-protocol arrival schedules. In that run every trial verified except one: on `long-haul.json` stop-and-wait needs a 600 ms round trip per 1,200-byte datagram and cannot deliver the workload within the 180 s timeout, so it is recorded as a timeout. Streaming does not remove that limitation.

The datagram protocols have no congestion control, so each scenario tunes them to its link. The reliable family (stop-and-wait, selective repeat, BSR) sends 1,200-byte payloads at about 95% of the forward rate, keeps its feedback within the return channel (4,000 B/s on `long-haul.json`) and uses a retry timeout above the round trip. Sprint and RaptorQ are paced at the forward rate; on the lossy links they use single-frame datagrams (Sprint `payload_bytes` 1437, RaptorQ `symbol_bytes` 1416), where losing one of eight fragments would lose a whole datagram, and on the others eight-fragment ones (Sprint's default, RaptorQ `symbol_bytes` 11776 with `max_block_symbols` 704). These RaptorQ sizes include its streaming header. The TCP protocols run with their defaults. Copy a config and change its `network` to explore other conditions; retune the datagram protocols and arrival intervals when you do.

`configs/sprint-vs-raptorq/` holds twelve further streaming experiments that run only Sprint and RaptorQ while varying one link property at a time: loss, round trip, feedback path, pacing error, small files under loss, and packet rate. [docs/sprint-vs-raptorq.md](docs/sprint-vs-raptorq.md) compares fresh dynamically arriving-file measurements, including Sprint/RaptorQ-only views of all six standard scenarios; [docs/sprint-vs-raptorq-guide.html](docs/sprint-vs-raptorq-guide.html) is the self-contained visual guide to those streaming results.

All eighteen configs scale arrival gaps by the previous file's size. For forward rate `R`, their reference transfer estimate is `T = mean_file_bytes / (0.95 × R)`, allowing roughly 5% framing overhead. Both small-file configs instead use `0.80 × R`, reserving more capacity for partial datagrams and per-record control traffic; the same allowance applies with and without loss. They set `interval_s = 0.9 × T`, `stddev_s = 0.5 × T`, `size_scaled: true`, and arrival `seed: 4`, independently of the unchanged content seed. The nominal mean is 10% earlier than transmission; about 42% of normal samples exceed the reference transfer time, giving occasional idle opportunities alongside overlapping arrivals. Clamping negative gaps to zero makes the expected gap about `0.907 × T`. The checked seeded schedules contain both overlap and idle opportunities against this reference estimate.

This is a common producer schedule, not feedback from any candidate. Loss, latency, connection overhead and codec cost can keep slower candidates backlogged; idle time is not guaranteed for every protocol. Loss and RTT sweeps with the same forward rate retain the same arrivals rather than hiding their penalty by slowing the producer. Empty files add no gap. `streaming.json` repeats its three-file set four times; `bulk-fast.json` now offers eight 32 MiB files so it exercises arrivals rather than one upfront file.

## Experiment documents

```json
{
  "$schema": "../schemas/experiment.schema.json",
  "schema_version": 3,
  "name": "Reliable strategies over a constrained link",
  "seed": 42,
  "repetitions": 3,
  "timeout_s": 30,
  "workload": {
    "files": [
      {"path": "payload.bin", "size_bytes": 262144},
      {"path": "small/empty", "size_bytes": 0}
    ]
  },
  "candidates": [
    {"name": "bsr-1k", "protocol": "bsr", "settings": {"payload_bytes": 1024, "retry_timeout_s": 1}},
    {"name": "rsync", "protocol": "rsync", "settings": {}}
  ],
  "network": {
    "forward": {"rate_Bps": 1000000, "latency_ms": 20, "loss_percent": 0.1, "queue_packets": 1000},
    "reverse": {"rate_Bps": 125000, "latency_ms": 20, "loss_percent": 0.1, "queue_packets": 1000}
  },
  "analysis": {"confidence": 0.95, "resamples": 2000, "seed": 0}
}
```

An optional top-level `"protocols": ["../my_protocols/proto.py", "my_package.protocols"]` loads further protocol modules by path (relative to the experiment file) or module name, in addition to the installed ones.

- `schema_version` must be `3`. Unknown keys anywhere are rejected before any output exists.
- Candidate `name` values are result labels and must be unique; `protocol` selects a discovered protocol; `settings` are that protocol's tunable settings (`ftlbench protocols` lists them).
- Workload paths are relative POSIX paths. Absolute paths, `.`/`..`, backslashes, control characters, duplicates and file/directory overlaps are rejected.
- File bytes are generated deterministically from the experiment seed, path and block index, so every candidate receives identical content.
- Optional `workload.passes` (default 1) offers the file set that many times in one protocol session, pass N under `pass-N/` (zero-padded, e.g. `pass-07/small/empty`) with its own content. Setup and teardown are paid once, so longer runs measure steady-state behavior, including repeated small files, instead of connection setup.
- Optional `workload.arrivals` releases files in declared order across all passes; omit it to offer the complete workload immediately. The first file arrives at time zero. `interval_s` is a positive inter-arrival interval; `stddev_s` defaults to zero (fixed intervals). A positive standard deviation samples seeded normal gaps, clamping negative samples to zero. `size_scaled: true` multiplies both by the previous file's size divided by the mean workload file size, including across passes; at least one file must be nonempty. Optional arrival `seed` defaults to the experiment seed but can vary timing without changing file content. Every candidate and repetition uses the same schedule, independent of transfer completion.
- `rate_Bps` is bytes per second, `latency_ms` one-way delay, `loss_percent` packet loss and `queue_packets` the queue capacity of that direction. Omitted fields default to 1,000,000 B/s, 20 ms, 0% loss and 1,000 packets.
- `timeout_s` (default 60) bounds one candidate transfer. Every repetition runs each candidate once, in an order shuffled from the seed.

The `$schema` property enables editor and `check-jsonschema` validation:

```bash
check-jsonschema --schemafile schemas/experiment.schema.json configs/*.json
```

`schemas/experiment.schema.json` and `schemas/protocols/` are generated by `ftlbench schema --module protocols`: the experiment schema from the declarations the experiment parser validates with, the protocol schemas from the default protocol set. Runtime validation uses the same declarations and is authoritative for protocols from other modules and for rules a schema cannot express (unique candidate names, overlapping paths, streaming capability, arrival timing).


### Streaming arrivals

```json
"workload": {
  "files": [
    {"path": "photo.jpg", "size_bytes": 262144},
    {"path": "note.txt", "size_bytes": 1024},
    {"path": "empty", "size_bytes": 0}
  ],
  "passes": 4,
  "arrivals": {"interval_s": 0.083105684, "stddev_s": 0.046169825, "size_scaled": true, "seed": 4}
}
```

This offers twelve files over one trial, not four receiver-confirmed batches. The arrival clock keeps running while earlier files transfer, so slow senders build a backlog; an empty queue is idle, not finished. The trial ends only after the final scheduled arrival and delivery of every file. `timeout_s` includes production gaps and must exceed the final arrival with room to drain the queue.

HTTP and FTP retain their connections; the reliable UDP family, Sprint and RaptorQ admit arrivals into one ongoing session. Sprint and RaptorQ use appendable stream metadata and require updated receivers. rsync and SCP cannot append inputs to an already-running native command: they run the currently ready backlog in successive commands over one authenticated SSH ControlMaster connection, without reconnecting for each arrival. Kermit likewise sends the currently ready backlog as one native multi-file transaction (`ADD SEND-LIST`, then `SEND`) per sender process, keeping one UDP carrier endpoint across arrival gaps and a persistent native receiver server. Those native process and transfer-command boundaries remain part of the measured cost.

Source bytes are generated before trials for reproducibility; adapters receive only released queue entries, not a filesystem watcher. `workload.json` records each file's scheduled `arrival_s`, and `timeline.json` records its `offered_s` and publication time. The report's per-file delivery chart and `completion_*` metrics measure **arrival to publication**, including queueing but excluding time before the file exists in the workload. `elapsed_s` and `goodput_Bps` still include production gaps; goodput can therefore be producer-limited rather than link-limited.

Publication timing uses the delivered file's filesystem change timestamp. Very short gaps can be below that clock's effective precision: the LAN smoke observed arrival-to-publication offsets as low as −0.235 ms for tiny files. Do not interpret sub-millisecond delivery differences as precise latency measurements.

## Protocols

ftlbench discovers protocol modules (any module exporting `PROTOCOLS`) from installed packages' `ftlbench.protocols` entry points and from an experiment's `protocols` list. The default set:

| Protocol | Implementation |
|---|---|
| `http` | HTTP PUT over one keep-alive connection to a streaming sink |
| `rsync` | the real `rsync` client over `ssh` against a Paramiko server running `rsync --server` |
| `scp` | the real `scp -O` (legacy protocol) client against the same server running `scp -t` |
| `ftp` | Python `ftplib` against `pyftpdlib`, passive mode, one data connection per file |
| `kermit` | native C-Kermit sender and receiver exchanging unchanged Kermit packets over an intentionally unreliable UDP carrier, binary transfers, literal relative names and FAST (`-Q`) window/CRC tuning; no candidate settings |
| `stop-and-wait`, `selective-repeat`, `bsr` | authenticated UDP transfer with durable publication; one reliability strategy each (BSR: batched selective repeat with range ACKs); settings `reliable-options` |
| `sprint` | one paced, authenticated UDP stream of the whole file set, repaired from sparse receiver loss reports; settings `sprint-options` |
| `raptorq` | the same paced stream fountain-coded with RaptorQ (RFC 6330): repair symbols sized from the measured loss and round trip, topped up from per-block need reports; settings `raptorq-options` |

The [official C-Kermit tutorial](https://www.kermitproject.org/ckututor.html#options) documents the binary (`-i`), literal-name (`-P`) and FAST (`-Q`) options; the [official packet reference](https://www.kermitproject.org/kpackets.html) describes Kermit framing, negotiation and block checks. C-Kermit attaches to a local descriptor (`-F`, backed by an AF_UNIX socketpair); the lab carrier, not C-Kermit itself, provides UDP transport. Each UDP datagram contains exactly one unchanged native Kermit packet, from SOH through CR, with no carrier headers. The carrier adds no reliability, acknowledgments, retries or reordering: C-Kermit owns windowing, ACK/NAK, checksums and retransmissions, so lab loss reaches the native protocol rather than a reliable transport underneath it. This is not a claim of standard or native C-Kermit UDP support, nor a Python reimplementation of Kermit.

Both endpoints explicitly use `set reliable off`, `set streaming off`, `set transfer locking-shift off` and `set prefixing minimal`: the carrier is 8-bit transparent and CRC-16 guards every packet, so only the control characters C-Kermit itself requires are prefixed (`set prefixing none` corrupts files after retransmission and is not used). `set protocol kermit {} {} {}` stops the local-mode sender from typing an auto-upload command at the already-running server and sleeping 400 ms before every transaction. FAST tuning retains a 30-packet window and type-3 CRC block checks, while send and receive packet lengths are capped at a negotiated 1,400 bytes. A long frame adds at most eight bytes to that length, keeping each UDP datagram within the lab's 1,500-byte MTU without IP fragmentation.

Send and advertised receive timeouts are one second, C-Kermit's minimum, and the sender timeout is fixed: every scenario's round trip is below one second, and the default dynamic timeout backs off to two or three seconds after losses even on a short path. Packet loss is repaired by C-Kermit, not by the UDP carrier. Kermit ACKs are selective rather than cumulative, so a lost ACK for the oldest packet in the window still stalls the sender for one timeout; that is native protocol behavior.

Kermit's capture-derived goodput counts decoded `D`-packet file payload, excluding control packets, framing and byte quoting, and deduplicating retransmissions rather than counting TCP payload. Its isolated lab receiver is plaintext, confines files to the delivery root, permits uploads and directory creation/navigation, and writes files in place rather than atomically publishing them.

`ftlbench protocols` lists every discovered protocol, the module that defines it, its settings and its lab receiver (`--load PATH` adds an unpackaged module, `--json` adds ports, required tools and Python modules). Sprint and RaptorQ pace at a fixed `rate_Bps` without congestion control, so the rate must match the bottleneck; Sprint's default datagrams span eight IPv4 fragments, which suits low-loss links only. [docs/sprint.md](docs/sprint.md) and [docs/raptorq.md](docs/raptorq.md) describe the protocols and how to tune them.

## Results

Every run directory contains:

- `experiment.json`: the normalized, complete experiment, including the modules that defined its candidates' protocols; `workload.json`: every generated file with its SHA-256.
- `manifest.json`: creation time, kernel, Python, tool and library versions, source hashes, reproduction command and measurement caveats; `source/`: the exact ftlbench package and every protocol module the candidates used, so `PYTHONPATH=source ftlbench run --experiment experiment.json ...` reproduces the setup from the run directory; `requirements.txt`: dependency versions.
- `results.jsonl` (appended as trials finish), `results.json`, `results.csv`: one row per trial.
- `statistics.json`, `summaries.csv`, `comparisons.csv`: per-candidate summaries (unit from the metric catalog, mean, bootstrap interval, median, quartiles, outlier trials, per-trial observations) and matched-trial differences between candidates; `summary.json`: planned and completed trials and any abort reason.
- `report.html`: the self-contained report.
- `trials/NNNN-<candidate>/`: logs, exact shaping commands (`shaping.log`), `tc` qdisc state of each direction, environment facts, the received files (`receiver/`), `traffic.pcap` (sender end), `receiver.pcap` (receiver end) and `timeline.json`.
  The directory suffix replaces unsafe characters with `_`; if the name would exceed 255 bytes, the directory uses the trial index alone. Result rows keep the original candidate label.

Each trial's receiver writes into `receiver/`, which the lab creates empty. A second empty directory on the same filesystem, `receiver-scratch/`, is the receiver's own space for staging files before publishing them by rename and for any protocol state; the lab removes it after the trial. A trial verifies only if `receiver/` then holds exactly the offered files, with matching sizes and SHA-256 digests, and nothing else: no extra file, directory or symlink.

Every row carries the candidate, protocol, a SHA-256 of its settings, trial, status, verification, `elapsed_s` (the upload adapter's wall time, excluding lab setup and verification), `delivered_bytes`, `goodput_Bps` (delivered bytes over elapsed time, verified trials only) and `error`; failed rows add `failure_phase` (`transfer`, `verify` or `infrastructure`). From the two captures each row adds:

- `forward_wire_bytes`/`forward_frames` and `reverse_wire_bytes`/`reverse_frames`: what each side transmitted, before emulated loss, retransmissions included.
- `*_lost_frames`/`*_lost_bytes`: frames recorded as sent but missing from the receiving capture after the link drained. This estimates link loss: a capture can miss delivered frames. `*_netem_drops` are the emulator's independent drop counters. `other_frames` counts captured frames that are not trial traffic and should be zero: IPv6 is disabled and ARP replaced by static neighbours in every namespace.
- `setup_s` (first flow frame until 5% of forward bytes arrived), `bulk_s` (5% to 95%), `tail_s` (95% to the last flow frame) and `max_idle_gap_s`.
- `forward_duplicate_bytes` and per-file time to delivery (`completion_mean_s`, `_p50_s`, `_p95_s`, `_p99_s`), from scheduled availability to publication (adapter start for upfront workloads). Protocol goodput decoders measure TCP payload deduplicated by sequence number (FTP counts only its data connections), Kermit decoded `D`-packet file bytes with repeats deduplicated and control/framing/quoting excluded, BSR and Sprint file bytes without their framing, and RaptorQ decoding progress (a block's n-th distinct symbol counts as its n-th symbol of file bytes until the block has K).

Protocols add declared telemetry as `proto.*` fields (for example `proto.repair_payload_bytes`). Metric names, units and meanings are defined once in `ftlbench/metrics.py`.

The report opens with the configured conditions and a goodput distribution per candidate (every trial, quartiles, median, mean and interval), then per-file delivery times, each trial's setup, bulk and tail phases on a shared clock with an interactive timeline explorer, paired differences between candidates, wire overhead split into lost bytes, duplicate payload and framing, and per-direction frame loss. Trial records, the workload, provenance and method notes are in appendices. Only the timeline explorer needs JavaScript; it is inlined, so the report works offline.

The captures contain real wire bytes. The FTP lab password is unique to one trial but readable in both captures because FTP is plaintext.

## Writing a protocol

A protocol module exports `PROTOCOLS`: entries pairing a real upload adapter with its lab receiver integration, declared settings and optional telemetry, built only from `ftlbench.api`. Name it in an experiment's `protocols` list, or package it with an `ftlbench.protocols` entry point. See [docs/adding-protocols.md](docs/adding-protocols.md).

## Development

```bash
python -m unittest discover -s tests -t .                        # default suite
FTLBENCH_TEST_LAB=1 python -m unittest tests.test_comparison_lab  # real namespaces, every protocol
python -m ftlbench schema --module protocols --check               # generated schemas up to date
```
