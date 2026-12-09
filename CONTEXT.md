# FTL Bench

A harness for benchmarking and comparing file-transfer protocols over emulated network links.

## Language

**FTL Bench**:
The benchmark harness and repository, not a file-transfer protocol.
_Avoid_: FTL protocol

**BSR**:
The custom authenticated UDP file-transfer protocol whose delivery model is batched selective repeat and whose completion means durable file publication.
_Avoid_: FTL

**Sprint**:
The custom authenticated UDP protocol that sends the whole file set as one paced stream and repairs it from sparse receiver loss reports.

**RaptorQ**:
The custom authenticated UDP protocol that sends Sprint's stream fountain-coded with RaptorQ (RFC 6330) and repairs it with fresh repair symbols sized from the measured loss and per-block need reports, never by retransmitting particular packets.

**Symbol**:
One fixed-size piece of a RaptorQ source block: a source symbol is stream bytes, a repair symbol is a coded combination; any K distinct symbols of a block rebuild it.
_Avoid_: Packet, when meaning the coded unit

**Paced stream**:
The transport shared by Sprint and RaptorQ (`protocols/stream`): one authenticated UDP stream of the whole file set sent at a fixed rate from the first datagram, with the session lifecycle, staging and publication of each file by rename, completion (`DONE` means every file is at its final path), deadlines and the `send`/`receive` command line. It also owns where each record lies in a captured stream (`CapturedRecords`), so a stream protocol's goodput decoder only maps its own datagrams to stream bytes. A stream protocol is declared as one **Repair adapter** and contributes its own Lab integration facts (port, caveats, goodput decoder, options).

**Repair adapter**:
A stream protocol's two halves at the paced stream's seam: the sender side decides which datagram goes next and what receiver feedback means, the receiver side turns datagrams back into stream bytes and writes the feedback. Sprint's repairs the packets that loss reports name; RaptorQ's sends fresh repair symbols sized from the measured loss and need reports.

**Protocol**:
A set of wire-level behavior and transfer semantics, registered with a real upload adapter and its lab receiver.

**Protocol module**:
Any Python module that exports `PROTOCOLS`, built only from `ftlbench.api`. ftlbench finds protocol modules through the `ftlbench.protocols` entry-point group and an experiment's `protocols` list.
_Avoid_: Built-in protocol

**Default protocol set**:
The protocol module `protocols` shipped in this repository; it registers like any other protocol module.

**Implementation**:
Executable software that speaks a protocol.

**Candidate**:
A named protocol configuration in an experiment.
_Avoid_: Protocol, when referring to a configured variant

**Lab**:
The managed environment `ftlbench run` builds for every trial: sender, link and receiver network namespaces, `tc netem` shaping on the link, packet capture at both ends, an empty delivery directory and a scratch directory on the same filesystem for the receiver, and strict verification that the delivery directory holds exactly the offered files.

**Lab integration**:
The protocol-specific part of the lab for one protocol family: receiver port, real receiver, per-trial secrets, adapter endpoint options, goodput decoder, provenance and caveats. Declared on the protocol's registry entry.

**Lab host**:
Where and how one trial's link, receiver and sender actually run, behind the trial lifecycle (`ftlbench/experiments/trial.py`), which owns ordering, failure phase, cleanup errors, verification, completion metrics and the deadline. The namespaces host is the Lab described above; the local host (`ftlbench/experiments/local_host.py`) runs the real receiver and adapter as processes on loopback with no shaping and no capture, so capture-derived metrics are absent, and needs no root.

**Experiment**:
A versioned plan for comparable trials: workload, network conditions, candidates, repetitions, timeout and analysis settings. Documents reference `schemas/experiment.schema.json`.

**Scenario**:
The experiment's name as recorded on every result row.

**Trial**:
One candidate's transfer of the whole workload to a fresh, empty receiver. Trials of one repetition share a trial label and seed across candidates.

**Trial plan**:
The ordered Trials an experiment runs (`Experiment.trials()`): each repetition runs every candidate once, in an order shuffled from the experiment seed, and each planned Trial carries its run index, repetition (trial label), position and seed. Derived from the experiment alone, before any Trial runs.

**Workload**:
A planned set of generated files offered in each trial, either up front or gradually on an arrival schedule, optionally repeated as several **passes** within one protocol session.

**Result row**:
One trial's observation: candidate, protocol, settings digest, scenario, trial, status, verification, elapsed time, delivered bytes, goodput, directional wire bytes, error, and the capture-derived metrics.

**Goodput**:
Transfer payload that reached the receiver for the first time, over time; retransmitted or duplicated bytes and, where the wire format allows, protocol overhead do not count. The per-trial `goodput_Bps` is a different, coarser figure: delivered file bytes over the adapter's elapsed time.
_Avoid_: Forward rate (that is every wire byte)

**Time to delivery**:
How long after a file was offered it became whole at its final path on the receiver, including queueing and transmission but excluding time before its arrival.

**Result artifacts**:
`results.json`, `results.jsonl` and `results.csv` hold the same rows; `manifest.json` records the result schema and environment; `statistics.json` holds every number the report states.
