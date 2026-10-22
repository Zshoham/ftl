# Sprint versus RaptorQ

The [visual guide](sprint-vs-raptorq-guide.html) presents the same streaming experiments. [Sprint](sprint.md) repairs named missing packets; [RaptorQ](raptorq.md) sends fountain-coded repair symbols, budgeted from measured loss with a tail margin and topped up from block-need feedback. Both use one paced session for dynamically arriving files—not an upfront batch.

## Experiments and timing

The twelve configs in `configs/sprint-vs-raptorq/` vary one property at a time. Every config has five repetitions; pacing and block-size variants share the same workload and arrival schedule.

| Config | Varies | Link / workload |
|---|---|---|
| `loss-0.5`, `loss-3`, `loss-10`, `loss-20` | random loss in both directions | 2,000,000 B/s forward, 250,000 B/s reverse, 25 ms one-way, 200-packet queues |
| `rtt-10`, `rtt-100`, `rtt-300`, `rtt-600` | round-trip delay (ms) | 4,000,000 B/s forward, 250,000 B/s reverse, 1% loss both ways |
| `reverse-starved` | feedback path | 2% forward loss; 4,000 B/s reverse with 30% loss and a 20-packet queue |
| `overshoot` | pacing error | 2,000,000 B/s bottleneck, 50-packet queue, no random loss; exact-rate and 30%-too-fast candidates |
| `lossy-small-files` | arrival-to-publication latency | 150 files: 25 passes of six sizes from 0 to 64 KiB; 2,500,000 B/s, 25 ms one-way, 3% loss |
| `bulk-fast` | datagram size | eight 32 MiB files, 125,000,000 B/s (1 Gbit/s), 1 ms one-way, 0.1% loss; eight-fragment and single-frame candidates; 180 s timeout |

All sweep configs except `lossy-small-files` and `bulk-fast` carry the standard 1,900,544 B mixed workload, including `overshoot`. The loss, RTT and feedback sweeps include `raptorq-k256` alongside default 1,024-symbol blocks; the small-file experiment also includes `raptorq-k128`. Except for the pacing-error experiment, candidates are paced at the forward bottleneck. Single-frame RaptorQ symbols are **1,416 B**; eight-fragment symbols are **11,776 B**. The streaming DATA header is 51 B; fixed-input sizes 1,432/11,792 B are not these benchmark settings.

The six standard scenarios are separate **Sprint/RaptorQ-only views** of `configs/*.json`, preserving their original three or five repetitions, workload, links and settings. They are not fresh all-nine-protocol runs. Their saved normalized `experiment.json` files record the exact selected candidates.

### Producer policy

For forward rate `R`, the reference payload rate is `0.95 × R`, except in both small-file configs, where it is `0.80 × R`. With mean file size `M`, set `T = M / reference_rate`, `interval_s = 0.9 × T`, `stddev_s = 0.5 × T`, `size_scaled: true`, and arrival `seed: 4`, independently of content seed 42. Each gap scales by the **previous file's size** relative to `M`; the normal sample is clamped at zero. Empty files add no gap. The first file is available immediately.

This producer clock does not wait for transfer completion. Loss and RTT sweeps at the same forward rate keep identical arrivals; slower candidates can remain backlogged. Jitter creates opportunities for idle gaps, not a guarantee that every candidate sees them. `elapsed_s` includes production time. Per-file latency runs from **scheduled arrival to publication**, including backlog; it is not publication time measured from trial start. Small-file P50/P95 values below are medians of the per-trial latency quantiles.

Sprint keeps emitted packet byte bounds immutable, including short tails: later arrivals do not fill old tails. SETUP with `FLAG_OPEN=2` advertises a growing packet count, sealed when input closes. DONE requires producer closure and delivery. RaptorQ partitions each ready arrival batch independently into blocks; SETUP `FLAG_STREAM=2` advertises a growing block count and `FLAG_FINAL=4` seals it. Connections, decoder/state and repair/probe feedback remain alive across idle gaps.

## Reproduction and evidence

The fresh run index is [`suite.json`](../results/sprint-vs-raptorq-streaming/suite.json), with sweep evidence under `results/sprint-vs-raptorq-streaming/sweeps/NAME` and standard evidence under `results/sprint-vs-raptorq-streaming/standard/NAME`. The saved experiment, workload, trial timelines, telemetry and statistics are the source of the comparison—not the older upfront result directories.

Run in a new output root; ftlbench requires each output directory not to exist:

```bash
for f in configs/sprint-vs-raptorq/*.json; do
  ftlbench run --experiment "$f" \
    --output "results/sprint-vs-raptorq-streaming-rerun/sweeps/$(basename "$f" .json)"
done

# These saved configs select only Sprint/RaptorQ, retaining standard repetitions.
for f in results/sprint-vs-raptorq-streaming/standard/*/experiment.json; do
  name=$(basename "$(dirname "$f")")
  ftlbench run --experiment "$f" \
    --output "results/sprint-vs-raptorq-streaming-rerun/standard/$name"
done
```

Only bulk raw captures and receiver payloads are pruned after complete verification and analysis to fit local disk. Their capture fields are explicitly null; timelines, logs, telemetry, source files, workload, statistics and retention notes remain. Old result directories are untouched.

## Reading the measurements

All **230/230 actual namespace trials verified** across 18 fresh runs. Elapsed values are candidate medians. The displayed paired delta is **RaptorQ − Sprint**, divided by the fixed Sprint median elapsed and expressed as a percentage; negative means RaptorQ is faster. The interval is the saved paired-mean 95% bootstrap CI under the same normalization. A reversed stored pair requires negating the estimate and swapping/negating CI endpoints. The paired mean is not the difference of the displayed medians. Forward-wire overhead compares median forward bytes; reverse bytes and repair bytes are medians. These are measured runs on one host, not CPU or memory benchmarks.

### Twelve sweeps, fourteen variant pairs

Every row has five paired repetitions. Links lead to the corresponding fresh report; its saved statistics and trial records retain full precision.

| Experiment | Sprint s | RaptorQ s | RaptorQ − Sprint [95% CI] | Extra forward wire | Reverse B (Sprint / RaptorQ) |
|---|---:|---:|---:|---:|---:|
| [loss-0.5](../results/sprint-vs-raptorq-streaming/sweeps/loss-0.5/report.html) | 1.229 | 1.231 | −0.87% [−2.55, +0.22] | +3.6% | 2,085 / 2,258 |
| [loss-3](../results/sprint-vs-raptorq-streaming/sweeps/loss-3/report.html) | 1.271 | 1.235 | −3.63% [−6.96, −0.99] | +4.8% | 4,378 / 3,577 |
| [loss-10](../results/sprint-vs-raptorq-streaming/sweeps/loss-10/report.html) | 1.291 | 1.259 | −3.19% [−5.37, −1.68] | +5.6% | 7,437 / 4,223 |
| [loss-20](../results/sprint-vs-raptorq-streaming/sweeps/loss-20/report.html) | 1.506 | 1.404 | −7.32% [−13.11, −3.13] | +4.6% | 12,347 / 4,962 |
| [rtt-10](../results/sprint-vs-raptorq-streaming/sweeps/rtt-10/report.html) | 0.598 | 0.601 | −0.10% [−1.20, +0.81] | +4.2% | 1,671 / 1,657 |
| [rtt-100](../results/sprint-vs-raptorq-streaming/sweeps/rtt-100/report.html) | 0.773 | 0.693 | −10.91% [−12.15, −9.77] | +5.1% | 2,663 / 1,965 |
| [rtt-300](../results/sprint-vs-raptorq-streaming/sweeps/rtt-300/report.html) | 1.175 | 0.893 | −29.38% [−40.33, −23.39] | +5.8% | 4,648 / 2,561 |
| [rtt-600](../results/sprint-vs-raptorq-streaming/sweeps/rtt-600/report.html) | 1.783 | 1.193 | −32.93% [−34.98, −31.24] | +5.6% | 7,807 / 3,330 |
| [reverse-starved](../results/sprint-vs-raptorq-streaming/sweeps/reverse-starved/report.html) | 1.351 | 1.254 | −6.78% [−11.13, −3.68] | +4.3% | 4,038 / 3,310 |
| [overshoot, exact rate](../results/sprint-vs-raptorq-streaming/sweeps/overshoot/report.html) | 1.226 | 1.305 | +5.23% [+2.74, +6.50] | +3.7% | 1,768 / 2,258 |
| [overshoot, 30% above rate](../results/sprint-vs-raptorq-streaming/sweeps/overshoot/report.html) | 1.240 | 1.237 | +0.25% [−0.29, +1.29] | +8.5% | 11,214 / 4,089 |
| [lossy-small-files](../results/sprint-vs-raptorq-streaming/sweeps/lossy-small-files/report.html) | 1.339 | 1.427 | +6.52% [+6.30, +6.74] | +12.0% | 5,220 / 7,114 |
| [bulk-fast, eight fragments](../results/sprint-vs-raptorq-streaming/sweeps/bulk-fast/report.html) | 2.448 | 2.460 | +0.42% [−0.04, +0.88] | +0.3% | 9,157 / 8,580 |
| [bulk-fast, single frame](../results/sprint-vs-raptorq-streaming/sweeps/bulk-fast/report.html) | 3.100 | 3.405 | +10.13% [+8.49, +12.38] | +1.2% | 10,483 / 31,185 |

### Six standard scenarios, Sprint/RaptorQ only

`lan` retains five repetitions; each other scenario retains three. These measurements do not replace the README's explicitly historical all-nine runtime estimates.

| Scenario | Sprint s | RaptorQ s | RaptorQ − Sprint [95% CI] | Extra forward wire | Reverse B (Sprint / RaptorQ) |
|---|---:|---:|---:|---:|---:|
| [lan](../results/sprint-vs-raptorq-streaming/standard/lan/report.html) | 0.198 | 0.196 | −1.39% [−1.75, −1.16] | +8.9% | 476 / 506 |
| [broadband](../results/sprint-vs-raptorq-streaming/standard/broadband/report.html) | 1.917 | 2.022 | +5.61% [+5.38, +5.93] | +14.9% | 2,778 / 2,875 |
| [small-files](../results/sprint-vs-raptorq-streaming/standard/small-files/report.html) | 1.258 | 1.443 | +16.31% [+14.18, +20.11] | +16.2% | 2,123 / 6,940 |
| [lossy-radio](../results/sprint-vs-raptorq-streaming/standard/lossy-radio/report.html) | 2.482 | 2.441 | −0.97% [−2.07, +0.74] | +4.7% | 5,715 / 5,347 |
| [long-haul](../results/sprint-vs-raptorq-streaming/standard/long-haul/report.html) | 1.830 | 1.201 | −32.77% [−34.36, −30.42] | +5.2% | 4,413 / 2,208 |
| [streaming](../results/sprint-vs-raptorq-streaming/standard/streaming/report.html) | 1.232 | 1.248 | +1.23% [+1.22, +1.25] | +3.2% | 1,361 / 1,776 |

## What the streaming results support

- **Long RTT remains RaptorQ's strongest result.** Its paired elapsed advantage rises from no established winner at 10 ms to 10.9%, 29.4% and 32.9% at 100/300/600 ms; standard `long-haul` agrees at 32.8%. At 600 ms, median per-trial P95 file latency is 445.6 ms versus Sprint's 1,039.9 ms.
- **Random loss and constrained feedback still favor RaptorQ, but not uniformly.** Loss 3/10/20% gives 3.6/3.2/7.3% paired elapsed improvements, so the loss trend is not monotonic. `loss-0.5` and standard `lossy-radio` have intervals spanning zero. `reverse-starved` improves by 6.8%, with 3,310 versus 4,038 reverse bytes. At 20% loss RaptorQ uses about 60% fewer reverse bytes, but at 0.5% it uses more.
- **Sprint wins these small-file streams.** RaptorQ is 6.5% slower in the lossy case and 16.3% slower in the standard small-file scenario, with more forward and reverse traffic. Arrival-to-publication quantiles also favor Sprint; this is not the old upfront-batch latency result.
- **There is no universal clean-link winner.** Sprint wins exactly paced `overshoot`, `broadband` and standard `streaming`; RaptorQ wins this LAN run by 1.4%. At 30% excessive pacing the paired elapsed CI spans zero, despite RaptorQ using fewer reverse bytes; that is not evidence that excessive pacing is safe.
- **Datagram size matters in this bulk run.** Eight-fragment elapsed has no established winner; single-frame RaptorQ is 10.1% slower and sends 31,185 versus 10,483 reverse bytes. Both single-frame candidates finish later than their eight-fragment variants. These observations do not establish CPU cost as the cause or justify fragmentation on other loss patterns.
- **Speed costs forward bytes here.** RaptorQ sends more median forward bytes in every displayed pair, from 0.3% to 16.2%. For example, its median repair payload at `rtt-600` is 106,200 B versus Sprint's 21,555 B. Decide between elapsed, publication latency and wire budget rather than treating one as a proxy for the others.

### Small-file publication latency

Values are **medians of per-trial arrival-to-publication quantiles**, in milliseconds—not absolute publication clocks.

| Scenario / candidate | P50 ms | P95 ms |
|---|---:|---:|
| lossy-small-files / Sprint | 101.7 | 177.1 |
| lossy-small-files / RaptorQ | 127.5 | 249.4 |
| lossy-small-files / RaptorQ k128 | 126.9 | 247.4 |
| standard small-files / Sprint | 44.6 | 103.5 |
| standard small-files / RaptorQ | 144.2 | 249.4 |

### Block size under arrivals

A configured block limit is a maximum, not a promise to wait for that many symbols: RaptorQ partitions each ready arrival batch independently. Reducing the limit therefore does not necessarily change every block. All block-size variants are shown below; pairs are **default / smaller** (k256 in the nine mixed-workload sweeps, k128 in the small-file sweep). These are descriptive medians, not paired significance claims.

| Experiment | Elapsed s | P95 file latency ms | Repair payload B |
|---|---:|---:|---:|
| loss-0.5 | 1.231 / 1.231 | 309.4 / 307.4 | 55,224 / 58,056 |
| loss-3 | 1.235 / 1.234 | 314.7 / 321.5 | 130,272 / 138,768 |
| loss-10 | 1.259 / 1.261 | 345.5 / 343.2 | 311,520 / 314,352 |
| loss-20 | 1.404 / 1.419 | 447.5 / 448.4 | 560,736 / 563,568 |
| rtt-10 | 0.601 / 0.601 | 148.9 / 148.4 | 77,880 / 82,128 |
| rtt-100 | 0.693 / 0.692 | 194.7 / 203.1 | 96,288 / 100,536 |
| rtt-300 | 0.893 / 0.894 | 302.2 / 295.3 | 110,448 / 116,112 |
| rtt-600 | 1.193 / 1.193 | 445.6 / 444.6 | 106,200 / 107,616 |
| reverse-starved | 1.254 / 1.255 | 325.1 / 325.9 | 100,536 / 107,616 |
| lossy-small-files | 1.427 / 1.428 | 249.4 / 247.4 | 379,488 / 387,984 |

Smaller blocks increase median repair payload in every listed case, without consistently lowering elapsed or P95 latency. In the small-file sweep, k128 reduces P95 by only about 2 ms while increasing repair payload from 379,488 to 387,984 B; it does not recover Sprint's 177.1 ms P95. These streaming measurements do not support the old blanket advice that small blocks solve small-file latency.

## Limits

The lab models independent random loss and preserves order; it does not measure burst loss or reordering. Results cannot establish their effects. Receiver memory and CPU utilization are not measured, and elapsed differences do not isolate coding cost, pacing, queueing or scheduler effects. Five sweep repetitions and three/five standard repetitions give limited precision: an interval crossing zero does not establish a winner. Production gaps also make total elapsed a different objective from individual-file latency.

Two bulk trials had kernel capture drops: eight-fragment RaptorQ trial 2 lost 21,699 packets at the receiver tap, while single-frame Sprint trial 4 dropped 81/38 packets at the sender/receiver taps. In the former, 23,212 apparent unmatched forward frames contrast with 211 actual netem drops: capture loss is not protocol loss. Capture-derived loss, idle and byte counters from these traces require caution; they cannot establish CPU causes or large protocol packet-loss rates. Elapsed times, publication timelines and SHA-verified delivery remain observed; all payload verifications passed. Exact capture-drop evidence is retained in the trial notes.
