# Sprint versus RaptorQ

A visual walkthrough of both protocols, with diagrams and charts of these results, is in [sprint-vs-raptorq-guide.html](sprint-vs-raptorq-guide.html).

[Sprint](sprint.md) and [RaptorQ](raptorq.md) send the same paced record stream and differ only in how they repair it. Sprint retransmits the packets a loss report names. RaptorQ sends fresh fountain-coded repair symbols: for the measured loss up front, with an extra margin near the end of the transfer, and more when a block reports a shortfall. `configs/sprint-vs-raptorq/` holds twelve experiments that vary one link property at a time, so each one isolates a single strength or weakness:

| Config | Varies | Link |
|---|---|---|
| `loss-0.5`, `loss-3`, `loss-10`, `loss-20` | random loss, both directions | 2,000,000 B/s forward, 250,000 B/s back, 25 ms, 200-packet queues |
| `rtt-10`, `rtt-100`, `rtt-300`, `rtt-600` | round trip (ms) | 4,000,000 B/s forward, 250,000 B/s back, 1% loss both ways |
| `reverse-starved` | feedback path | 2% forward loss; 4,000 B/s back at 30% loss, 20-packet queue |
| `overshoot` | mis-set pacing rate | 2,000,000 B/s bottleneck, 50-packet queue, no random loss; each protocol paced exactly and 30% too fast |
| `lossy-small-files` | per-file delivery | 25 passes of six files from 0 to 64 KiB (150 files), 2,500,000 B/s, 25 ms, 3% loss |
| `bulk-fast` | CPU per packet | one 32 MiB file at 125,000,000 B/s (1 Gbit/s), 1 ms, 0.1% loss; eight-fragment and single-frame datagrams |

All but `overshoot`, `lossy-small-files` and `bulk-fast` carry the 1,900,544 B mixed workload of `configs/`. Both protocols are paced at the bottleneck and use single-frame datagrams, except where the experiment varies that; the sweeps add `raptorq-k256`, which uses 256-symbol blocks. Every experiment runs five repetitions:

```bash
for f in configs/sprint-vs-raptorq/*.json; do
  ftlbench run --experiment "$f" --output "results/sprint-vs-raptorq/$(basename "$f" .json)"
done
```

## Results

Median `elapsed_s`, the paired mean difference RaptorQ − Sprint relative to Sprint's median with its 95% bootstrap interval (negative: RaptorQ is faster), RaptorQ's extra forward wire bytes, and reverse wire bytes. One run on one host; every trial verified.

| Experiment | Sprint s | RaptorQ s | RaptorQ − Sprint | Forward wire | Reverse B (Sprint / RaptorQ) |
|---|---:|---:|---:|---:|---:|
| loss-0.5 | 1.100 | 1.080 | −1.8% [−8.9, +4.6] | +0.8% | 1,606 / 1,362 |
| loss-3 | 1.139 | 1.103 | −3.5% [−4.7, −2.3] | +0.8% | 3,809 / 3,047 |
| loss-10 | 1.324 | 1.189 | −9.3% [−12.5, −6.1] | +1.1% | 7,755 / 3,975 |
| loss-20 | 1.486 | 1.329 | −12.4% [−20.2, −7.0] | +1.6% | 12,540 / 4,236 |
| rtt-10 | 0.543 | 0.534 | −0.9% [−2.7, +0.8] | +0.6% | 1,448 / 1,325 |
| rtt-100 | 0.724 | 0.626 | −12.8% [−14.1, −11.5] | +1.0% | 2,356 / 1,577 |
| rtt-300 | 1.110 | 0.832 | −25.5% [−26.2, −24.7] | +2.5% | 4,229 / 2,154 |
| rtt-600 | 1.728 | 1.131 | −40.6% [−51.6, −33.7] | +2.8% | 8,008 / 3,258 |
| reverse-starved | 1.187 | 1.112 | −5.5% [−6.8, −4.0] | +0.9% | 3,519 / 2,617 |
| overshoot, exact rate | 1.061 | 1.070 | +0.9% [+0.8, +0.9] | +0.4% | 1,176 / 1,234 |
| overshoot, 30% too fast | 1.099 | 1.074 | −2.3% [−2.5, −2.2] | +1.6% | 12,521 / 3,359 |
| lossy-small-files | 1.314 | 1.271 | −3.1% [−3.7, −2.5] | +0.7% | 5,187 / 3,940 |
| bulk-fast, eight fragments | 0.300 | 0.311 | +3.1% [+0.2, +6.0] | +0.4% | 1,279 / 1,148 |
| bulk-fast, single frame | 0.388 | 0.437 | +12.8% [+11.7, +14.2] | +0.5% | 1,477 / 2,221 |

The five scenarios in `configs/` agree: RaptorQ is 35% faster on `long-haul`, ties on `lossy-radio`, and is 1–3% slower on `lan`, `broadband` and `small-files` (see [raptorq.md](raptorq.md#measured)).

## Where RaptorQ wins

- **Long round trips.** At 1% loss the advantage grows with the round trip: none at 10 ms, 13% at 100 ms, 26% at 300 ms, 41% at 600 ms. Sprint finds a tail loss one round trip after it happened and repairs it one more round trip later. RaptorQ's repair symbols are already in flight, so its tail stays near one round trip (`tail_s` 0.95 s against 1.67 s at 600 ms).
- **Heavy loss.** The advantage grows with loss: 3.5% at 3%, 9% at 10%, 12% at 20%. Any repair symbol replaces any lost symbol of its block, so a lost repair needs no particular resend, and the expected loss is sent without waiting for a report.
- **Thin or lossy feedback.** RaptorQ needs one need count per block, not a list of missing ranges, and fewer round trips of reports. It sends fewer reverse bytes at every point of the loss and round-trip sweeps, up to 66% fewer at 20% loss (4.2 kB against 12.5 kB), and is 5.5% faster when the reverse channel is 4,000 B/s at 30% loss.
- **A pacing rate set too high.** Paced 30% above the bottleneck, both protocols waste about 28% of their forward bytes in queue drops. RaptorQ loses only 0.4% of time against its correctly paced run, Sprint 3.6%, and Sprint's per-packet loss reports grow tenfold (12.5 kB against 3.4 kB).

## Where Sprint wins

- **Clean links.** With no loss to repair, RaptorQ's tail margin is a few symbols nobody needs and its framing is 4 bytes per datagram larger: 0.9% slower when paced exactly in `overshoot`, and 1–3% slower on `lan`, `broadband` and `small-files`.
- **CPU at high packet rates.** At 1 Gbit/s with single-frame datagrams (about 23,000 per trial) RaptorQ is 13% slower, and the link sits idle for up to 7 ms (`max_idle_gap_s`, against 3 ms for Sprint). The same transfer over loopback without loss is faster with RaptorQ than with Sprint, so the likely cause is the coding work loss adds: every block with a loss must be decoded and its repair symbols encoded. With eight-fragment datagrams there are eight times fewer packets and the gap shrinks to 3%.
- **Bytes on the wire.** RaptorQ sends more repair bytes: about 3× Sprint's on `rtt-600` (74 kB against 23 kB) and 3.5× on single-frame `bulk-fast` (71 repair symbols for 20 lost frames), since the margin covers losses that may not happen. That is under 3% of the forward bytes here, but on a metered link it is money spent for speed.
- **Time to delivery for files behind a loss.** A lost source symbol holds every later file of its block until the block decodes. Sprint delivers them as soon as the one missing packet is repaired. On `lossy-small-files`, RaptorQ's median file arrives sooner (0.649 s against 0.657 s), but its 95th percentile arrives later (1.238 s against 1.204 s). Smaller blocks recover that: `raptorq-k128` delivers the 95th percentile file at 1.174 s, for 37% more repair bytes.

## Block size

Smaller blocks shorten the wait behind a loss but give a worse margin, because each block's margin covers fewer symbols. In the sweeps `raptorq-k256` never finishes sooner than the default 1,024-symbol blocks, its per-file delivery times stay within about 5% of theirs either way, it costs 2–45% more repair bytes, and it is 10% slower at a 600 ms round trip. Use small blocks only when per-file latency under loss matters more than total time, as `lossy-small-files` shows.

## Not covered

The lab's links have only random, independent loss and preserve order. Two properties cannot be emulated yet:

- **Bursty loss:** it would weigh against RaptorQ's per-block margins, which assume independent losses.
- **Reordering:** both protocols infer loss from the largest transmission number seen, so reordering would make both repair too early.

Receiver memory is not measured. RaptorQ holds up to one decoder per undecoded block, Sprint only the out-of-order packets.
