# RaptorQ

RaptorQ is a fountain-coded file-transfer protocol for dedicated links whose forward capacity is known. It sends the same record stream as [Sprint](sprint.md), but protects it with RaptorQ (RFC 6330) forward error correction instead of retransmission: the receiver never asks for particular packets, only for "n more symbols of block b", and the sender answers with fresh repair symbols, enough of them sent ahead of time that most blocks never need to ask.

Source: `protocols/raptorq/` (`repair.py` the repair adapter: options, settings, block sender with repair sizing and decoding reassembly; `encoder.py` the sender's encoder process; `wire.py` formats, block layout and capture decoder), on the shared paced-stream transport in `protocols/stream/` (`transport.py` sender, receiver, sessions, publication and CLI; `integration.py` upload adapter and managed-lab integration). The codec is the [`raptorq`](https://pypi.org/project/raptorq/) package (Rust, RFC 6330), installed with the `lab` extra.

## Design

- **One stream, cut into source blocks.** Every file becomes a record `size:u64 | path_length:u16 | path | contents` of one stream, which is cut into `symbol_bytes` symbols. The symbols are split into source blocks of at most `max_block_symbols` (K) the way RFC 6330 partitions an object, so blocks differ by at most one symbol. Each block is one RaptorQ source block without sub-blocks, so source symbol `esi < K` is plain stream bytes and `esi >= K` is a repair symbol. A block's last source symbol travels without its zero padding.
- **No handshake, fixed pacing.** As in Sprint: the pre-shared key authenticates the first datagram, two `SETUP` datagrams announce the layout (stream length, symbol size, K) and the feedback interval, and a token bucket paces every datagram at `rate_Bps` with each IPv4 fragment charged its IP and Ethernet headers. There is no congestion control.
- **Proactive repair from the measured loss.** Every forward datagram carries a transmission number `tx`. Reports carry the largest `tx` seen and the number of forward datagrams received, so on an order-preserving path the sender knows the exact forward loss so far (with a 0.1% prior worth 100 datagrams). After a block's source symbols it sends repair symbols for that loss, rounded to the nearest symbol, plus one more whenever repairs are involved, because RaptorQ fails to decode from exactly K symbols about 1% of the time.
- **A margin where a shortfall would cost a round trip.** A block that falls short learns it one round trip `R` later. While at least `R` of unsent source remains, the top-up rides in the stream at no cost in time, so the bulk gets the expected loss only. Near the end the link would idle for the difference `D`, so the sender adds the margin of `z` standard deviations that minimizes `m·c + P(short)·D`, with `c` the link time of one symbol: `φ(z) = c·σ/(D·(1−loss))`. `σ` combines the binomial spread of arrivals with the uncertainty of the loss estimate itself (its Beta posterior), so a tail planned before any report has arrived, as on a path whose round trip exceeds the whole transfer, is planned conservatively and one planned after thousands of datagrams tightly. The round trip is the smallest delay between a datagram and the report naming it. On a long, thin path this replaces most tail round trips with a few percent of extra symbols.
- **Need reports instead of loss lists.** The receiver reports, for every undecoded block of its 64-block window, how many symbols it still needs (`max(1, K - received)`), plus its decoded block prefix. The sender subtracts what is still in flight (symbols sent after the reported `tx`) and queued, and queues fresh repair symbols for the rest, ahead of new data. Stale reports never cause duplicate repairs, and a lost repair is just one more missing symbol. A report is 37 bytes plus 6 per listed block.
- **Sparse feedback, tail probes.** Reports go out when a source symbol is skipped and when a tail probe arrives (both at most every `ack_interval_s / 4`) and every `ack_interval_s` while data arrives. After its last symbol the sender sends a `SETUP` probe every `ack_interval_s / 4`.
- **Encoding off the pacing loop.** The codec holds the Python GIL, and a stall of the sender idles the link for its duration, so repair symbols are encoded by a child process (`encoder.py`, a standalone script that starts in the time of a bare interpreter plus the codec, about 60 ms). It reads blocks straight from the source files and is asked when a block's source starts if it is expected to need repairs, otherwise when a report first asks; until it has started, the sender encodes in-line.
- **In-order fast path and publication.** Source symbols that arrive in order are written straight into the current file, so on a clean link files are published exactly when their last byte arrives, as with Sprint. A missing source symbol holds the stream until its block decodes; then the rest of the block is taken from the decoder. Files are staged in `--staging` (default `.raptorq-staging/` inside the output; the lab passes its scratch directory) and renamed into place when complete; `fsync: true` makes each file and its directory durable first. `DONE` means every file is at its final path.
- **Authentication.** Every datagram ends with a 16-byte truncated HMAC-SHA256 under the pre-shared key; datagrams are not encrypted. The 64-bit session ID holds the sender's start time and the receiver ignores sessions more than two minutes old, so a recorded session cannot be replayed later.

A `DATA` datagram is `envelope (11) | tx:u32 | block:u32 | sbn:u8 = 0 | esi:u24 | symbol | tag (16)`, 39 bytes of framing, so the default 1,432-byte symbol fills one 1500-byte frame.

With benchmark streaming arrivals, `SETUP` uses `FLAG_STREAM=2` and announces the current block count instead of a final byte length; `FLAG_FINAL=4` seals it only after the producer closes. Each ready arrival batch appends independently partitioned blocks without changing earlier blocks. Streaming `DATA` adds `start:u64 | length:u32` after the block ID, twelve extra header bytes. Use `symbol_bytes: 1416` for one 1500-byte frame or `11776` for eight IPv4 fragments. The fixed-input sizes of 1,432 and 11,792 would add a fragment in streaming mode. Receiver publication and repairs continue across idle gaps in one session, and the encoder process accepts incremental record metadata. Updated receivers are required for streaming; the CLI retains fixed-input transfers.

## Settings

| Setting | Default | Meaning |
|---|---:|---|
| `rate_Bps` | 1,000,000 | Paced link bytes per second (Ethernet frames). Set it to the bottleneck rate. |
| `symbol_bytes` | 1,432 | Bytes per symbol, a multiple of 8. Fixed-input transfers: default fills one frame, `11792` eight IPv4 fragments. Streaming: use `1416` or `11776` respectively. |
| `max_block_symbols` | 1,024 | Source symbols per block (K), at most 56,403; `symbol_bytes × max_block_symbols` must stay within 8 MiB. |
| `window_bytes` | 64 MiB | Stream bytes in flight beyond the receiver's decoded prefix, at least one block and at most 64 blocks. |
| `ack_interval_s` | 0.1 | Receiver report period while data flows. Immediate reports and tail probes are spaced by a quarter of it. |
| `fsync` | false | Make each file durable before publishing it. |

The receiver's `--max-buffer-bytes` (default 256 MiB) caps the symbol bytes held for undelivered blocks; symbols for further blocks beyond it are dropped and asked for again.

### Tuning for other links

- **Different bottleneck:** set `rate_Bps` to it. Pacing above it overflows the link queue, which the sender measures as loss and pays for in repair symbols.
- **Clean link:** `symbol_bytes: 11776` for streaming (`11792` for fixed-input transfers) with `max_block_symbols: 704` saves the per-frame framing of single-frame symbols, about 3% of the wire, as Sprint's eight-fragment default does.
- **Lossy link, or a path that drops fragments:** use single-frame symbols (`1416` for streaming, the default for fixed-input transfers); one lost fragment loses its whole symbol.
- **Block size:** larger blocks pool the tail margin of the whole transfer into fewer blocks, smaller ones decode sooner, so files behind a loss wait less, and cost less to encode. 1,024 is a good default; 256 helps time to delivery on lossy links.
- **Very narrow reverse path:** raise `ack_interval_s`.

## Example

```bash
python -m protocols.raptorq keygen --output raptorq.key
python -m protocols.raptorq receive --bind 0.0.0.0:9200 --output received --key-file raptorq.key
python -m protocols.raptorq send --to 192.0.2.1:9200 --key-file raptorq.key \
    --rate-Bps 1000000 outbox
```

## Measured

Median `elapsed_s` of every default protocol on the five `configs/` scenarios (one run on one host, 3 repetitions, 5 on `lan.json`; all trials verified except stop-and-wait's timeouts on `long-haul.json`):

These are historical upfront measurements, before all benchmark configs switched to size-scaled streaming arrivals. Rerunning the current configs measures a different workload schedule.

| Protocol | `lan` | `broadband` | `small-files` | `lossy-radio` | `long-haul` |
|---|---:|---:|---:|---:|---:|
| raptorq | 0.171 | 1.636 | 1.193 | **2.173** | **1.139** |
| sprint | **0.166** | **1.623** | **1.182** | 2.184 | 1.764 |
| bsr | 1.130 | 2.206 | 1.734 | 3.248 | 5.822 |
| selective-repeat | 1.119 | 2.768 | 2.039 | 6.493 | 5.989 |
| http | 0.226 | 2.395 | 9.836 | 17.487 | 40.164 |
| rsync | 0.486 | 2.897 | 3.103 | 22.571 | 56.191 |
| ftp | 0.249 | 3.761 | 36.667 | 17.270 | 67.818 |
| scp | 0.588 | 3.908 | 22.028 | 25.049 | 76.969 |
| stop-and-wait | 3.333 | 53.329 | 123.640 | 181.504 | timeout |

On `long-haul.json` (600 ms round trip, 1% loss) RaptorQ finishes 35% sooner than Sprint and within 3% of the 1.11 s that serializing its wire bytes plus one round trip allow: its proactive repair covers the tail losses that cost Sprint further round trips, for 2.9% more forward wire bytes. On `lossy-radio.json` the two tie. On the clean and nearly clean links RaptorQ trails Sprint by 1–3%: the tail margin costs a few symbols and its framing is 4 bytes per datagram larger.

[sprint-vs-raptorq.md](sprint-vs-raptorq.md) separates these effects with twelve single-variable experiments.
