# Sprint

Sprint is a file-transfer protocol for dedicated links whose forward capacity is known and whose reverse path is narrow. It moves a whole file set as one paced UDP stream and uses the reverse path only for sparse loss reports and one completion message.

Source: `protocols/sprint/` (`repair.py` the repair adapter: options, settings, packet sender and ordered reassembly; `wire.py` formats and capture decoder), on the shared paced-stream transport in `protocols/stream/` (`transport.py` sender, receiver, sessions, publication and CLI; `integration.py` upload adapter and managed-lab integration).

## Design

- **One stream, no per-file round trips.** The sender concatenates every file as a record `size:u64 | path_length:u16 | path | contents` and cuts the stream into numbered datagrams of `payload_bytes`. Small files share datagrams, so a 1 KiB file costs its bytes plus a ~30-byte record header, not a packet and a round trip.
- **No handshake.** The pre-shared key authenticates the first datagram, so data starts at time zero. Two `SETUP` datagrams announce the packet count and the feedback interval; they are repeated as tail probes.
- **Fixed pacing.** A token bucket paces datagrams at `rate_Bps`, charging each IPv4 fragment its IP and Ethernet headers (1500-byte MTU), the way a shaped Ethernet link counts them. There is no congestion control.
- **Loss detection without timers.** Every forward datagram carries a transmission number that grows with every send, repairs included. The receiver reports the largest transmission number it has seen, its cumulative sequence and the missing ranges. On an order-preserving path, a missing sequence whose last transmission is older than the largest one received was lost, so the sender repairs it at once, ahead of new data. Stale reports never trigger duplicate repairs, and a lost repair is detected by the next report.
- **Sparse feedback.** The receiver reports when it sees a new gap, when a tail probe finds data missing (both at most every `ack_interval_s / 4`), and every `ack_interval_s` while data arrives. A clean transfer sends about ten 65-byte IP packets per second and one `DONE`.
- **Tail.** After the last datagram the sender sends a small `SETUP` probe every `ack_interval_s / 4`. A probe that arrives after a lost tail datagram exposes the hole; a probe after completion re-elicits a lost `DONE`.
- **Publication.** The receiver reassembles in order, writes each file into its staging directory (`--staging`, which must be on the output's filesystem; by default `.sprint-staging/` inside the output, which the lab avoids by passing its scratch directory) and renames it into place when complete. `fsync: true` makes each file and its directory durable before the rename. `DONE` means every file is at its final path.
- **Authentication.** Every datagram ends with a 16-byte truncated HMAC-SHA256 under the pre-shared key. Datagrams are not encrypted. The 64-bit session ID holds the sender's start time, and the receiver ignores sessions more than two minutes old, so a recorded session cannot be replayed later. Sender and receiver clocks must agree within two minutes.
- **Streaming arrivals.** The benchmark's `FileQueue` appends records to the same session while prior packets are in flight. `SETUP` with `FLAG_OPEN=2` announces a growing packet count; a later setup without it seals the final count. Setup transmission numbers prevent delayed probes from reopening the stream. Emitted packets retain their original byte bounds, including short tails, so retransmission never includes a later file. Completed files publish during idle gaps; `DONE` waits for the producer to close and the final count to arrive. This requires an updated receiver; the CLI still sends a fixed input set.

## Settings

| Setting | Default | Meaning |
|---|---:|---|
| `rate_Bps` | 1,000,000 | Paced link bytes per second (Ethernet frames). Set it to the bottleneck rate. |
| `payload_bytes` | 11,797 | Stream bytes per datagram. The default fills exactly eight IPv4 fragments; `1437` fills one 1500-byte frame. |
| `window_bytes` | 64 MiB | Stream bytes in flight beyond the receiver's cumulative point. It bounds sender state and receiver reassembly memory. |
| `ack_interval_s` | 0.1 | Receiver report period while data flows. Immediate reports are spaced by a quarter of it. |
| `fsync` | false | Make each file durable before publishing it. |

The receiver's `--max-buffer-bytes` (default 256 MiB) caps out-of-order data held per session; datagrams beyond it are dropped and repaired later.

### Tuning for other links

- **Different bottleneck:** set `rate_Bps` to it. Pacing above the bottleneck overflows the link queue and every overflow drop is a repair.
- **Lossy link, or a path that drops fragments:** set `payload_bytes` to `1437`. One lost fragment loses its whole datagram, so eight-fragment datagrams multiply the datagram loss rate by eight.
- **Very narrow reverse path:** raise `ack_interval_s`. A report is a 37-byte datagram plus 8 bytes per missing range, at most 64 ranges.
- **Long, fast paths:** keep `window_bytes` above the bandwidth-delay product plus one report interval of data.

## Example

```bash
python -m protocols.sprint keygen --output sprint.key
python -m protocols.sprint receive --bind 0.0.0.0:9100 --output received --key-file sprint.key
python -m protocols.sprint send --to 192.0.2.1:9100 --key-file sprint.key \
    --rate-Bps 1000000 outbox
```
