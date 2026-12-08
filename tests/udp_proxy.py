"""Real UDP loss/latency proxy for process-level tests; not a candidate protocol."""
import argparse
import heapq
import json
import random
import selectors
import socket
import time


def address(text):
    host, port = text.rsplit(':', 1)
    return socket.gethostbyname(host), int(port)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bind', default='127.0.0.1:0')
    parser.add_argument('--target', required=True)
    parser.add_argument('--latency', type=float, default=0)
    parser.add_argument('--loss', type=float, default=0)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--outage', action='append', default=[])
    parser.add_argument('--drop-kind-once', type=int, action='append', default=[])
    parser.add_argument('--drop-forward', type=int, action='append', default=[],
                        help='drop the n-th (0-based) client-to-target datagram')
    parser.add_argument('--forward-rate', type=float, default=4000000)
    parser.add_argument('--reverse-rate', type=float, default=40000)
    args = parser.parse_args()
    target = address(args.target)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(address(args.bind))
    sock.setblocking(False)
    selector = selectors.SelectSelector()
    selector.register(sock, selectors.EVENT_READ)
    client = None
    origin = None
    queue = []
    sequence = 0
    busy = [0., 0.]
    rng = [random.Random(args.seed * 2), random.Random(args.seed * 2 + 1)]
    outages = [tuple(map(float, value.split(':'))) for value in args.outage]
    drop_kinds = set(args.drop_kind_once)
    drop_forward = set(args.drop_forward)
    counts = {'forward': 0, 'reverse': 0, 'dropped': 0}
    print(f'Proxy on {sock.getsockname()[0]}:{sock.getsockname()[1]}', flush=True)
    try:
        while True:
            now = time.monotonic()
            while queue and queue[0][0] <= now:
                _, _, packet, destination = heapq.heappop(queue)
                sock.sendto(packet, destination)
            wait = max(0, min(.05, queue[0][0] - now)) if queue else .05
            if not selector.select(wait):
                continue
            for _ in range(256):
                try:
                    packet, peer = sock.recvfrom(65535)
                except BlockingIOError:
                    break
                now = time.monotonic()
                if origin is None:
                    origin = now
                reverse = peer == target
                if not reverse:
                    if client is None:
                        client = peer
                    if peer != client:
                        continue
                elif client is None:
                    continue
                index = int(reverse)
                number = counts['reverse' if reverse else 'forward']
                counts['reverse' if reverse else 'forward'] += 1
                start = max(now, busy[index])
                rate = args.reverse_rate if reverse else args.forward_rate
                end = start + (len(packet) + 28) / rate
                busy[index] = end
                kind = packet[5] if packet[:4] == b'BSR1' and len(packet) > 5 else None
                once = kind in drop_kinds
                if once:
                    drop_kinds.remove(kind)
                lost = (once or (not reverse and number in drop_forward) or rng[index].random() < args.loss
                        or any(start - origin < b and end - origin > a for a, b in outages))
                if lost or len(queue) >= 100000:
                    counts['dropped'] += 1
                    continue
                sequence += 1
                heapq.heappush(queue, (end + args.latency, sequence, packet, client if reverse else target))
    except KeyboardInterrupt:
        print(json.dumps(counts, sort_keys=True), flush=True)
    finally:
        selector.close()
        sock.close()


if __name__ == '__main__':
    main()
