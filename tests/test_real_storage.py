import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

from protocols.bsr.storage import CapacityError, ReceiverStore, SourceStore
from protocols.reliable import AckFrame, BatchAck, DataFrame
from protocols.bsr import wire


class RealStorageTests(unittest.TestCase):
    def receiver(self, root, **overrides):
        return ReceiverStore(
            root / 'out', root / 'state',
            max_file_bytes=overrides.pop("max_file_bytes", 100000),
            max_staging_bytes=overrides.pop("max_staging_bytes", 300000),
            max_active_files=overrides.pop("max_active_files", 8),
        )

    def virtual(self, path, contents, digest=None):
        manifest = {'path': path, 'size': len(contents), 'sha256': digest or hashlib.sha256(contents).hexdigest()}
        encoded = json.dumps(manifest).encode()
        return struct.pack('!I', len(encoded)) + encoded + contents

    def test_random_order_real_chunks_publish_binary_and_empty_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receiver = self.receiver(root)
            try:
                for file_id, contents in enumerate((bytes(range(256)) * 32, b'')):
                    data = self.virtual(f'nested/file-{file_id}', contents)
                    offsets = list(range(0, len(data), 79))
                    for offset in reversed(offsets):
                        receiver.write(file_id, len(data), offset, data[offset:offset + 79])
                    self.assertFalse((root / f'out/nested/file-{file_id}').exists())
                    receiver.commit(file_id)
                    receiver.commit(file_id)
                    self.assertEqual((root / f'out/nested/file-{file_id}').read_bytes(), contents)
            finally:
                receiver.close()
            self.assertTrue((root / 'out/nested/file-0').exists())

    def test_bad_hash_never_publishes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receiver = self.receiver(root)
            try:
                data = self.virtual('bad', b'actual', '0' * 64)
                receiver.write(0, len(data), 0, data)
                with self.assertRaises(ValueError):
                    receiver.commit(0)
                self.assertFalse((root / 'out/bad').exists())
            finally:
                receiver.close()

    def test_paths_and_symlinks_cannot_escape_receiver(self):
        for name in ('../escape', '/absolute', 'a/../escape', 'a\\escape', 'linked/escape'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                receiver = self.receiver(root)
                (root / 'outside').mkdir()
                (root / 'out/linked').symlink_to(root / 'outside', target_is_directory=True)
                try:
                    data = self.virtual(name, b'secret')
                    receiver.write(0, len(data), 0, data)
                    with self.assertRaises((ValueError, OSError)):
                        receiver.commit(0)
                    self.assertFalse((root / 'outside/escape').exists())
                    self.assertFalse((root / 'escape').exists())
                finally:
                    receiver.close()

    def test_existing_names_are_never_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receiver = self.receiver(root)
            (root / 'out/same').write_bytes(b'first')
            try:
                data = self.virtual('same', b'second')
                receiver.write(0, len(data), 0, data)
                with self.assertRaises(FileExistsError):
                    receiver.commit(0)
                self.assertEqual((root / 'out/same').read_bytes(), b'first')
            finally:
                receiver.close()

    def test_state_must_be_outside_the_output_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for state in (root / 'out', root / 'out/.state'):
                with self.subTest(state=state.name), self.assertRaisesRegex(ValueError, "outside the output"):
                    ReceiverStore(root / 'out', state, max_file_bytes=1, max_staging_bytes=1, max_active_files=1)

    def test_staging_budget_is_enforced_before_large_sparse_allocation(self):
        with tempfile.TemporaryDirectory() as directory:
            receiver = self.receiver(Path(directory), max_staging_bytes=100)
            try:
                with self.assertRaises(CapacityError):
                    receiver.write(0, 10000, 0, b'x')
            finally:
                receiver.close()

    def test_snapshot_stays_immutable_while_the_source_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'input'
            path.write_bytes(b'old contents')
            store = SourceStore(root / 'state', 100000)
            try:
                total = store.snapshot(0, path, 'input')
                path.write_bytes(b'new contents')
                snapshot = store.read(0, 0, total)
                length = struct.unpack('!I', snapshot[:4])[0]
                self.assertEqual(snapshot[4 + length:], b'old contents')
                store.release(0)
                self.assertEqual(store.used, 0)
            finally:
                store.close()


class WireTests(unittest.TestCase):
    def test_authenticated_body_tampering_and_wrong_key_are_rejected(self):
        key, session = bytes(range(32)), bytes(range(16))
        frame = DataFrame(3, 1, 4, 0, 4)
        encoded = wire.encode(session, wire.DATA, frame, key, b'data')
        self.assertEqual(wire.decode(encoded, key).body, b'data')
        corrupted = bytearray(encoded)
        corrupted[-17] ^= 1
        for packet, used_key in ((bytes(corrupted), key), (encoded[:-1], key), (encoded, b'x' * 32)):
            with self.subTest(packet=packet[-8:]), self.assertRaises(wire.WireError):
                wire.decode(packet, used_key)

    def test_range_reports_reject_overlapping_claims(self):
        with self.assertRaises(wire.WireError):
            wire.encode(b's' * 16, wire.ACK, BatchAck(2, ((3, 8), (7, 9))), b'k' * 32)

    def test_single_ack_round_trips_for_nonbatched_strategies(self):
        key, session = b"k" * 32, b"s" * 16
        encoded = wire.encode(session, wire.SINGLE_ACK, AckFrame(17), key)
        message = wire.decode(encoded, key)
        self.assertEqual(message.payload, AckFrame(17))
        self.assertEqual(wire.frame_size(message.payload, 16), len(encoded) + wire.IP_UDP_BYTES)

    def test_wire_cost_includes_authentication_and_udp_ipv4(self):
        frame = DataFrame(0, 0, 100, 0, 100)
        encoded = wire.encode(b's' * 16, wire.DATA, frame, b'k' * 32, b'x' * 100)
        self.assertEqual(wire.frame_size(frame, 140), len(encoded) + 28)


if __name__ == '__main__':
    unittest.main()
