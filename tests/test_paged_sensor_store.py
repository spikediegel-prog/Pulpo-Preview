"""Tests for the paged sensor store. Stdlib unittest only.

No benchmarking here -- bench is Beta-only.
"""

import ast
import hashlib
import pathlib
import unittest

from pulpo.hamming_secded import ecc_encode, verify_page_payload
from pulpo.paged_sensor_store import PagedSensorStore
from pulpo.prml_reconstruct import reconstruct
from pulpo.sensor_page_adapter import dispatch_reading, ingest_dispatch_observations

HERE = pathlib.Path(__file__).parent.parent / "pulpo"


def filled_store(pages=4, per_page=4, **kw):
    store = PagedSensorStore(records_per_page=per_page, **kw)
    for i in range(pages * per_page):
        store.append("audit.dispatch", {"batches": i % 6, "workers": 6,
                                        "utilization": 0.5, "pool": True})
    return store


class PagingTests(unittest.TestCase):
    def test_seal_fault_evict(self):
        store = filled_store(pages=4, resident_pages=2)
        manifest = store.manifest()
        sealed = [p for p in manifest if p["state"] == "sealed"]
        self.assertEqual(len(sealed), 4)
        self.assertTrue(all(p["page_hash"] for p in sealed))
        self.assertLessEqual(len(store.cache.resident_pages()), 2)
        # Fault a non-resident page back in; it verifies exactly.
        cold = [p["page_id"] for p in sealed
                if p["page_id"] not in store.cache.resident_pages()]
        self.assertTrue(cold)
        read = store.read_page(cold[0], predict=False)
        self.assertEqual(read.status, "OK")
        self.assertEqual(read.source, "fault")
        self.assertEqual(read.verify_status, "VERIFIED_CLEAN")
        self.assertEqual(len(read.records), 4)
        # Second read is a resident hit.
        again = store.read_page(cold[0], predict=False)
        self.assertEqual(again.source, "resident")

    def test_sqlite_paging_settings_reported(self):
        store = filled_store(pages=1)
        settings = store.settings()
        self.assertEqual(settings["page_size"], 8192)
        self.assertIn(settings["journal_mode"], ("wal", "memory"))
        self.assertEqual(settings["cache_size"], -2000)
        self.assertEqual(settings["synchronous"], 1)  # NORMAL, telemetry

    def test_missing_page_unknown(self):
        store = filled_store(pages=1)
        read = store.read_page(9999, predict=False)
        self.assertEqual(read.status, "UNKNOWN")
        self.assertIsNone(read.records)

    def test_retention_bound_and_retained_out_unknown(self):
        store = filled_store(pages=5, max_sealed_pages=2)
        sealed = [p for p in store.manifest() if p["state"] == "sealed"]
        self.assertEqual(len(sealed), 2)
        self.assertEqual(store.sensor_reading()["pages_retained_out"], 3)
        read = store.read_page(1, predict=False)
        self.assertEqual(read.status, "UNKNOWN")

    def test_open_page_pinned_and_readable(self):
        store = PagedSensorStore(records_per_page=4)
        store.append("t", {"x": 1})
        read = store.read_page(store._open_page, predict=False)
        self.assertEqual(read.status, "OK")
        self.assertEqual(read.source, "open_page")
        self.assertEqual(len(read.records), 1)


class PredictiveCacheTests(unittest.TestCase):
    def test_sequential_prefetch_hit(self):
        store = filled_store(pages=6, resident_pages=4)
        store.cache._resident.clear()
        first = store.read_page(1)          # predicts + prefetches page 2
        self.assertEqual(first.status, "OK")
        second = store.read_page(2, predict=False)
        self.assertEqual(second.source, "prefetch_hit")
        reading = store.sensor_reading()
        self.assertGreaterEqual(reading["prefetch_useful"], 1)

    def test_mispredict_counted(self):
        store = filled_store(pages=3, resident_pages=3)
        store.cache._resident.clear()
        store.read_page(3)                  # predicts page 4: no such page
        self.assertGreaterEqual(store.sensor_reading()["mispredictions"], 1)

    def test_scan_does_not_flush_hot_pages(self):
        store = filled_store(pages=8, resident_pages=3)
        store.cache._resident.clear()
        store.read_page(1, predict=False)
        store.read_page(1, predict=False)   # demand hit -> protected/hot
        store.scan_pages()                  # full sequential scan
        self.assertIn(1, store.cache.resident_pages())
        hit = store.read_page(1, predict=False)
        self.assertEqual(hit.source, "resident")


class HammingTests(unittest.TestCase):
    PAYLOAD = b"sensor page payload, sealed and hashed exactly."

    def test_single_bit_corrected_and_hash_verified(self):
        ecc = ecc_encode(self.PAYLOAD)
        damaged = bytearray(self.PAYLOAD)
        damaged[10] ^= 0x08                 # one bit
        result = verify_page_payload(
            bytes(damaged), ecc, hashlib.sha256(self.PAYLOAD).hexdigest())
        self.assertEqual(result.status, "CORRECTED_AND_HASH_VERIFIED")
        self.assertEqual(result.payload, self.PAYLOAD)
        self.assertEqual(len(result.ecc.corrected_bits), 1)

    def test_double_bit_detected_fail_closed(self):
        ecc = ecc_encode(self.PAYLOAD)
        damaged = bytearray(self.PAYLOAD)
        damaged[10] ^= 0x18                 # two bits, same word
        result = verify_page_payload(
            bytes(damaged), ecc, hashlib.sha256(self.PAYLOAD).hexdigest())
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIsNone(result.payload)

    def test_forged_ecc_fail_closed(self):
        ecc = bytearray(ecc_encode(self.PAYLOAD))
        ecc[0] ^= 0xFF                      # forged/tampered ECC byte
        result = verify_page_payload(
            self.PAYLOAD, bytes(ecc),
            hashlib.sha256(self.PAYLOAD).hexdigest())
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIsNone(result.payload)

    def test_store_page_single_bit_damage_corrected_reported(self):
        store = filled_store(pages=2, resident_pages=1)
        store.cache._resident.clear()
        # Flip one bit in a stored digit: '0' (0x30) -> '8' (0x38).
        row = store._conn.execute(
            "SELECT seq, fields_json FROM observations "
            "WHERE page_id=1 ORDER BY seq LIMIT 1").fetchone()
        tampered = row[1].replace('"batches":0', '"batches":8', 1)
        self.assertNotEqual(tampered, row[1])
        store._conn.execute(
            "UPDATE observations SET fields_json=? WHERE seq=?",
            (tampered, row[0]))
        store._conn.commit()
        read = store.read_page(1, predict=False)
        self.assertEqual(read.status, "OK")
        self.assertEqual(read.verify_status, "CORRECTED_AND_HASH_VERIFIED")
        self.assertTrue(read.corrected_bits)
        self.assertEqual(read.records[0]["fields"]["batches"], 0)


class PrmlTests(unittest.TestCase):
    def test_recovers_drop_duplicate_reorder_wide_margin(self):
        for seqs, edit_word in [((0, 1, 3, 4), "missing"),
                                ((0, 1, 1, 2), "duplicated"),
                                ((0, 2, 1, 3), "reordered")]:
            result = reconstruct([{"seq": s} for s in seqs])
            self.assertEqual(result.status,
                             "RECONSTRUCTED_WITH_BOUNDARIES", seqs)
            self.assertTrue(any(edit_word in e for e in result.edits), seqs)
            self.assertGreaterEqual(result.margin, 3)

    def test_thin_margin_unknown(self):
        result = reconstruct([{"seq": None, "corrupt": True}],
                             expected_start=0, expected_end=0)
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIsNone(result.sequence)

    def test_illegal_transition_unknown(self):
        grammar = {None: {"requested"}, "requested": {"granted"},
                   "granted": {"execution"}}
        result = reconstruct([{"seq": 0, "event": "execution"}],
                             legal_transitions=grammar)
        self.assertEqual(result.status, "UNKNOWN")

    def test_never_pass_and_deterministic(self):
        obs = [{"seq": s} for s in (0, 1, 3, 4)]
        first, second = reconstruct(obs), reconstruct(obs)
        self.assertEqual(first, second)
        self.assertNotIn("PASS", first.status.replace(
            "PASS_WITH_BOUNDARIES", ""))


class SensorAdapterTests(unittest.TestCase):
    OBS = [{"batches": 6, "workers": 6, "ready_batches": 0,
            "rows_remaining": 0, "utilization": 0.9, "load": 1.0,
            "pool": True, "rows": 4096}] * 8

    def test_observations_flow_through_pages_to_reading(self):
        store = PagedSensorStore(records_per_page=4, resident_pages=4)
        self.assertEqual(ingest_dispatch_observations(store, self.OBS), 8)
        reading = dispatch_reading(store, published=8, dropped=0)
        self.assertEqual(reading["status"], "RECORDED")
        self.assertEqual(reading["samples"], 8)
        self.assertAlmostEqual(reading["mean_utilization"], 0.9)

    def test_drop_stale_empty_unknown(self):
        store = PagedSensorStore(records_per_page=4)
        self.assertEqual(dispatch_reading(store)["status"], "UNKNOWN")
        ingest_dispatch_observations(store, self.OBS)
        self.assertEqual(
            dispatch_reading(store, published=8, dropped=8)["status"],
            "UNKNOWN")
        self.assertEqual(
            dispatch_reading(store, stale_s=999)["status"], "UNKNOWN")


class NoAuthorityTests(unittest.TestCase):
    def test_no_kernel_permit_policy_imports(self):
        banned = ("kernel", "permit", "policy", "state",
                  "service", "custody", "psat")
        for name in ("paged_sensor_store.py", "hamming_secded.py",
                     "prml_reconstruct.py", "sensor_page_adapter.py"):
            tree = ast.parse((HERE / name).read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    mods = [node.module or ""]
                else:
                    continue
                for mod in mods:
                    self.assertFalse(
                        any(part in banned for part in mod.split(".")),
                        f"{name} imports {mod}")


if __name__ == "__main__":
    unittest.main()
