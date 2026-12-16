"""Tests for the paged sensor store. Stdlib unittest only.

No benchmarking here -- bench is Beta-only.
"""

import ast
import hashlib
import pathlib
import threading
import time
import unittest

from pulpo.hamming_secded import ecc_encode, verify_page_payload
from pulpo.paged_sensor_store import (
    GRAMMAR_TOPICS, GRAMMAR_TRANSITIONS, PagedSensorStore)
from pulpo.prml_reconstruct import reconstruct
from pulpo.sensor_page_adapter import (
    attach_dispatch_subscriber, dispatch_reading,
    ingest_dispatch_observations)
from pulpo.sideband import SidebandBus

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

    def test_prefetch_recall_precision_coverage_reported(self):
        store = filled_store(pages=6, resident_pages=4)
        store.cache._resident.clear()
        for pid in (1, 2, 3, 4):
            store.read_page(pid)
        reading = store.sensor_reading()
        # Demands 2..4 were prefetchable and all three were covered
        # by the stride/sequential predictor: recall 1.0.
        self.assertEqual(reading["prefetchable_demands"], 3)
        self.assertEqual(reading["prefetch_recall"], 1.0)
        self.assertGreater(reading["prefetch_precision"], 0)
        self.assertLessEqual(reading["prefetch_precision"], 1.0)
        self.assertIsNotNone(reading["demand_coverage"])
        self.assertIsNotNone(reading["mispredict_waste"])
        self.assertGreaterEqual(reading["transition_states"], 1)
        self.assertGreaterEqual(reading["transition_entries"], 1)

    def test_mispredict_counted(self):
        store = filled_store(pages=3, resident_pages=3)
        store.cache._resident.clear()
        store.read_page(3)                  # predicts page 4: no such page
        self.assertGreaterEqual(store.sensor_reading()["mispredictions"], 1)

    def test_sequential_recall_at_same_resident_bound(self):
        # Beta 2026-12-15: sequential recall 0.226 at resident=8 --
        # every demanded page became protected forever and prefetch
        # admission was bypassed once the set filled. Segmented
        # protection (cap = half) + never evicting an unused
        # prefetch must restore recall at the SAME bound.
        store = filled_store(pages=32, per_page=4, resident_pages=8)
        store.cache._resident.clear()
        for pid in range(1, 33):
            self.assertEqual(store.read_page(pid).status, "OK")
        reading = store.sensor_reading()
        self.assertGreaterEqual(reading["prefetch_recall"], 0.9)
        self.assertLessEqual(len(reading["resident_pages"]), 8)
        self.assertEqual(reading["resident_capacity_pages"], 8)
        self.assertEqual(reading["protected_capacity_pages"], 4)
        self.assertEqual(reading["max_resident_records"], 8 * 4)
        protected = [pid for pid, e in store.cache._resident.items()
                     if e["protected"]]
        self.assertLessEqual(len(protected), 4)

    def test_hot_set_coverage_unchanged_by_segmentation(self):
        store = filled_store(pages=8, per_page=4, resident_pages=8)
        store.cache._resident.clear()
        for pid in [1, 2, 3, 2, 3, 4, 2, 3, 4, 5] * 4:
            store.read_page(pid)
        reading = store.sensor_reading()
        self.assertGreaterEqual(reading["demand_coverage"], 0.9)
        self.assertEqual(reading["mispredict_waste"], 0)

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

    def test_forged_ecc_clean_hash_stated_not_silent(self):
        # Hash-first semantics, pinned: the hash is exactness, ECC
        # is redundancy. Forged ECC beside a hash-exact payload does
        # not impeach the payload -- and is never claimed clean:
        # ecc_checked=False, ecc_status states it was not consulted.
        ecc = bytearray(ecc_encode(self.PAYLOAD))
        ecc[0] ^= 0xFF                      # forged/tampered ECC byte
        result = verify_page_payload(
            self.PAYLOAD, bytes(ecc),
            hashlib.sha256(self.PAYLOAD).hexdigest())
        self.assertEqual(result.status, "VERIFIED_CLEAN")
        self.assertEqual(result.payload, self.PAYLOAD)
        self.assertFalse(result.ecc_checked)
        self.assertEqual(result.ecc_status, "not_checked_hash_exact")

    def test_forged_ecc_damaged_payload_fail_closed(self):
        # Forged ECC + damaged payload: hash fails, ECC runs, the
        # proposal cannot hash exact -> UNKNOWN. Fail closed.
        ecc = bytearray(ecc_encode(self.PAYLOAD))
        ecc[0] ^= 0xFF
        damaged = bytearray(self.PAYLOAD)
        damaged[10] ^= 0x08
        result = verify_page_payload(
            bytes(damaged), bytes(ecc),
            hashlib.sha256(self.PAYLOAD).hexdigest())
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIsNone(result.payload)
        self.assertTrue(result.ecc_checked)

    def test_clean_page_skips_ecc_walk(self):
        # Fast-path evidence: clean page, ECC not consulted; the
        # store reading prices checks vs hash-exact skips.
        result = verify_page_payload(
            self.PAYLOAD, ecc_encode(self.PAYLOAD),
            hashlib.sha256(self.PAYLOAD).hexdigest())
        self.assertEqual(result.status, "VERIFIED_CLEAN")
        self.assertFalse(result.ecc_checked)
        store = filled_store(pages=2, resident_pages=1)
        store.cache._resident.clear()
        read = store.read_page(1, predict=False)
        self.assertEqual(read.status, "OK")
        self.assertFalse(read.ecc_checked)
        self.assertEqual(read.ecc_status, "not_checked_hash_exact")
        reading = store.sensor_reading()
        self.assertGreaterEqual(reading["ecc_skipped_hash_exact"], 1)
        self.assertEqual(reading["ecc_checks"], 0)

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

    def test_512_records_unknown_bounded_not_oom(self):
        # Beta 2026-12-15: 512 records OOM-killed (5.0 GB RSS).
        # Beyond the stated 256 cap: UNKNOWN, stated, immediate.
        import time as _time
        obs = [{"seq": s} for s in range(512)]
        t0 = _time.monotonic()
        result = reconstruct(obs, expected_start=0, expected_end=511)
        self.assertLess(_time.monotonic() - t0, 1.0)
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIsNone(result.sequence)
        self.assertIn("cap", result.detail)

    def test_huge_seq_outlier_bounded(self):
        # One huge seq previously built a billion-entry positions
        # list; the span cap reads UNKNOWN instead.
        result = reconstruct([{"seq": 0}, {"seq": 10 ** 9}])
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIn("cap", result.detail)

    def test_page_scale_semantics_unchanged(self):
        obs = [{"seq": s} for s in range(64) if s % 17 != 16]
        result = reconstruct(obs, expected_start=0, expected_end=63)
        self.assertEqual(result.status, "RECONSTRUCTED_WITH_BOUNDARIES")
        self.assertEqual(result.edits, ["record 16 missing",
                                        "record 33 missing",
                                        "record 50 missing"])
        self.assertEqual(len(result.sequence), 61)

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



def wait_until(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


FULL_OBS = {"rows": 4096, "depth": 3, "pool": True,
            "utilization": 0.9, "load": 1.0, "collect_wait_s": 0.01,
            "digest_s": 0.02, "coord_s": 0.003, "batches": 6,
            "ready_batches": 0, "rows_remaining": 0, "workers": 6}


class LiveWiringTests(unittest.TestCase):
    def test_live_publish_through_pages_to_reading(self):
        bus = SidebandBus(capacity=64, default_rate_limit_per_s=0)
        store = PagedSensorStore(records_per_page=4, resident_pages=4)
        sub = attach_dispatch_subscriber(store, bus)
        try:
            for _ in range(8):
                self.assertTrue(bus.publish(
                    "audit.dispatch", "audit_verification_engine",
                    dict(FULL_OBS)))
            self.assertTrue(wait_until(lambda: sub.appended == 8))
            reading = sub.reading()
            self.assertEqual(reading["status"], "RECORDED")
            self.assertEqual(reading["samples"], 8)
            self.assertEqual(reading["subscriber"]["errors"], 0)
            # Full published shape preserved in the pages.
            page = store.read_page(1, predict=False)
            fields = page.records[0]["fields"]
            for name, value in FULL_OBS.items():
                self.assertEqual(fields[name], value, name)
            self.assertEqual(fields["source"],
                             "audit_verification_engine")
            self.assertIsInstance(fields["timestamp_ns"], int)
        finally:
            sub.detach(); bus.close(); store.close()

    def test_bus_drop_counters_force_unknown(self):
        # Flood behind a blocked dispatcher: queue evictions are
        # counted by the bus and priced into the reading.
        bus = SidebandBus(capacity=4, default_rate_limit_per_s=0)
        store = PagedSensorStore(records_per_page=4)
        release = threading.Event()
        entered = threading.Event()
        def blocker(obs):
            entered.set()
            release.wait(timeout=5)
        bus.subscribe("audit.dispatch", blocker)
        sub = attach_dispatch_subscriber(store, bus)
        try:
            bus.publish("audit.dispatch", "engine", dict(FULL_OBS))
            self.assertTrue(entered.wait(timeout=5))
            for _ in range(20):
                bus.publish("audit.dispatch", "engine", dict(FULL_OBS))
            release.set()
            self.assertTrue(wait_until(
                lambda: bus.stats()["queued"] == 0 and sub.appended > 0))
            self.assertGreater(bus.stats()["dropped"], 0)
            reading = sub.reading()
            self.assertEqual(reading["status"], "UNKNOWN")
            self.assertTrue(any("drop rate" in u
                                for u in reading["unknown"]))
        finally:
            release.set(); sub.detach(); bus.close(); store.close()

    def test_stale_live_reading_unknown(self):
        bus = SidebandBus(capacity=16, default_rate_limit_per_s=0)
        store = PagedSensorStore(records_per_page=4)
        sub = attach_dispatch_subscriber(store, bus)
        try:
            bus.publish("audit.dispatch", "engine", dict(FULL_OBS))
            self.assertTrue(wait_until(lambda: sub.appended == 1))
            later = sub.last_timestamp_ns + 31_000_000_000
            reading = sub.reading(now_ns=later)
            self.assertEqual(reading["status"], "UNKNOWN")
            self.assertTrue(any("stale" in u
                                for u in reading["unknown"]))
        finally:
            sub.detach(); bus.close(); store.close()

    def test_subscriber_error_isolated_and_priced(self):
        bus = SidebandBus(capacity=16, default_rate_limit_per_s=0)
        store = PagedSensorStore(records_per_page=4)
        real_append = store.append
        calls = {"n": 0}
        def flaky(topic, fields):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("telemetry disk gone")
            return real_append(topic, fields)
        store.append = flaky
        seen = []
        bus.subscribe("audit.dispatch", seen.append)
        sub = attach_dispatch_subscriber(store, bus)
        try:
            # Publisher never raises and is not blocked by the failure.
            self.assertTrue(bus.publish(
                "audit.dispatch", "engine", dict(FULL_OBS)))
            self.assertTrue(bus.publish(
                "audit.dispatch", "engine", dict(FULL_OBS)))
            self.assertTrue(wait_until(
                lambda: sub.errors == 1 and sub.appended == 1))
            self.assertEqual(len(seen), 2)  # other subscriber unaffected
            reading = sub.reading()
            self.assertEqual(reading["status"], "UNKNOWN")
            self.assertTrue(any("append error" in u
                                for u in reading["unknown"]))
        finally:
            sub.detach(); bus.close(); store.close()

    def test_detach_stops_ingestion(self):
        bus = SidebandBus(capacity=16, default_rate_limit_per_s=0)
        store = PagedSensorStore(records_per_page=4)
        sub = attach_dispatch_subscriber(store, bus)
        try:
            bus.publish("audit.dispatch", "engine", dict(FULL_OBS))
            self.assertTrue(wait_until(lambda: sub.appended == 1))
            sub.detach()
            bus.publish("audit.dispatch", "engine", dict(FULL_OBS))
            self.assertTrue(wait_until(
                lambda: sub.ignored_after_detach == 1))
            self.assertEqual(sub.appended, 1)
        finally:
            bus.close(); store.close()

    def test_real_engine_publishes_into_pages(self):
        from pulpo._audit_calculation import digest_body
        from pulpo.audit_parallel import AuditVerificationEngine
        from pulpo.state import _canonical

        def rows(count):
            out, previous = [], "0" * 64
            for i in range(count):
                payload = _canonical({"index": i}).decode()
                digest = digest_body(("event", payload, previous, i + 1))
                out.append(("event", payload, previous, i + 1, digest))
                previous = digest
            return out

        bus = SidebandBus(capacity=256, default_rate_limit_per_s=0)
        store = PagedSensorStore(records_per_page=4, resident_pages=4)
        sub = attach_dispatch_subscriber(store, bus)
        engine = AuditVerificationEngine(
            workers=2, cache_size=0, parallel_threshold=16,
            batch_size=32, sideband=bus)
        try:
            self.assertTrue(engine.verify_rows(rows(8)))    # priming
            self.assertTrue(engine.verify_rows(rows(768)))  # pooled
            self.assertTrue(wait_until(lambda: sub.appended > 0))
            self.assertTrue(wait_until(
                lambda: sub.appended == bus.stats()["published"]))
            reading = sub.reading()
            self.assertGreater(reading["samples"], 0)
            self.assertEqual(reading["status"], "RECORDED")
            self.assertEqual(reading["subscriber"]["errors"], 0)
        finally:
            # Real pool + bus threads: shut both down or the CI
            # cleanup gate counts orphans as unraisable exceptions.
            if engine._executor is not None:
                engine._executor.shutdown()
            sub.detach(); bus.close(); store.close()


class GrammarSeedTests(unittest.TestCase):
    """Verb-grammar seeding: cold start, blending, off-grammar."""

    def _verb_store(self, **kw):
        # One record per page; page order evaluate, audit, consume,
        # decision so sequential page prediction (page+1) cannot
        # masquerade as grammar prediction of decision.
        store = PagedSensorStore(records_per_page=1, resident_pages=8,
                                 **kw)
        for topic in ("evaluate", "audit", "consume", "decision",
                      "permit_consumed"):
            store.append(topic, {"x": 1})
        store.cache._resident.clear()
        return store

    def test_cold_start_prediction_follows_grammar(self):
        store = self._verb_store()
        # Zero demand traffic: prior alone predicts decision.
        self.assertEqual(store.predict_next_topic("evaluate"),
                         "decision")
        self.assertEqual(store.predict_next_topic("consume"),
                         "permit_consumed")
        read = store.read_page(1)       # evaluate page
        self.assertEqual(read.status, "OK")
        # Grammar prefetched the decision page (4), not just page 2.
        self.assertIn(4, store.cache.resident_pages())
        hit = store.read_page(4, predict=False)
        self.assertEqual(hit.source, "prefetch_hit")
        reading = store.sensor_reading()
        self.assertTrue(reading["grammar_seeded"])
        self.assertEqual(reading["grammar_topics"],
                         len(GRAMMAR_TOPICS))
        self.assertGreaterEqual(reading["grammar_prefetches"], 1)

    def test_seeding_disabled_is_prior_behavior(self):
        store = self._verb_store(seed_grammar=False)
        self.assertIsNone(store.predict_next_topic("evaluate"))
        store.read_page(1)
        self.assertNotIn(4, store.cache.resident_pages())
        self.assertFalse(store.sensor_reading()["grammar_seeded"])

    def test_learned_traffic_outweighs_prior(self):
        store = self._verb_store()
        # Demand evaluate->audit five times: learned 5 outweighs
        # the evaluate->decision prior of 4.
        for _ in range(5):
            store.read_page(1, predict=True)
            store.read_page(2, predict=True)
        self.assertEqual(store.predict_next_topic("evaluate"),
                         "audit")

    def test_off_grammar_counted_not_absorbed(self):
        store = PagedSensorStore(records_per_page=4)
        store.append("evaluate", {"x": 1})
        store.append("net.hello", {"x": 1})      # known, off-road
        store.append("frobnicate", {"x": 1})     # unknown topic
        reading = store.sensor_reading()
        self.assertGreaterEqual(reading["off_grammar_transitions"], 2)
        self.assertTrue(any("frobnicate" in e for e in
                            reading["off_grammar_examples"]))
        self.assertLessEqual(len(reading["off_grammar_examples"]), 8)
        # Anomaly signal, not a verdict: no UNKNOWN forced by it.
        self.assertEqual(reading["unknown"], [])

    def test_grammar_is_enumerated_not_invented(self):
        # Every seeded topic/transition endpoint is in the grammar;
        # "issue"/"expire" are not Preview verbs and must not appear.
        for src, nxt in GRAMMAR_TRANSITIONS.items():
            self.assertIn(src, GRAMMAR_TOPICS)
            for dst in nxt:
                self.assertIn(dst, GRAMMAR_TOPICS)
        self.assertNotIn("issue", GRAMMAR_TOPICS)
        self.assertNotIn("expire", GRAMMAR_TOPICS)
        self.assertIn("audit.dispatch", GRAMMAR_TOPICS)
        self.assertIn("permit_consumed", GRAMMAR_TOPICS)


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
