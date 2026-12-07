"""Backend differential contract: InMemory vs SQLite, same security contract.

Directive item 5. The SQLite backend must not be weakened to match the
simpler in-memory implementation, and the in-memory backend must not
silently permit what SQLite refuses. Every scenario runs the same
operations against both backends and compares the outcomes.

Already covered elsewhere (cited, not duplicated here): audit-signer
failure atomicity on both backends
(`tests/test_verification_only_signer_atomicity.py`), policy narrowing
and approval-expiry refusal on both backends, and audit validity after
a SQLite restart (`tests/test_governance_security_regressions.py`).
"""

import pathlib
import shutil
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from pulpo.state import DirectivePermitBinding, InMemoryKernelState, SQLiteKernelState

NOW = 1_000_000
INTENT_HASH = "a" * 64
OTHER_INTENT_HASH = "b" * 64
POLICY_HASH = "p" * 64
OTHER_POLICY_HASH = "q" * 64
ISSUER_HASH = "i" * 64


class BackendDifferentialTests(unittest.TestCase):
    def _backends(self, folder, stem):
        """(label, state) pairs; the caller closes the SQLite state."""

        return [
            ("memory", InMemoryKernelState()),
            ("sqlite", SQLiteKernelState(pathlib.Path(folder) / f"{stem}.sqlite")),
        ]

    @staticmethod
    def _close(state):
        if hasattr(state, "close"):
            state.close()

    def _issue(self, state, permit, *, intent_hash=INTENT_HASH, expires_at_ns=NOW + 1000):
        state.issue_permit(
            permit, intent_hash, "allow", NOW,
            policy_hash=POLICY_HASH, issuer_hash=ISSUER_HASH,
            expires_at_ns=expires_at_ns,
        )

    def _consume(self, state, permit, timestamp_ns=NOW, *, intent_hash=INTENT_HASH):
        return state.consume_permit(
            permit, intent_hash, timestamp_ns,
            policy_hash=POLICY_HASH, issuer_hash=ISSUER_HASH,
        )

    def test_concurrent_consumption_accepts_exactly_one(self):
        with tempfile.TemporaryDirectory() as folder:
            # In-memory: one shared state, eight threads.
            state = InMemoryKernelState()
            self._issue(state, "permit-concurrent")
            accepted = []
            lock = threading.Lock()

            def consume_shared():
                result = self._consume(state, "permit-concurrent")
                with lock:
                    accepted.append(result)

            threads = [threading.Thread(target=consume_shared) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(1, sum(accepted))

            # SQLite: one state per thread on the same file (a single
            # connection object cannot be shared across threads).
            path = pathlib.Path(folder) / "concurrent.sqlite"
            state = SQLiteKernelState(path)
            self._issue(state, "permit-concurrent")
            self._close(state)
            barrier = threading.Barrier(8)

            def consume_separate(_):
                separate = SQLiteKernelState(path)
                try:
                    barrier.wait(timeout=5)
                    return self._consume(separate, "permit-concurrent")
                finally:
                    separate.close()

            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(consume_separate, range(8)))
            self.assertEqual(1, sum(results))

    def test_expiry_boundaries_are_identical(self):
        cases = [
            ("issued_minus_1", NOW - 1, False),
            ("issued", NOW, True),
            ("expires_minus_1", NOW + 999, True),
            ("expires", NOW + 1000, False),
        ]
        for name, timestamp_ns, expected in cases:
            with self.subTest(boundary=name):
                results = []
                with tempfile.TemporaryDirectory() as folder:
                    for label, state in self._backends(folder, f"expiry-{name}"):
                        try:
                            self._issue(state, f"permit-{name}")
                            results.append(
                                self._consume(state, f"permit-{name}", timestamp_ns)
                            )
                        finally:
                            self._close(state)
                self.assertEqual([expected, expected], results)

    def test_policy_change_between_issue_and_consume_is_refused(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "policy-change"):
                try:
                    self._issue(state, "permit-policy")
                    results.append(
                        state.consume_permit(
                            "permit-policy", INTENT_HASH, NOW,
                            policy_hash=OTHER_POLICY_HASH, issuer_hash=ISSUER_HASH,
                        )
                    )
                finally:
                    self._close(state)
        self.assertEqual([False, False], results)

    def test_revoked_directive_between_issue_and_consume_is_refused(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "directive-revoke"):
                try:
                    directive = SimpleNamespace(
                        directive_id="dir-1", version=1,
                        directive_hash="d" * 64, parent_directive_hash=None,
                    )
                    state.activate_directive(directive, {"evidence": "x"}, NOW)
                    binding = DirectivePermitBinding(
                        "dir-1", 1, "d" * 64, NOW, NOW + 1000, None,
                    )
                    self._issue(state, "permit-directive")
                    state.bind_permit_to_directive(
                        "permit-directive", INTENT_HASH, binding, NOW,
                    )
                    state.revoke_directive("dir-1", 1, {"evidence": "y"}, NOW)
                    results.append(self._consume(state, "permit-directive"))
                finally:
                    self._close(state)
        self.assertEqual([False, False], results)

    def test_duplicate_permit_issue_is_refused_and_original_terms_survive(self):
        # An issued permit's terms are immutable: re-issuing the same
        # permit string must not silently rewrite its expiry (or its
        # intent). SQLite refused this via its PRIMARY KEY; the
        # in-memory backend silently overwrote the permit context.
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "duplicate-issue"):
                try:
                    with self.subTest(backend=label):
                        self._issue(state, "permit-dup", expires_at_ns=NOW + 1000)
                        with self.assertRaisesRegex(ValueError, "permit already issued"):
                            self._issue(state, "permit-dup", expires_at_ns=NOW + 2000)
                        # The original expiry still governs: at NOW+1500
                        # the overwritten expiry would have allowed it.
                        self.assertFalse(self._consume(state, "permit-dup", NOW + 1500))
                        decisions = [
                            record for record in state.audit
                            if record.get("event") == "decision"
                        ]
                        self.assertEqual(1, len(decisions))
                finally:
                    self._close(state)

    def test_duplicate_permit_issue_with_different_intent_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "duplicate-issue-intent"):
                try:
                    with self.subTest(backend=label):
                        self._issue(state, "permit-dup-intent")
                        with self.assertRaisesRegex(ValueError, "permit already issued"):
                            self._issue(
                                state, "permit-dup-intent",
                                intent_hash=OTHER_INTENT_HASH,
                                expires_at_ns=NOW + 2000,
                            )
                        # The original binding survives: the second intent
                        # is refused, the first still consumes.
                        self.assertFalse(
                            self._consume(
                                state, "permit-dup-intent",
                                intent_hash=OTHER_INTENT_HASH,
                            )
                        )
                        self.assertTrue(self._consume(state, "permit-dup-intent"))
                finally:
                    self._close(state)

    def test_duplicate_consume_is_refused(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "duplicate-consume"):
                try:
                    self._issue(state, "permit-dup-consume")
                    first = self._consume(state, "permit-dup-consume")
                    second = self._consume(state, "permit-dup-consume")
                    results.append((first, second))
                finally:
                    self._close(state)
        self.assertEqual([(True, False), (True, False)], results)

    def test_append_unique_duplicate_returns_existing(self):
        results = []
        with tempfile.TemporaryDirectory() as folder:
            for label, state in self._backends(folder, "append-unique"):
                try:
                    first = state.append_unique(
                        "ev", "id", "x", {"id": "x", "v": 1}, NOW,
                    )
                    second = state.append_unique(
                        "ev", "id", "x", {"id": "x", "v": 2}, NOW,
                    )
                    results.append((first, second, len(state.audit)))
                finally:
                    self._close(state)
        self.assertEqual(
            [(None, {"id": "x", "v": 1}, 1), (None, {"id": "x", "v": 1}, 1)],
            results,
        )

    def test_sqlite_restart_and_recovery_preserve_permit_state(self):
        # SQLite-only by nature: the in-memory backend has no file to
        # restart from. After close/reopen and after a guarded
        # recovery from a copy, a spent permit stays spent and an
        # unspent permit stays consumable, with the audit unchanged.
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "restart.sqlite"
            state = SQLiteKernelState(path)
            self._issue(state, "permit-spent")
            self.assertTrue(self._consume(state, "permit-spent"))
            self._issue(state, "permit-unspent")
            audit_length = len(state.audit)
            self._close(state)

            reopened = SQLiteKernelState(path)
            try:
                self.assertFalse(self._consume(reopened, "permit-spent"))
                self.assertTrue(self._consume(reopened, "permit-unspent"))
                self.assertEqual(audit_length + 2, len(reopened.audit))
            finally:
                self._close(reopened)

            # A spent permit stays spent across recovery too: the
            # recovery pin is captured, the file is copied, and the
            # copy is opened only against the pin.
            state = SQLiteKernelState(path)
            pin = state.recovery_checkpoint()
            backup = pathlib.Path(folder) / "backup.sqlite"
            self._close(state)
            shutil.copy(path, backup)
            recovered = SQLiteKernelState.recover(backup, expected_checkpoint=pin)
            try:
                self.assertFalse(self._consume(recovered, "permit-spent"))
            finally:
                recovered.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
