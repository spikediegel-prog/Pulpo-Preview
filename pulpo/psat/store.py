"""Ported from PSAT wire v1.1 (private repo spikediegel-prog/PSAT, commit cff1e1ca; local beta-poc-v1/). No wire change: the wire format, check order, and refusal names are exactly as in v1.1.
Only the import paths changed, to live under pulpo.psat.
"""
"""Durable replay store — v2 p.9, wire v1.1 (independent-check fixes).

SQLite WAL. Spent permit_ids + used nonces, plus a hash-chained spend
ledger so restore integrity can be proven. A restore is untrusted until
it proves itself: if ``PRAGMA integrity_check`` fails, or the ledger
chain breaks, or the ledger is empty when spends are expected, the
store is UNPROVEN and the destination must refuse execution and
require re-issuance. Fail-closed matters more than availability.

Ledger record: {seq, permit_id, envelope_id, nonce, spent_at_ns,
prev_hash, record_hash} where record_hash = SHA-256(canonical(record
without record_hash)). The head hash is the proof of the chain.

Wire v1.1 — recovery checkpoint (F1, independent check 2026-11-29):
internal consistency alone cannot prove a restore. An empty store
is internally consistent, so a restore from an old snapshot —
ledger + spent_permits + used_nonces wiped consistently — used to
verify as healthy and execute a second time. The store now keeps a
recovery checkpoint ANCHOR outside the restored DB: a JSON file
``<db path>.anchor.json`` holding the ledger head hash, max seq,
and the counts + content hashes of the spent / nonce / revoked
sets, itself hash-chained (``anchor_hash``). ``verify_integrity()``
compares the live DB against the anchor on every delivery; any
mismatch — including a consistent wipe — leaves the store UNPROVEN.

The anchor is the external proof, so it must NOT be restored from
the same snapshot as the DB: in production it lives outside the
restored volume (separate directory / operator custody), and a
restore procedure restores the DB file only, never the anchor.
In this PoC the anchor is a sibling file, which is sufficient to
prove the property (a snapshot restore that wipes the DB tables
does not rewrite the anchor), and the separation rule is recorded
here and in PSAT-WIRE-V1.md so a Beta deployment cannot silently
collapse it. If the anchor is missing for a pre-existing DB, or
corrupt, the store is UNPROVEN — fail-closed. A crash between
the DB commit and the anchor write leaves the anchor exactly one
spend behind the DB; that — and only that — is recoverable, at
open and in-process, by ``recover_anchor()``, which re-proves
the exactly-one-append-ahead condition before rewriting the
checkpoint. Anything else stays UNPROVEN until an operator
re-issues / recovers it; that is by design.

Two logical stores (F2, independent check): delivery dedup by nonce
and the spend record at the gate are separate logical stores with
separate rules — they are held in ONE SQLite file in this PoC so a
spend is atomic across them, and the spec wording was corrected to
say so (PSAT-WIRE-V1.md v1.1). They are never merged in logic:
``verify_integrity()`` cross-checks used_nonces against the ledger
as well as spent_permits against the ledger, and the anchor
cross-checks both sets' counts and content hashes.
"""
import json
import os
import sqlite3
import tempfile

from pulpo.psat.canonical import canonical_bytes, sha256_hex

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS spent_permits (
    permit_id TEXT PRIMARY KEY, envelope_id TEXT NOT NULL, spent_at_ns INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS used_nonces (
    nonce TEXT PRIMARY KEY, envelope_id TEXT NOT NULL, used_at_ns INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS revoked_permits (
    permit_id TEXT PRIMARY KEY, reason TEXT NOT NULL, revoked_at_ns INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    permit_id TEXT NOT NULL, envelope_id TEXT NOT NULL, nonce TEXT NOT NULL,
    spent_at_ns INTEGER NOT NULL, prev_hash TEXT NOT NULL, record_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS clock_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    high_water_mark_ns INTEGER NOT NULL);
"""

ANCHOR_VERSION = 1


class StoreUnprovenError(Exception):
    """Replay store integrity cannot be proven — refuse, require re-issuance."""


def _set_hash(items) -> str:
    """Content hash of a set of strings (sorted, canonical)."""
    return sha256_hex(canonical_bytes(sorted(items)))


class ReplayStore:
    def __init__(self, path: str):
        self.path = path
        self.anchor_path = path + ".anchor.json"
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        db_existed = os.path.exists(path)
        self.conn = sqlite3.connect(path)
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self.unproven = False
        self.unproven_reason = ""
        if not db_existed:
            # Genuinely fresh store: genesis anchor (empty spend state).
            self._write_anchor()
        elif not os.path.exists(self.anchor_path):
            # A pre-existing DB with no recovery checkpoint cannot
            # prove its spend state — fail closed, do not treat it
            # as fresh. (An attacker who wipes the DB *and* deletes
            # the anchor has compromised the anchor store itself,
            # which is trusted external proof; see module docstring.)
            self.unproven = True
            self.unproven_reason = (
                "recovery checkpoint anchor missing for pre-existing replay store")
        else:
            anchor, reason = self._load_anchor()
            if anchor is None:
                self.unproven = True
                self.unproven_reason = reason or "recovery checkpoint anchor unreadable"
            elif not self.verify_integrity():
                # A crash between the DB commit and the anchor
                # write leaves the anchor exactly one spend
                # behind the DB. That — and only that — is
                # recoverable at open: recover_anchor() re-proves
                # the exactly-one-append-ahead condition and
                # rewrites the checkpoint. A wipe, corruption, or
                # tamper cannot pass that condition and stays
                # UNPROVEN (unproven + reason already set by the
                # failed verify above).
                self.recover_anchor()

    def close(self):
        self.conn.close()

    # -- recovery checkpoint anchor ------------------------------------
    def _anchor_state(self) -> dict:
        """The spend state the anchor must match, computed from the DB."""
        rows = self.conn.execute(
            "SELECT seq, permit_id, envelope_id, nonce, spent_at_ns, prev_hash, record_hash "
            "FROM ledger ORDER BY seq"
        ).fetchall()
        spent = [r[0] for r in self.conn.execute("SELECT permit_id FROM spent_permits")]
        nonces = [r[0] for r in self.conn.execute("SELECT nonce FROM used_nonces")]
        revoked = [r[0] for r in self.conn.execute("SELECT permit_id FROM revoked_permits")]
        return {
            "version": ANCHOR_VERSION,
            "head_hash": rows[-1][6] if rows else "0" * 64,
            "max_seq": rows[-1][0] if rows else 0,
            "spent_count": len(spent),
            "spent_hash": _set_hash(spent),
            "nonce_count": len(nonces),
            "nonce_hash": _set_hash(nonces),
            "revoked_count": len(revoked),
            "revoked_hash": _set_hash(revoked),
        }

    def _write_anchor(self) -> None:
        """Write the anchor atomically (temp file + rename). Raises
        OSError on failure — callers treat that as fail-closed."""
        state = self._anchor_state()
        state["anchor_hash"] = sha256_hex(canonical_bytes(
            {k: v for k, v in state.items() if k != "anchor_hash"}))
        tmp_fd, tmp_path = tempfile.mkstemp(
            dir=os.path.dirname(self.anchor_path) or ".",
            prefix=".anchor-", suffix=".tmp")
        try:
            with os.fdopen(tmp_fd, "w") as f:
                f.write(json.dumps(state, sort_keys=True))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.anchor_path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def _load_anchor(self):
        """Return (anchor dict, None) or (None, reason)."""
        try:
            with open(self.anchor_path) as f:
                anchor = json.load(f)
        except (OSError, ValueError) as e:
            return None, f"recovery checkpoint anchor unreadable: {e}"
        if not isinstance(anchor, dict) or anchor.get("version") != ANCHOR_VERSION:
            return None, "recovery checkpoint anchor version mismatch"
        expected = sha256_hex(canonical_bytes(
            {k: v for k, v in anchor.items() if k != "anchor_hash"}))
        if anchor.get("anchor_hash") != expected:
            return None, "recovery checkpoint anchor hash mismatch (anchor tampered/corrupt)"
        return anchor, None

    # -- integrity -----------------------------------------------------
    def _verify_db(self) -> tuple[bool, str]:
        """DB-internal checks only: sqlite integrity, ledger chain,
        spent / nonce cross-checks against the ledger. No anchor —
        the anchor is the external proof, checked separately by
        ``verify_integrity`` and by ``recover_anchor``."""
        try:
            row = self.conn.execute("PRAGMA integrity_check").fetchone()
            if not row or row[0] != "ok":
                return False, f"sqlite integrity_check: {row}"
            rows = self.conn.execute(
                "SELECT seq, permit_id, envelope_id, nonce, spent_at_ns, prev_hash, record_hash "
                "FROM ledger ORDER BY seq"
            ).fetchall()
            prev = "0" * 64  # genesis prev_hash
            for seq, permit_id, envelope_id, nonce, spent_at_ns, prev_hash, record_hash in rows:
                if prev_hash != prev:
                    return False, f"ledger chain break at seq {seq}: prev_hash mismatch"
                rec = {"seq": seq, "permit_id": permit_id, "envelope_id": envelope_id,
                       "nonce": nonce, "spent_at_ns": spent_at_ns, "prev_hash": prev_hash}
                if sha256_hex(canonical_bytes(rec)) != record_hash:
                    return False, f"ledger chain break at seq {seq}: record_hash mismatch"
                prev = record_hash
            # Cross-check: every spent permit must have a ledger entry.
            spent = {r[0] for r in self.conn.execute("SELECT permit_id FROM spent_permits")}
            ledger_permits = {r[1] for r in rows}
            if spent != ledger_permits:
                return False, "spent_permits / ledger mismatch"
            # F2: cross-check the nonce dedup store against the ledger
            # too — every used nonce must have a ledger entry with the
            # same nonce + envelope, and vice versa.
            nonces = {(r[0], r[1]) for r in self.conn.execute(
                "SELECT nonce, envelope_id FROM used_nonces")}
            ledger_nonces = {(r[3], r[2]) for r in rows}
            if nonces != ledger_nonces:
                return False, "used_nonces / ledger mismatch"
            return True, ""
        except sqlite3.DatabaseError as e:
            return False, f"sqlite error: {e}"

    def verify_integrity(self) -> bool:
        """Re-prove the store. Returns True only if DB + ledger chain
        + nonce cross-check + recovery checkpoint anchor all hold."""
        if self.unproven and self.unproven_reason.startswith("recovery checkpoint anchor"):
            # Anchor was missing/corrupt at open; a later verify must
            # not clear that without a fresh anchor. Re-check the file
            # in case an operator has restored it.
            anchor, reason = self._load_anchor()
            if anchor is None:
                return self._fail(reason or self.unproven_reason)
        ok, reason = self._verify_db()
        if not ok:
            return self._fail(reason)
        # F1: recovery checkpoint anchor — the DB must match the
        # spend state anchored outside the restored DB.
        anchor, reason = self._load_anchor()
        if anchor is None:
            return self._fail(reason or "recovery checkpoint anchor missing")
        state = self._anchor_state()
        for key in ("head_hash", "max_seq", "spent_count", "spent_hash",
                    "nonce_count", "nonce_hash", "revoked_count", "revoked_hash"):
            if anchor.get(key) != state[key]:
                return self._fail(
                    f"recovery checkpoint anchor mismatch: {key} "
                    f"anchor={anchor.get(key)!r} db={state[key]!r} "
                    f"(spend state lost — consistent snapshot restore?)")
        self.unproven = False
        self.unproven_reason = ""
        return True

    def recover_anchor(self) -> bool:
        """Rewrite the recovery checkpoint anchor from the live DB —
        but ONLY when the DB is exactly one ledger append ahead of
        the anchor.

        The proof: ``spend()`` advances the anchor after every
        commit, so in normal operation the anchor never lags the
        DB. The DB can be exactly one append ahead only if a
        spend committed and the anchor write then failed or the
        process crashed before it — the anchor-write sub-window
        of the kernel-consume / replay-spend crash window. A
        restore can only move the DB *behind* the anchor (it
        loses spends); it can never move it exactly one append
        ahead with the ledger chain and the spent / nonce
        cross-checks still holding. So "exactly one append
        ahead, chain + cross-checks hold, revoked state
        identical" proves the spend is genuine and the anchor
        is merely stale — rewriting it from the DB is sound.

        Anything else — a wipe, corruption, a missing anchor,
        the DB behind the anchor, or more than one append ahead
        — returns False and the store stays UNPROVEN. In
        particular this must NEVER be used to bless a store
        after a restore: a wiped DB is not one append ahead, so
        it cannot pass. Returns True only if the store then
        fully verifies (DB + rewritten anchor).
        """
        anchor, _reason = self._load_anchor()
        if anchor is None:
            return False
        ok, _reason = self._verify_db()
        if not ok:
            return False
        state = self._anchor_state()
        rows = self.conn.execute(
            "SELECT seq, permit_id, envelope_id, nonce, spent_at_ns, prev_hash, record_hash "
            "FROM ledger ORDER BY seq"
        ).fetchall()
        if not rows:
            return False
        last = rows[-1]
        # Exactly one append ahead of the anchor, and the new
        # entries are the last record's permit + nonce.
        if state["max_seq"] != anchor.get("max_seq", -1) + 1:
            return False
        prev_head = rows[-2][6] if len(rows) > 1 else "0" * 64
        if anchor.get("head_hash") != prev_head:
            return False
        if state["spent_count"] != anchor.get("spent_count", -1) + 1:
            return False
        if state["nonce_count"] != anchor.get("nonce_count", -1) + 1:
            return False
        if state["revoked_count"] != anchor.get("revoked_count"):
            return False
        if state["revoked_hash"] != anchor.get("revoked_hash"):
            return False
        spent = {r[0] for r in self.conn.execute("SELECT permit_id FROM spent_permits")}
        nonces = {r[0] for r in self.conn.execute("SELECT nonce FROM used_nonces")}
        if last[1] not in spent or last[3] not in nonces:
            return False
        try:
            self._write_anchor()
        except OSError:
            return False
        return self.verify_integrity()

    def _fail(self, reason: str) -> bool:
        self.unproven = True
        self.unproven_reason = reason
        return False

    # -- queries -------------------------------------------------------
    def is_spent(self, permit_id: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM spent_permits WHERE permit_id=?", (permit_id,)).fetchone() is not None

    def is_nonce_used(self, nonce: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM used_nonces WHERE nonce=?", (nonce,)).fetchone() is not None

    def is_revoked(self, permit_id: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM revoked_permits WHERE permit_id=?", (permit_id,)).fetchone() is not None

    def head_hash(self) -> str:
        row = self.conn.execute(
            "SELECT record_hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row else "0" * 64

    # -- clock discipline mark (G1) ------------------------------------
    def get_clock_mark(self) -> int:
        """The persisted high-water mark, or 0 if none was ever
        written. The mark is freshness state, not spend state:
        it is deliberately NOT covered by the anchor (see
        ``pulpo.psat.clock`` for why a rolled-back mark cannot
        re-validate a live permit)."""
        row = self.conn.execute(
            "SELECT high_water_mark_ns FROM clock_state WHERE id=1").fetchone()
        return row[0] if row else 0

    def set_clock_mark(self, mark_ns: int):
        """Persist a high-water mark. Monotonic by construction:
        a mark that is not ahead of the stored one is a no-op,
        so no caller — and no clock step — can move the
        persisted mark backward."""
        if type(mark_ns) is not int or mark_ns < 0:
            raise ValueError("clock mark must be a non-negative int")
        self.conn.execute(
            "INSERT INTO clock_state (id, high_water_mark_ns) VALUES (1, ?) "
            "ON CONFLICT(id) DO UPDATE SET high_water_mark_ns=excluded.high_water_mark_ns "
            "WHERE excluded.high_water_mark_ns > clock_state.high_water_mark_ns",
            (mark_ns,))
        self.conn.commit()

    # -- writes --------------------------------------------------------
    def spend(self, permit_id: str, envelope_id: str, nonce: str, spent_at_ns: int):
        """Spend a permit + nonce atomically, appending to the ledger,
        then advance the recovery checkpoint anchor to the new state.
        A crash / failure between the DB commit and the anchor write
        leaves the anchor exactly one spend behind the DB; that is
        recoverable at the next open (see __init__ /
        ``recover_anchor``) and, in the execute path, in-process —
        it is the only anchor staleness that can be re-proven, so a
        wipe or corruption still fails closed as UNPROVEN."""
        prev = self.head_hash()
        seq = self.conn.execute("SELECT COALESCE(MAX(seq),0)+1 FROM ledger").fetchone()[0]
        rec = {"seq": seq, "permit_id": permit_id, "envelope_id": envelope_id,
               "nonce": nonce, "spent_at_ns": spent_at_ns, "prev_hash": prev}
        rec_hash = sha256_hex(canonical_bytes(rec))
        self.conn.execute(
            "INSERT INTO spent_permits VALUES (?,?,?)", (permit_id, envelope_id, spent_at_ns))
        self.conn.execute(
            "INSERT INTO used_nonces VALUES (?,?,?)", (nonce, envelope_id, spent_at_ns))
        self.conn.execute(
            "INSERT INTO ledger (seq, permit_id, envelope_id, nonce, spent_at_ns, prev_hash, record_hash) "
            "VALUES (?,?,?,?,?,?,?)",
            (seq, permit_id, envelope_id, nonce, spent_at_ns, prev, rec_hash))
        self.conn.commit()
        try:
            self._write_anchor()
        except OSError as e:
            self.unproven = True
            self.unproven_reason = f"recovery checkpoint anchor write failed: {e}"
            raise StoreUnprovenError(self.unproven_reason)

    def revoke(self, permit_id: str, reason: str, revoked_at_ns: int):
        self.conn.execute(
            "INSERT OR REPLACE INTO revoked_permits VALUES (?,?,?)",
            (permit_id, reason, revoked_at_ns))
        self.conn.commit()
        try:
            self._write_anchor()
        except OSError as e:
            self.unproven = True
            self.unproven_reason = f"recovery checkpoint anchor write failed: {e}"
            raise StoreUnprovenError(self.unproven_reason)

    # -- restore -------------------------------------------------------
    def simulate_corrupt_restore(self):
        """Test helper: wipe the spend ledger as a bad restore would.

        Simulates a restore that lost spent-permit state: the DB file is
        intact, but the ledger is gone while spent rows remain (or vice
        versa in the wild). After this, verify_integrity() must fail.
        """
        self.conn.execute("DELETE FROM ledger")
        self.conn.commit()
        self.verify_integrity()

    def simulate_consistent_restore(self):
        """Test helper (v1.1, F1): wipe ledger AND spent_permits AND
        used_nonces — a restore from an old snapshot, internally
        consistent by construction. The recovery checkpoint anchor
        still holds the pre-restore spend state, so
        verify_integrity() must fail and the store must be UNPROVEN.
        """
        self.conn.execute("DELETE FROM ledger")
        self.conn.execute("DELETE FROM spent_permits")
        self.conn.execute("DELETE FROM used_nonces")
        self.conn.commit()
        self.verify_integrity()
