"""Ported from PSAT wire v1.1 (private repo spikediegel-prog/PSAT, commit cff1e1ca; local beta-poc-v1/). Wire v1.1 unchanged.
Preview adaptation: the destination holds Preview's real
GovernanceKernel (see DestinationNode), the relay is removed
(one direct path only), and the kernel spend is the second
permit check. See docs/psat-first-real-path.md.
"""
"""Nodes, kernel, transport — wire v1.1 (destination-local permit model).

Origin kernel wraps (the agent never wraps itself). One direct
path, origin -> destination; no relay in this first real build.
Destination kernel does the second permit check and is the only
thing that executes — and here that kernel is Preview's real
``GovernanceKernel``, not the PoC's simulated handler.

Wire v1.1: the origin's Ed25519 signature authenticates origin only.
Destination authority is a destination-local permit held in the
destination's policy registry (pulpo/psat/policy.py); the envelope
carries only a reference to it. The destination also recomputes the
canonical intent from its pinned handler — it never trusts the
origin's transcribed intent. A valid origin signature with no
registry permit is refused (``permit_not_found``).

Delivery and execution are separate:
  * ``deliver()`` validates fragments, reassembles, decapsulates, and
    issues a signed RECEIPT. It proves delivery to a verified node
    only. It spends nothing.
  * ``execute()`` runs the destination kernel's second permit check
    (``GovernanceKernel.consume`` on the kernel permit token minted
    at issuance), spends the permit + nonce atomically in the PSAT
    replay store, retrieves + re-verifies the artifact, and produces
    a separate execution evidence record. Execution is simulated and
    data-only: the artifact is never exec()'d.

A RECEIPT alone never executes anything. Any mismatch drops, logs a
refusal record (auditor-bundle style — no permit field, only
envelope_id, failed check and hashes), and executes nothing.
"""
import time
import uuid
from types import MappingProxyType

from pulpo.psat import flags
from pulpo.psat.artifact_store import ArtifactStore
from pulpo.psat.buffer import BufferFullError, ValidationBuffer
from pulpo.psat.canonical import canonical_bytes, hash_obj, sha256_hex
from pulpo.psat.clock import ClockDiscipline
from pulpo.psat.crc32c import crc32c
from pulpo.psat.drift import DriftMonitor, GovernedClock
from pulpo.psat.envelope import (
    EnvelopeError, fragment_envelope, make_permit_ref,
    verify_transit_seal, wrap_envelope,
)
from pulpo.kernel import GovernanceKernel
from pulpo.psat.keys import NodeKey
from pulpo.psat.policy import (
    HANDLER_ID, HANDLER_VERSION, DestinationPolicy, IntentRecomputeError,
    PermitRefused, recompute_intent,
)
from pulpo.psat.store import ReplayStore, StoreUnprovenError


class Refusal(Exception):
    """A dropped envelope. Carries the named failed check."""

    def __init__(self, check: str, reason: str, envelope_id: str = "", payload_hash: str = ""):
        super().__init__(f"{check}: {reason}")
        self.check = check
        self.reason = reason
        self.envelope_id = envelope_id
        self.payload_hash = payload_hash


def _evidence_hash(record: dict) -> str:
    return sha256_hex(canonical_bytes(record))


class EvidenceLog:
    """Hash-chained evidence (execution + refusal records). Downstream
    only — read by verifiers after the fact, never permission."""

    def __init__(self):
        self.records: list[dict] = []

    def append(self, record: dict) -> dict:
        prev = self.records[-1]["record_hash"] if self.records else "0" * 64
        rec = dict(record)
        rec["prev_hash"] = prev
        rec["record_hash"] = _evidence_hash(rec)
        self.records.append(rec)
        return rec

    def verify(self) -> bool:
        prev = "0" * 64
        for rec in self.records:
            if rec["prev_hash"] != prev:
                return False
            if _evidence_hash({k: v for k, v in rec.items() if k != "record_hash"}) != rec["record_hash"]:
                return False
            prev = rec["record_hash"]
        return True


class OriginNode:
    def __init__(self, node_id: str, key: NodeKey):
        self.node_id = node_id
        self.key = key
        self.sequence = 0

    def wrap(self, *, artifact_bytes: bytes, artifact_name: str, intent: dict, state: dict,
             scope: dict, destination_node_id: str,
             permit_id: str, permit_issued_at_ns: int, permit_expires_at_ns: int,
             handler_id: str = HANDLER_ID, handler_version: str = HANDLER_VERSION,
             flags_value: int = 0) -> dict:
        """Wrap one agent. Returns a transfer bundle:
        {envelope, fragments, body_bytes, permit}.

        ``permit_id`` names a destination-local permit the origin
        obtained out of band; the origin does NOT issue permits in
        wire v1. The envelope's authority layer is a reference to
        that permit (unsigned, no issuer fields). The origin's
        Ed25519 signature on the transit seal authenticates origin
        only — it is never destination authority.

        ``_intent`` / ``_artifact_name`` are attached to the envelope
        for the destination's core / artifact checks; they are NOT part
        of the canonical body bytes (which were sealed before they were
        attached), so they cannot change the sealed hash. ``_intent``
        is a transcription: the destination recomputes the intent
        from its pinned handler and refuses on mismatch.
        """
        self.sequence += 1
        permit = make_permit_ref(
            permit_id=permit_id, intent=intent, scope=scope,
            handler_id=handler_id, handler_version=handler_version,
            destination_node_id=destination_node_id,
            issued_at_ns=permit_issued_at_ns, expires_at_ns=permit_expires_at_ns)
        envelope = wrap_envelope(
            artifact_bytes=artifact_bytes, intent=intent, state=state,
            permit=permit, source_node_id=self.node_id,
            destination_node_id=destination_node_id, sequence=self.sequence,
            origin=self.key, flags_value=flags_value,
            handler_id=handler_id, handler_version=handler_version)
        envelope["_intent"] = intent
        envelope["_artifact_name"] = artifact_name
        body_bytes = envelope.pop("_body_bytes")
        fragments = fragment_envelope(body_bytes, envelope["routing"]["envelope_id"])
        return {"envelope": envelope, "fragments": fragments,
                "body_bytes": body_bytes, "permit": permit}

    def issue_abort(self, envelope_id: str, permit_id: str, reason: str) -> dict:
        """ABORT: kernel-issued only, signed, reason named."""
        abort = {"envelope_id": envelope_id, "permit_id": permit_id,
                 "reason": reason, "issuer_node_id": self.node_id,
                 "issuer_fingerprint": self.key.fingerprint,
                 "issued_at_ns": GovernedClock.wall_ns()}
        abort["signature"] = self.key.sign(abort)
        return abort


class DestinationNode:
    """Destination node for the first real PSAT path.

    The destination holds Preview's real ``GovernanceKernel``. That
    reference is the node's governed capability, not a hidden
    retention: the node's declared purpose IS the kernel's second
    permit check at execute time, and the kernel is exercised only
    through ``consume`` there, after full decapsulation. The node
    holds no other canonical writer. The PSAT replay store can only
    refuse replays; it never authorizes anything.
    """

    def __init__(self, node_id: str, key: NodeKey, roster: dict,
                 replay_store: ReplayStore, artifact_store: ArtifactStore,
                 runtime_state: dict, buffer: ValidationBuffer | None = None,
                 drift: DriftMonitor | None = None,
                 policy: DestinationPolicy | None = None,
                 kernel: GovernanceKernel | None = None,
                 clock: ClockDiscipline | None = None):
        self.node_id = node_id
        self.key = key
        self.replay = replay_store
        self.artifacts = artifact_store
        self.runtime_state = runtime_state
        self.buffer = buffer or ValidationBuffer()
        self.drift = drift or DriftMonitor()
        # G1: permit-expiry decisions read effective now from the
        # clock discipline (max(wall, persisted high-water mark)),
        # never the raw wall clock — a step-back cannot
        # re-validate an expired permit. Without one, the
        # discipline runs memory-only on the raw wall clock.
        self.clock = clock or ClockDiscipline()
        if policy is None:
            # Fail-closed: a destination without a permit policy has
            # no authority to grant, so it must not exist.
            raise TypeError("DestinationNode requires a DestinationPolicy (wire v1)")
        self.policy = policy
        if kernel is None:
            # Fail-closed: a destination without the real kernel has
            # no second permit check, so it must not exist. The PoC's
            # simulated kernel is not an acceptable substitute here.
            raise TypeError("DestinationNode requires a GovernanceKernel (wire v1.1, Preview)")
        self.kernel = kernel
        if policy.kernel is not kernel:
            # Review F6: the node and its policy must hold the SAME
            # kernel object — tokens are minted on policy.kernel
            # and consumed on node.kernel. A mismatch is a silent
            # misconfiguration; refuse it at construction, fail-closed.
            raise TypeError(
                "DestinationNode kernel must be the policy kernel "
                "(policy.kernel is not kernel)")
        # Q3 custody: seed initial trust at setup from the passed
        # roster when the policy holds no pinned keys yet; if the
        # policy already pins keys, the roster must agree exactly.
        # After setup the roster is read-only (see the `roster`
        # property): trust changes go through pulpo.psat.custody.
        self.policy.seed_pinned_keys(roster)
        self.evidence = EvidenceLog()
        self.receipts: list[dict] = []
        self._delivered: dict[str, dict] = {}  # envelope_id -> verified bundle

    @property
    def roster(self):
        """Read-only view of the policy's pinned keys.

        The single source of truth is
        ``DestinationPolicy.pinned_keys``; this view is a
        mapping proxy, so a roster edit raises TypeError
        instead of silently forking trust. Initial trust is
        seeded at setup (see ``__init__``); every later
        change is a custody ceremony in ``pulpo.psat.custody``.
        """
        return MappingProxyType(self.policy.pinned_keys)

    # -- refusal -------------------------------------------------------
    def _refuse(self, check: str, reason: str, envelope_id: str = "", payload_hash: str = "") -> Refusal:
        # Auditor-bundle style: no permit field — only envelope, check, hashes.
        self.evidence.append({
            "kind": "refusal", "refusal_id": uuid.uuid4().hex,
            "envelope_id": envelope_id, "failed_check": check, "reason": reason,
            "payload_hash": payload_hash, "at_ns": self.clock.now_ns(),
        })
        return Refusal(check, reason, envelope_id, payload_hash)

    # -- ABORT ---------------------------------------------------------
    def apply_abort(self, abort: dict) -> dict:
        unsigned = {k: v for k, v in abort.items() if k != "signature"}
        issuer = abort["issuer_node_id"]
        if issuer not in self.roster:
            raise self._refuse("abort_roster", f"abort issuer {issuer} not on roster",
                               abort.get("envelope_id", ""))
        pub_hex, fingerprint = self.roster[issuer]
        if abort["issuer_fingerprint"] != fingerprint:
            raise self._refuse("abort_fingerprint", "abort fingerprint mismatch", abort.get("envelope_id", ""))
        if not NodeKey.verify(pub_hex, unsigned, abort["signature"]):
            raise self._refuse("abort_signature", "forged ABORT: signature invalid", abort.get("envelope_id", ""))
        self.replay.revoke(abort["permit_id"], abort["reason"], self.clock.now_ns())
        # Revocation is local and immediate in the permit policy too:
        # a revoked permit is refused by authorize() even if the
        # replay store were ever rebuilt without the revocation.
        self.policy.revoke(abort["permit_id"], abort["reason"])
        self.evidence.append({
            "kind": "abort", "envelope_id": abort["envelope_id"],
            "permit_id": abort["permit_id"], "reason": abort["reason"],
            "at_ns": self.clock.now_ns(),
        })
        return {"aborted": True, "reason": abort["reason"]}

    # -- destination-local authorization (wire v1) ---------------------
    def _authorize_local_permit(self, envelope: dict, envelope_id: str = "",
                                payload_hash: str = "") -> tuple[dict, dict, object, str]:
        """The destination kernel's permit gate, used by both
        deliver() and execute().

        1. The permit reference must name a permit the destination
           itself holds, covering exactly (intent_hash, handler id /
           version, destination), with matching scope and unexpired
           against the DESTINATION's own clock.
        2. The canonical intent is recomputed from the destination's
           pinned handler table — never from the origin's
           transcription. The recomputed intent's hash must match
           the sealed core intent hash, the transcription must equal
           the recomputed intent, and the permit scope must equal
           the recomputed intent's action / resource / cost_ceiling.

        The origin's signature is not an input and is never
        consulted here. Raises Refusal naming the failed check.
        Returns (permit, recomputed_wire_intent, kernel_intent,
        kernel_permit_token). This gate does NOT spend anything:
        the kernel token is spent by GovernanceKernel.consume at
        execute time only, never here and never at deliver.
        """
        permit_ref = envelope.get("authority")
        core = envelope.get("core")
        routing = envelope.get("routing")
        if not isinstance(permit_ref, dict) or not isinstance(core, dict) \
                or not isinstance(routing, dict):
            raise self._refuse(
                "body_parse",
                "envelope missing core / authority / routing layers",
                envelope_id, payload_hash)
        if envelope.get("_intent") is None or envelope.get("_artifact_name") is None:
            # F4 (independent check, v2): unsealed attachments an
            # attacker can omit must be a named refusal, never a
            # KeyError. None counts as missing: deliver() rebuilds
            # the envelope with .get(), which turns a missing key
            # into None, so a `not in` test could never fire on the
            # wire path.
            raise self._refuse(
                "body_parse",
                "missing unsealed _intent / _artifact_name",
                envelope_id, payload_hash)
        if permit_ref["destination_node_id"] != routing["destination_node_id"]:
            raise self._refuse(
                "permit_handler",
                "permit reference destination does not match routing destination",
                envelope_id, payload_hash)
        try:
            permit = self.policy.authorize(
                permit_id=permit_ref["permit_id"],
                intent_hash=core["intent_hash"],
                handler_id=core["handler_id"],
                handler_version=core["handler_version"],
                destination_node_id=self.node_id,
                scope=permit_ref["scope"],
                now_ns=self.clock.now_ns())
        except PermitRefused as e:
            raise self._refuse(e.check, e.reason, envelope_id, payload_hash)
        # G3 (independent check): the reference's expires_at_ns is
        # live data, not dead data — it must agree with the registry
        # permit's expiry, and the destination's own clock must not
        # be past it either.
        ref_expires = permit_ref.get("expires_at_ns")
        if ref_expires is None:
            raise self._refuse(
                "permit_expiry",
                "permit reference expiry missing (must always be present)",
                envelope_id, payload_hash)
        if ref_expires != permit["expires_at_ns"]:
            raise self._refuse(
                "permit_expired",
                "permit reference expiry does not match destination registry expiry",
                envelope_id, payload_hash)
        if self.clock.now_ns() > ref_expires:
            raise self._refuse(
                "permit_expired",
                "permit reference expired against destination clock",
                envelope_id, payload_hash)
        try:
            recomputed, kernel_intent = recompute_intent(
                policy=self.policy,
                handler_id=core["handler_id"],
                handler_version=core["handler_version"],
                artifact_name=envelope["_artifact_name"],
                code_hash=core["code_hash"])
        except IntentRecomputeError as e:
            raise self._refuse("intent_recompute", str(e), envelope_id, payload_hash)
        if hash_obj(recomputed) != core["intent_hash"]:
            raise self._refuse(
                "intent_recompute",
                "recomputed intent hash does not match core intent hash",
                envelope_id, payload_hash)
        if recomputed != envelope["_intent"]:
            raise self._refuse(
                "intent_transcription",
                "transcribed intent does not match destination-recomputed intent",
                envelope_id, payload_hash)
        if permit["scope"] != {"action": recomputed["action"],
                               "resource": recomputed["resource"],
                               "cost_ceiling": recomputed["cost_ceiling"]}:
            raise self._refuse(
                "permit_scope",
                "permit scope does not match recomputed intent",
                envelope_id, payload_hash)
        kernel_permit = self.policy.kernel_permit(permit["permit_id"])
        if kernel_permit is None:
            raise self._refuse(
                "permit_not_found",
                "no kernel permit behind the destination-local permit",
                envelope_id, payload_hash)
        kernel_token, stored_kernel_intent = kernel_permit
        if stored_kernel_intent != kernel_intent:
            # The kernel intent bound to the token at issuance must
            # be the intent the pinned handler recomputes now; a
            # policy/table change between the two is a refusal, not
            # a silent substitution.
            raise self._refuse(
                "permit_intent",
                "kernel intent bound to the permit does not match "
                "the recomputed pinned intent",
                envelope_id, payload_hash)
        return permit, recomputed, kernel_intent, kernel_token

    # -- delivery ------------------------------------------------------
    def deliver(self, fragments: list[dict], envelope: dict, *,
                close: bool = True) -> dict:
        """Validate + decapsulate + issue RECEIPT. Spends nothing.

        Returns {"receipt": ..., "envelope_id": ..., "transit_ns": ...}.
        Raises Refusal (with the failed check named) on any mismatch.
        """
        env_id = envelope["routing"]["envelope_id"]
        # 0. Replay store must be provable before anything is trusted.
        if not self.replay.verify_integrity():
            raise self._refuse("replay_store_unproven",
                               f"replay store integrity unproven: {self.replay.unproven_reason}", env_id)
        if self.replay.unproven:
            raise self._refuse("replay_store_unproven", self.replay.unproven_reason, env_id)
        self.drift.note_envelope()
        # 1. Fragments into the validation buffer (verified only).
        record = None
        for frag in fragments:
            try:
                record = self.buffer.accept(frag)
            except EnvelopeError as e:
                self.drift.note_hash_failure() if "hash" in e.check else self.drift.note_crc_failure()
                raise self._refuse(e.check, e.reason, env_id)
            except BufferFullError as e:
                raise self._refuse("buffer_full", str(e), env_id)
            if record is None:
                # Fragment dropped in-buffer (bad CRC/hash/offset, logged there).
                self.drift.note_crc_failure()
                raise self._refuse("fragment_rejected",
                                   "a fragment failed CRC/hash/offset and was never buffered", env_id)
        if record is None:
            raise self._refuse("fragment_missing", "no fragments accepted", env_id)
        if record.tombstoned:
            raise self._refuse("fragment_tombstoned", record.tombstoned, env_id)
        if not close:
            # A complete record with no CLOSE is finished work the
            # buffer will never reassemble from; release() refuses
            # live incomplete records, so this only frees completed
            # ones. A retry re-buffers its fragments fresh.
            self.buffer.release(env_id)
            raise self._refuse("close_missing", "CLOSE not received; reassembly not attempted", env_id)
        if not record.complete:
            missing = [i for i, ok in enumerate(record.bitmap) if not ok]
            raise self._refuse("fragment_missing", f"fragments missing: {missing}", env_id)
        body_bytes = record.reassemble()
        # The buffer's job ends at reassembly: release the completed
        # record now, so the cap bounds concurrent unprocessed
        # envelopes, not lifetime deliveries (buffer.py). Replay
        # defence does not live in the buffer — the replay store
        # and the kernel spend refuse replays below — so releasing
        # here cannot let a replay execute. Capture the expected
        # whole hash first; the record is gone after this line.
        whole_expected = record.whole_payload_hash
        self.buffer.release(env_id)
        # 2. A revoked key is refused by name before the seal is
        #    verified: the pin is already gone from the roster, so
        #    without this the refusal would read "roster" and hide
        #    that the key was trusted and then revoked. The claimed
        #    fingerprint is untrusted here — it only selects the
        #    tombstone; the seal still verifies below. (Policy
        #    checks — store integrity at step 0, key revocation
        #    here — run before the wire seal checks; the wire
        #    check order CRC, hash, signature is unchanged.)
        if envelope["transit"].get("signer_fingerprint") in \
                self.policy.revoked_key_fingerprints:
            raise self._refuse(
                "key_revoked", "signer key revoked locally", env_id,
                sha256_hex(body_bytes))
        # Transit seal first, in check order CRC, then hash, then
        #    signature — so the v2 attacker table holds exactly:
        #    edit payload, leave CRC -> CRC fails; recompute CRC ->
        #    hash fails; recompute CRC+hash -> signature fails.
        try:
            verify_transit_seal(body_bytes, envelope["transit"], self.roster)
        except EnvelopeError as e:
            (self.drift.note_crc_failure() if e.check == "crc"
             else self.drift.note_hash_failure())
            raise self._refuse(e.check, e.reason, env_id, sha256_hex(body_bytes))
        # 3. Whole-payload hash before the kernel sees anything.
        whole = sha256_hex(body_bytes)
        if whole != whole_expected:
            raise self._refuse("whole_hash", "reassembled whole hash does not match fragment record", env_id, whole)
        if whole != envelope["transit"]["hash"]:
            raise self._refuse("whole_hash", "reassembled whole hash does not match transit seal", env_id, whole)
        # The reassembled body IS the envelope. Parse it and use IT as
        # core / authority / routing — never the dict that arrived
        # alongside the fragments, which is unauthenticated. Anything
        # in that dict that disagrees with the sealed body is tamper.
        try:
            import json as _json
            body = _json.loads(body_bytes.decode("utf-8"))
            core, permit, routing = body["core"], body["authority"], body["routing"]
        except Exception as e:
            raise self._refuse("body_parse", f"reassembled body is not valid canonical JSON: {e}", env_id, whole)
        if routing["envelope_id"] != env_id:
            raise self._refuse("routing_envelope_id",
                               "routing envelope_id does not match the fragment record", env_id, whole)
        # Rebuild the envelope from the sealed body for execute().
        # _intent / _artifact_name are unsealed attachments: use
        # .get() here — a missing one is refused with a named
        # body_parse check in _authorize_local_permit (F4), never a
        # KeyError.
        envelope = {"core": core, "authority": permit, "routing": routing,
                    "transit": envelope["transit"],
                    "_intent": envelope.get("_intent"), "_artifact_name": envelope.get("_artifact_name")}
        # 4. Decapsulation continues, reverse order, fail-closed (v2 p.9).
        # Transit time vs baseline (hop receipts).
        for receipt in envelope["transit"].get("receipts", []):
            self.drift.note_transit_ns(receipt["sent_at_ns"] - receipt["received_at_ns"])
        routing = envelope["routing"]
        if routing["destination_node_id"] != self.node_id:
            raise self._refuse("routing_destination",
                               f"envelope addressed to {routing['destination_node_id']}, not {self.node_id}",
                               env_id, whole)
        if routing["source_node_id"] not in self.roster:
            raise self._refuse("routing_source", "source node not on roster", env_id, whole)
        if routing["hop_limit"] <= 0:
            raise self._refuse("hop_limit", "hop limit exhausted", env_id, whole)
        permit = envelope["authority"]
        core = envelope["core"]
        # Replay / clone: spent permit or used nonce, checked before execution.
        if self.replay.is_spent(permit["permit_id"]) or self.replay.is_nonce_used(routing["nonce"]):
            raise self._refuse("replay", "permit already spent or nonce already used", env_id, whole)
        if self.replay.is_revoked(permit["permit_id"]):
            raise self._refuse("revoked", "permit revoked by ABORT", env_id, whole)
        # Authority (wire v1): destination-local permit + recomputed
        # intent. The origin's signature was already verified at the
        # transit seal — it authenticates origin only and is never
        # consulted here. See _authorize_local_permit.
        self._authorize_local_permit(envelope, env_id, whole)
        # Core: state hash against the destination's actual runtime state.
        if core["state_hash"] != hash_obj(self.runtime_state):
            raise self._refuse("core_state", "state hash does not match actual runtime state", env_id, whole)
        # Artifact retrieval: verify on read, and again at load.
        try:
            artifact = self.artifacts.get(envelope["_artifact_name"], core["code_hash"])
            self.artifacts.verify_at_load(envelope["_artifact_name"], core["code_hash"])
        except (FileNotFoundError, ValueError) as e:
            raise self._refuse("artifact_unverifiable", str(e), env_id, whole)
        # Delivered. Issue RECEIPT — delivery only, not execution.
        receipt = {
            "kind": "RECEIPT", "envelope_id": env_id, "permit_id": permit["permit_id"],
            "nonce": routing["nonce"], "delivered_to": self.node_id,
            "received_at_ns": self.clock.now_ns(),
            "issuer_fingerprint": self.key.fingerprint,
        }
        receipt["signature"] = self.key.sign(
            {k: v for k, v in receipt.items() if k != "signature"})
        self.receipts.append(receipt)
        self._delivered[env_id] = {"envelope": envelope, "body_bytes": body_bytes,
                                   "artifact": artifact, "receipt": receipt}
        return {"receipt": receipt, "envelope_id": env_id,
                "transit_ns": 0, "permit_id": permit["permit_id"]}

    # -- execution -----------------------------------------------------
    def execute(self, envelope_id: str) -> dict:
        """Destination kernel second permit check + spend + execute.

        The permit is presented again here, as for a local agent.
        Transit verification never substitutes for this gate. The
        second check is the real GovernanceKernel: ``consume`` on
        the kernel permit token minted at issuance verifies the
        token, its intent binding, and its expiry, spends it once
        in kernel state, and records the outcome in the kernel
        audit chain. The PSAT replay spend after it is transport
        dedup only — it never authorizes anything.
        """
        bundle = self._delivered.get(envelope_id)
        if bundle is None:
            raise self._refuse("not_delivered", "no verified delivery for this envelope", envelope_id)
        envelope = bundle["envelope"]
        permit = envelope["authority"]
        routing = envelope["routing"]
        core = envelope["core"]
        # The store must still be provable at execution time, not
        # only at delivery: a restore between deliver and execute
        # must refuse here too.
        if not self.replay.verify_integrity():
            raise self._refuse("replay_store_unproven",
                               f"replay store integrity unproven: {self.replay.unproven_reason}",
                               envelope_id)
        # A key revoked between deliver and execute refuses here
        # too: the envelope was sealed while the key was trusted,
        # but trust has since been removed, and execution must
        # not proceed on revoked trust.
        if envelope["transit"].get("signer_fingerprint") in \
                self.policy.revoked_key_fingerprints:
            raise self._refuse(
                "key_revoked", "signer key revoked locally", envelope_id)
        # Kernel second check: re-run the destination-local
        # authorization fresh (catches revocation / expiry between
        # deliver and execute) and re-verify the recomputed intent.
        # Transit verification never substitutes for this gate, and
        # no origin signature is consulted here.
        _permit, _recomputed, kernel_intent, kernel_token = self._authorize_local_permit(
            envelope, envelope_id)
        if self.replay.is_spent(permit["permit_id"]) or self.replay.is_nonce_used(routing["nonce"]):
            raise self._refuse("kernel_replay", "kernel: permit already spent", envelope_id)
        if self.replay.is_revoked(permit["permit_id"]):
            raise self._refuse("kernel_revoked", "kernel: permit revoked", envelope_id)
        # F3 (independent check): re-check the state hash against
        # the destination's actual runtime state BEFORE execution,
        # and re-verify the artifact, exactly as deliver() does.
        # State changed between deliver and execute must not spend.
        if core["state_hash"] != hash_obj(self.runtime_state):
            raise self._refuse("core_state", "state hash does not match actual runtime state", envelope_id)
        try:
            artifact = self.artifacts.get(envelope["_artifact_name"], core["code_hash"])
            self.artifacts.verify_at_load(envelope["_artifact_name"], core["code_hash"])
        except (FileNotFoundError, ValueError) as e:
            raise self._refuse("artifact_unverifiable", str(e), envelope_id)
        # The real second check: the destination kernel spends its
        # own permit token. A False here means the kernel refused
        # (expired, wrong intent, bad token, or already spent in
        # kernel state) — the kernel recorded the refusal in its
        # audit chain, and nothing executes. This spend is the
        # authority; the PSAT replay spend below it is dedup only.
        if not self.kernel.consume(kernel_token, kernel_intent):
            raise self._refuse(
                "kernel_permit",
                "GovernanceKernel refused the kernel permit token "
                "(expired, intent mismatch, or already spent)",
                envelope_id)
        # Spend the PSAT replay record atomically, then execute
        # (simulated effect — the artifact is data, not arbitrary
        # code; see docs/psat-first-real-path.md).
        # Review F4: if the replay spend fails AFTER the kernel
        # token was consumed, the kernel permit is already burned
        # and nothing executes — fail-closed either way. Name the
        # failure as a refusal record instead of letting a raw
        # exception propagate; the evidence is about what happened,
        # not about authority.
        #
        # Two-store crash window (item 6): the kernel consume and
        # the replay spend cannot share one transaction — the
        # kernel state backend is the kernel's own (abstract here,
        # in-memory in the fixture) and the replay store is a
        # separate SQLite file PSAT owns. The anchor-write
        # sub-window IS closed: spend() raises StoreUnprovenError
        # only after the DB commit landed, so the spend is in the
        # DB and only the checkpoint is stale, by exactly this
        # spend. recover_anchor() re-proves that (it refuses
        # anything but exactly-one-append-ahead) and rewrites the
        # checkpoint, and execution then proceeds with the spend
        # durable. Any other spend failure — the DB commit itself
        # never landed — cannot be recovered in-process: the
        # kernel permit stays burned, nothing executes, and a
        # retry is refused by the kernel itself (its own spent
        # record is the backstop against double execution). See
        # docs/psat-two-store-crash-window-2026-12-04.md.
        try:
            self.replay.spend(permit["permit_id"], envelope_id, routing["nonce"], self.clock.now_ns())
        except StoreUnprovenError:
            if not self.replay.recover_anchor():
                raise self._refuse(
                    "replay_spend_failed",
                    "kernel permit consumed but PSAT replay spend failed "
                    "(recovery checkpoint anchor write failed and the "
                    "anchor could not be re-proven); nothing executed",
                    envelope_id)
        except Exception as e:
            raise self._refuse(
                "replay_spend_failed",
                "kernel permit consumed but PSAT replay spend failed "
                f"({type(e).__name__}: {e}); nothing executed",
                envelope_id)
        result = {"executed": True, "action": permit["scope"]["action"],
                  "resource": permit["scope"]["resource"],
                  "artifact_bytes": len(artifact)}
        evidence = self.evidence.append({
            "kind": "execution", "execution_id": uuid.uuid4().hex,
            "envelope_id": envelope_id, "permit_id": permit["permit_id"],
            "intent_hash": envelope["core"]["intent_hash"],
            "result": result, "at_ns": self.clock.now_ns(),
        })
        del self._delivered[envelope_id]
        return {"execution_evidence": evidence, "result": result}


class LocalChannel:
    """Direct path, origin -> destination. No relay in this first
    real build: Iron's sequence is one direct path, and the relay
    role (courier only) is deferred. A real LAN would be mTLS;
    here the channel is a queue with a simulated 1 ms hop delay,
    so transit-time baselines are meaningful in shape, not in
    absolute value. ``drop_fragment_index`` lets tests inject a
    transport fault without touching the envelope.
    """

    def __init__(self, delay_ms: float = 1.0):
        self.delay_ms = delay_ms

    def transfer(self, bundle: dict, destination: DestinationNode,
                 drop_fragment_index: int | None = None) -> dict:
        envelope = bundle["envelope"]
        fragments = [f for i, f in enumerate(bundle["fragments"])
                     if i != drop_fragment_index]
        time.sleep(self.delay_ms / 1000.0)
        return destination.deliver(fragments, envelope, close=True)
