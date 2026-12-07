"""Q3 custody ceremony — key custody, rotation, revocation.

Iron's Q3 answers (2026-11-29): keypair generated on-node,
private never leaves, publics pinned in destination policy,
trust changes are policy changes under the two-signature
design, revocation is local and immediate.

``cryptography`` is an optional dependency (``pulpo[authority]``),
so this module follows the repo's established pattern
(``tests/test_authority_crypto.py``): it imports cleanly without
it and the tests skip, and CI runs them in the ``psat`` job in
``.github/workflows/ci.yml``, which installs ``.[authority]``.

Every signer key here is a clearly-labeled test double,
generated fresh per test. No production or human key was
generated, chosen, or implied: the production enrollment of
real signer keys is a genesis step this build prepares but
does not perform (repo invariant: no governed agent may
create, read, derive, invoke, enroll, export, or impersonate
a human signing credential).
"""
import importlib.util
import os
import stat
import tempfile
import unittest

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

if CRYPTOGRAPHY_AVAILABLE:
    from pulpo.psat.custody import (
        CustodyError, NodeKeyStore, TrustAnchor, apply_trust_change,
        propose_trust_change, revoke_key, sign_change,
    )
    from pulpo.psat.fixture import (
        ARTIFACT_NAME, INTENT, SCOPE, STATE, make_world, wrap_one,
    )
    from pulpo.psat.keys import NodeKey
    from pulpo.psat.node import DestinationNode, OriginNode, Refusal
    from pulpo.psat.policy import (
        DEFAULT_PERMIT_TTL_NS, DestinationPolicy,
    )
    from pulpo.psat.envelope import intent_hash


def _wrap_with_origin(world, origin, *, permit_id=None, **overrides):
    """wrap_one, but with an explicit origin node. Issues a
    fresh destination-local permit unless permit_id is given."""
    from pulpo.psat.drift import GovernedClock
    from pulpo.psat.policy import HANDLER_ID, HANDLER_VERSION
    if permit_id is None:
        permit = world["policy"].issue_permit(
            intent_hash=intent_hash(INTENT), scope=dict(SCOPE))
        permit_id = permit["permit_id"]
        ref_issued = permit["issued_at_ns"]
        ref_expires = permit["expires_at_ns"]
    else:
        now = GovernedClock.wall_ns()
        ref_issued, ref_expires = now, now + DEFAULT_PERMIT_TTL_NS
    kw = {"artifact_bytes": world["artifact_bytes"], "artifact_name": ARTIFACT_NAME,
          "intent": INTENT, "state": STATE, "scope": dict(SCOPE),
          "destination_node_id": "node-b",
          "permit_id": permit_id,
          "permit_issued_at_ns": ref_issued,
          "permit_expires_at_ns": ref_expires,
          "handler_id": HANDLER_ID, "handler_version": HANDLER_VERSION}
    kw.update(overrides)
    return origin.wrap(**kw)


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "install pulpo[authority]")
class PsatCustodyTests(unittest.TestCase):
    def setUp(self):
        self.world = make_world(tempfile.mkdtemp())
        self.tmp = tempfile.mkdtemp()
        # Test-double signers for the two-signature anchor.
        self.signer1 = NodeKey.generate()
        self.signer2 = NodeKey.generate()
        self.anchor = TrustAnchor([
            ("signer-1", self.signer1.public_hex),
            ("signer-2", self.signer2.public_hex),
        ])

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _signed(self, change, *keys):
        """Sign a change with the given (key_id, NodeKey) pairs."""
        return [sign_change(key_id, key, change) for key_id, key in keys]

    def _both_signatures(self, change):
        return self._signed(
            change, ("signer-1", self.signer1), ("signer-2", self.signer2))

    def _pin_node(self, node_id, key):
        """Pin (node_id, key) via the two-signature ceremony."""
        change = propose_trust_change(
            kind="pin", node_id=node_id, public_hex=key.public_hex,
            reason=f"pin {node_id} for test")
        return apply_trust_change(
            self.world["policy"], change,
            self._both_signatures(change), self.anchor)

    # -- on-node key store ----------------------------------------------
    def test_keystore_generate_and_load(self):
        store = NodeKeyStore(os.path.join(self.tmp, "node-a"))
        key = store.generate()
        self.assertEqual(os.stat(store.private_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(store.directory).st_mode & 0o777, 0o700)
        self.assertTrue(os.path.exists(store.public_path))
        loaded = NodeKeyStore(os.path.join(self.tmp, "node-a")).load()
        self.assertEqual(loaded.fingerprint, key.fingerprint)
        self.assertEqual(loaded.public_hex, key.public_hex)
        self.assertEqual(store.public_hex, key.public_hex)
        self.assertEqual(store.fingerprint, key.fingerprint)

    def test_keystore_generate_twice_refuses(self):
        store = NodeKeyStore(os.path.join(self.tmp, "node-a"))
        store.generate()
        with self.assertRaises(CustodyError):
            store.generate()

    def test_keystore_load_refuses_loose_private_mode(self):
        store = NodeKeyStore(os.path.join(self.tmp, "node-a"))
        store.generate()
        os.chmod(store.private_path, 0o644)
        with self.assertRaises(CustodyError):
            NodeKeyStore(os.path.join(self.tmp, "node-a")).load()

    def test_keystore_load_refuses_symlink_private(self):
        real = os.path.join(self.tmp, "real")
        store = NodeKeyStore(real)
        store.generate()
        link_dir = os.path.join(self.tmp, "link")
        os.makedirs(link_dir)
        os.symlink(store.private_path, os.path.join(link_dir, "node_key.pem"))
        with self.assertRaises(CustodyError):
            NodeKeyStore(link_dir).load()

    def test_keystore_load_refuses_mismatched_public(self):
        store = NodeKeyStore(os.path.join(self.tmp, "node-a"))
        store.generate()
        other = NodeKey.generate()
        from cryptography.hazmat.primitives import serialization
        with open(store.public_path, "wb") as f:
            f.write(other.public.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo))
        with self.assertRaises(CustodyError):
            NodeKeyStore(os.path.join(self.tmp, "node-a")).load()

    def test_keystore_load_without_key_refuses(self):
        with self.assertRaises(CustodyError):
            NodeKeyStore(os.path.join(self.tmp, "empty")).load()

    def test_keystore_private_never_leaves_as_a_file(self):
        # The only files the store writes are the private key
        # (0600) and the public key. The private PEM bytes
        # appear in no other file, and there is no export API.
        store = NodeKeyStore(os.path.join(self.tmp, "node-a"))
        store.generate()
        self.assertEqual(sorted(os.listdir(store.directory)),
                         ["node_key.pem", "node_public.pem"])
        with open(store.private_path, "rb") as f:
            private_pem = f.read()
        with open(store.public_path, "rb") as f:
            self.assertNotIn(private_pem, f.read())
        self.assertFalse(hasattr(store, "export"))
        self.assertFalse(hasattr(store, "private_bytes"))

    def test_read_public_hands_over_public_only(self):
        store = NodeKeyStore(os.path.join(self.tmp, "node-a"))
        key = store.generate()
        public_hex, fingerprint = NodeKeyStore.read_public(store.public_path)
        self.assertEqual(public_hex, key.public_hex)
        self.assertEqual(fingerprint, key.fingerprint)

    # -- two-signature anchor -------------------------------------------
    def test_anchor_needs_exactly_two_signers(self):
        with self.assertRaises(CustodyError):
            TrustAnchor([("only", self.signer1.public_hex)])
        with self.assertRaises(CustodyError):
            TrustAnchor([("s1", self.signer1.public_hex),
                         ("s2", self.signer2.public_hex),
                         ("s3", NodeKey.generate().public_hex)])

    def test_anchor_refuses_same_key_twice(self):
        with self.assertRaises(CustodyError):
            TrustAnchor([("s1", self.signer1.public_hex),
                         ("s2", self.signer1.public_hex)])
        with self.assertRaises(CustodyError):
            TrustAnchor([("same", self.signer1.public_hex),
                         ("same", self.signer2.public_hex)])

    def test_one_signature_refuses(self):
        change = propose_trust_change(
            kind="pin", node_id="node-c", public_hex=NodeKey.generate().public_hex,
            reason="one signature is not a policy change")
        with self.assertRaises(CustodyError):
            apply_trust_change(self.world["policy"], change,
                               self._signed(change, ("signer-1", self.signer1)),
                               self.anchor)
        self.assertNotIn("node-c", self.world["policy"].pinned_keys)

    def test_same_signer_twice_refuses(self):
        change = propose_trust_change(
            kind="pin", node_id="node-c", public_hex=NodeKey.generate().public_hex,
            reason="two DISTINCT signers required")
        sigs = self._signed(change, ("signer-1", self.signer1),
                            ("signer-1", self.signer1))
        with self.assertRaises(CustodyError):
            apply_trust_change(self.world["policy"], change, sigs, self.anchor)
        self.assertNotIn("node-c", self.world["policy"].pinned_keys)

    def test_unenrolled_signer_refuses(self):
        stranger = NodeKey.generate()
        change = propose_trust_change(
            kind="pin", node_id="node-c", public_hex=NodeKey.generate().public_hex,
            reason="unenrolled signer")
        sigs = self._signed(change, ("signer-1", self.signer1),
                            ("stranger", stranger))
        with self.assertRaises(CustodyError):
            apply_trust_change(self.world["policy"], change, sigs, self.anchor)
        self.assertNotIn("node-c", self.world["policy"].pinned_keys)

    def test_tampered_change_after_signing_refuses(self):
        key = NodeKey.generate()
        change = propose_trust_change(
            kind="pin", node_id="node-c", public_hex=key.public_hex,
            reason="tamper me")
        sigs = self._both_signatures(change)
        change["node_id"] = "node-evil"
        with self.assertRaises(CustodyError):
            apply_trust_change(self.world["policy"], change, sigs, self.anchor)
        self.assertNotIn("node-evil", self.world["policy"].pinned_keys)
        self.assertNotIn("node-c", self.world["policy"].pinned_keys)

    def test_fingerprint_must_match_public(self):
        key = NodeKey.generate()
        change = propose_trust_change(
            kind="pin", node_id="node-c", public_hex=key.public_hex,
            reason="fingerprint swapped")
        change["fingerprint"] = "0" * 64
        sigs = self._both_signatures(change)
        with self.assertRaises(CustodyError):
            apply_trust_change(self.world["policy"], change, sigs, self.anchor)
        self.assertNotIn("node-c", self.world["policy"].pinned_keys)

    # -- pin -------------------------------------------------------------
    def test_pin_via_ceremony_then_envelope_delivers(self):
        w = self.world
        new_key = NodeKey.generate()
        applied = self._pin_node("node-c", new_key)
        self.assertEqual(applied["kind"], "pin")
        self.assertEqual(applied["signer_key_ids"], ["signer-1", "signer-2"])
        self.assertEqual(w["policy"].pinned_keys["node-c"],
                         (new_key.public_hex, new_key.fingerprint))
        origin_c = OriginNode("node-c", new_key)
        bundle = _wrap_with_origin(w, origin_c)
        out = w["channel"].transfer(bundle, w["dest"])
        executed = w["dest"].execute(bundle["envelope"]["routing"]["envelope_id"])
        self.assertEqual(out["receipt"]["delivered_to"], "node-b")
        self.assertTrue(executed["result"]["executed"])

    def test_pin_over_existing_key_refuses_use_rotate(self):
        w = self.world
        other = NodeKey.generate()
        change = propose_trust_change(
            kind="pin", node_id="node-a", public_hex=other.public_hex,
            reason="pin over an existing pin")
        with self.assertRaises(CustodyError):
            apply_trust_change(w["policy"], change,
                               self._both_signatures(change), self.anchor)
        self.assertEqual(w["policy"].pinned_keys["node-a"],
                         (w["origin_key"].public_hex,
                          w["origin_key"].fingerprint))

    def test_pin_same_fingerprint_twice_refuses(self):
        w = self.world
        change = propose_trust_change(
            kind="pin", node_id="node-a", public_hex=w["origin_key"].public_hex,
            reason="already pinned")
        with self.assertRaises(CustodyError):
            apply_trust_change(w["policy"], change,
                               self._both_signatures(change), self.anchor)

    # -- rotation ----------------------------------------------------------
    def test_rotate_old_key_refused_new_key_works(self):
        w = self.world
        # Old key works before rotation.
        bundle = wrap_one(w)
        w["channel"].transfer(bundle, w["dest"])
        w["dest"].execute(bundle["envelope"]["routing"]["envelope_id"])
        # Rotate: fresh on-node key, one atomic change.
        store = NodeKeyStore(os.path.join(self.tmp, "node-a-new"))
        new_key = store.generate()
        change = propose_trust_change(
            kind="rotate", node_id="node-a", public_hex=new_key.public_hex,
            supersedes_fingerprint=w["origin_key"].fingerprint,
            reason="scheduled rotation")
        apply_trust_change(w["policy"], change,
                           self._both_signatures(change), self.anchor)
        self.assertEqual(w["policy"].pinned_keys["node-a"],
                         (new_key.public_hex, new_key.fingerprint))
        self.assertIn(w["origin_key"].fingerprint,
                      w["policy"].revoked_key_fingerprints)
        # Old key: refused by name, nothing spent.
        old_bundle = wrap_one(w)
        with self.assertRaises(Refusal) as ctx:
            w["channel"].transfer(old_bundle, w["dest"])
        self.assertEqual("key_revoked", ctx.exception.check)
        # The refused envelope spent nothing: the same permit
        # delivers under the new key.
        new_origin = OriginNode("node-a", new_key)
        good = _wrap_with_origin(
            w, new_origin, permit_id=old_bundle["permit"]["permit_id"],
            permit_issued_at_ns=old_bundle["permit"]["issued_at_ns"],
            permit_expires_at_ns=old_bundle["permit"]["expires_at_ns"])
        out = w["channel"].transfer(good, w["dest"])
        executed = w["dest"].execute(good["envelope"]["routing"]["envelope_id"])
        self.assertEqual(out["receipt"]["delivered_to"], "node-b")
        self.assertTrue(executed["result"]["executed"])

    def test_rotate_wrong_supersedes_refuses(self):
        w = self.world
        new_key = NodeKey.generate()
        change = propose_trust_change(
            kind="rotate", node_id="node-a", public_hex=new_key.public_hex,
            supersedes_fingerprint="0" * 64,
            reason="wrong supersedes")
        with self.assertRaises(CustodyError):
            apply_trust_change(w["policy"], change,
                               self._both_signatures(change), self.anchor)
        self.assertEqual(w["policy"].pinned_keys["node-a"],
                         (w["origin_key"].public_hex,
                          w["origin_key"].fingerprint))
        self.assertNotIn(new_key.fingerprint,
                         w["policy"].revoked_key_fingerprints)

    def test_rotate_unpinned_node_refuses(self):
        w = self.world
        new_key = NodeKey.generate()
        change = propose_trust_change(
            kind="rotate", node_id="node-z", public_hex=new_key.public_hex,
            supersedes_fingerprint="0" * 64,
            reason="nothing to rotate")
        with self.assertRaises(CustodyError):
            apply_trust_change(w["policy"], change,
                               self._both_signatures(change), self.anchor)
        self.assertNotIn("node-z", w["policy"].pinned_keys)

    # -- revocation: local, immediate -------------------------------------
    def test_revoke_key_refuses_envelopes_immediately(self):
        w = self.world
        bundle = wrap_one(w)
        record = revoke_key(w["policy"],
                            fingerprint=w["origin_key"].fingerprint,
                            reason="key compromised", node_id="node-a")
        self.assertEqual(record["kind"], "revoke")
        self.assertEqual(record["actor"], "local-operator")
        self.assertNotIn("node-a", w["policy"].pinned_keys)
        with self.assertRaises(Refusal) as ctx:
            w["channel"].transfer(bundle, w["dest"])
        self.assertEqual("key_revoked", ctx.exception.check)
        # Nothing spent: the same permit delivers from a
        # still-trusted origin.
        new_key = NodeKey.generate()
        self._pin_node("node-c", new_key)
        good = _wrap_with_origin(
            w, OriginNode("node-c", new_key),
            permit_id=bundle["permit"]["permit_id"],
            permit_issued_at_ns=bundle["permit"]["issued_at_ns"],
            permit_expires_at_ns=bundle["permit"]["expires_at_ns"])
        out = w["channel"].transfer(good, w["dest"])
        self.assertEqual(out["receipt"]["delivered_to"], "node-b")

    def test_revoke_between_deliver_and_execute_refuses(self):
        w = self.world
        bundle = wrap_one(w)
        w["channel"].transfer(bundle, w["dest"])
        revoke_key(w["policy"], fingerprint=w["origin_key"].fingerprint,
                   reason="revoked after delivery", node_id="node-a")
        with self.assertRaises(Refusal) as ctx:
            w["dest"].execute(bundle["envelope"]["routing"]["envelope_id"])
        self.assertEqual("key_revoked", ctx.exception.check)
        # The refused execute did not burn the kernel permit:
        # the token minted at issuance is still consumable.
        token, kernel_intent = w["policy"].kernel_permit(
            bundle["permit"]["permit_id"])
        self.assertTrue(w["kernel"].consume(token, kernel_intent))

    def test_revoked_fingerprint_can_never_be_pinned_again(self):
        w = self.world
        revoke_key(w["policy"], fingerprint=w["origin_key"].fingerprint,
                   reason="tombstone", node_id="node-a")
        change = propose_trust_change(
            kind="pin", node_id="node-a", public_hex=w["origin_key"].public_hex,
            reason="re-pin a revoked key")
        with self.assertRaises(CustodyError):
            apply_trust_change(w["policy"], change,
                               self._both_signatures(change), self.anchor)
        self.assertNotIn("node-a", w["policy"].pinned_keys)

    def test_revoke_unknown_fingerprint_tombstones_it(self):
        w = self.world
        stranger = NodeKey.generate()
        revoke_key(w["policy"], fingerprint=stranger.fingerprint,
                   reason="compromised before it was ever pinned")
        self.assertIn(stranger.fingerprint,
                      w["policy"].revoked_key_fingerprints)
        change = propose_trust_change(
            kind="pin", node_id="node-z", public_hex=stranger.public_hex,
            reason="too late")
        with self.assertRaises(CustodyError):
            apply_trust_change(w["policy"], change,
                               self._both_signatures(change), self.anchor)

    def test_revoke_wrong_node_id_refuses_with_pin_intact(self):
        w = self.world
        with self.assertRaises(CustodyError):
            revoke_key(w["policy"], fingerprint=w["origin_key"].fingerprint,
                       reason="wrong node", node_id="node-b")
        self.assertIn("node-a", w["policy"].pinned_keys)
        self.assertNotIn(w["origin_key"].fingerprint,
                         w["policy"].revoked_key_fingerprints)

    # -- the roster is policy, not an editable dict -----------------------
    def test_roster_is_read_only_view_of_policy(self):
        w = self.world
        self.assertEqual(dict(w["dest"].roster), dict(w["roster"]))
        with self.assertRaises(TypeError):
            w["dest"].roster["node-z"] = ("00" * 32, "0" * 64)
        self.assertNotIn("node-z", w["policy"].pinned_keys)

    def test_node_construction_with_disagreeing_roster_refuses(self):
        w = self.world
        other = NodeKey.generate()
        bad_roster = dict(w["roster"])
        bad_roster["node-a"] = (other.public_hex, other.fingerprint)
        with self.assertRaises(TypeError):
            DestinationNode("node-b", w["dest_key"], bad_roster,
                            w["replay"], w["store"], dict(STATE),
                            policy=w["policy"], kernel=w["kernel"])

    def test_node_seeds_policy_without_pins_at_setup(self):
        # Setup-time initial pinning: a policy built with no
        # pinned keys takes its initial trust from the node
        # constructor roster, exactly like the pinned handler
        # table is built at setup.
        from pulpo.kernel import GovernanceKernel, Intent, Policy
        import secrets
        from pulpo.psat.clock import ClockDiscipline
        from pulpo.psat.drift import DriftMonitor
        from pulpo.psat.policy import pinned_handler_table
        from pulpo.psat.canonical import sha256_hex
        w = self.world
        kernel = GovernanceKernel(
            Policy(frozenset({"record"}), 10,
                   permit_ttl_ns=DEFAULT_PERMIT_TTL_NS),
            secret=secrets.token_bytes(32),
            clock=w["clock"].now_ns)
        policy = DestinationPolicy(
            destination_node_id="node-b", kernel=kernel,
            pinned_intents=pinned_handler_table(
                ARTIFACT_NAME, sha256_hex(w["artifact_bytes"]),
                INTENT, Intent("psat", "record", "node:node-b", 0)))
        self.assertEqual(policy.pinned_keys, {})
        node = DestinationNode("node-b", w["dest_key"], w["roster"],
                               w["replay"], w["store"], dict(STATE),
                               drift=DriftMonitor(), policy=policy,
                               kernel=kernel, clock=w["clock"])
        self.assertEqual(dict(node.roster), dict(w["roster"]))
        self.assertEqual(policy.pinned_keys, dict(w["roster"]))

    def test_policy_rejects_mismatched_pin_at_construction(self):
        w = self.world
        with self.assertRaises(TypeError):
            DestinationPolicy(
                destination_node_id="node-b", kernel=w["kernel"],
                pinned_intents={},
                pinned_keys={"node-a": (w["origin_key"].public_hex, "0" * 64)})

    # -- end-to-end ceremony ----------------------------------------------
    def test_full_ceremony_generate_pin_rotate_revoke(self):
        w = self.world
        # Generate on-node, hand over the public file only.
        store = NodeKeyStore(os.path.join(self.tmp, "node-c"))
        key = store.generate()
        public_hex, fingerprint = NodeKeyStore.read_public(store.public_path)
        self.assertEqual((public_hex, fingerprint),
                         (key.public_hex, key.fingerprint))
        # Pin through the two-signature ceremony.
        self._pin_node("node-c", key)
        origin_c = OriginNode("node-c", store.load())
        bundle = _wrap_with_origin(w, origin_c)
        w["channel"].transfer(bundle, w["dest"])
        w["dest"].execute(bundle["envelope"]["routing"]["envelope_id"])
        # Rotate to a fresh on-node key.
        store2 = NodeKeyStore(os.path.join(self.tmp, "node-c-new"))
        new_key = store2.generate()
        change = propose_trust_change(
            kind="rotate", node_id="node-c", public_hex=new_key.public_hex,
            supersedes_fingerprint=fingerprint, reason="rotation")
        apply_trust_change(w["policy"], change,
                           self._both_signatures(change), self.anchor)
        self.assertEqual(len(w["policy"].trust_changes), 3)  # pin, revoke, rotate
        # Old key refused, new key works.
        with self.assertRaises(Refusal) as ctx:
            w["channel"].transfer(_wrap_with_origin(w, origin_c), w["dest"])
        self.assertEqual("key_revoked", ctx.exception.check)
        bundle2 = _wrap_with_origin(w, OriginNode("node-c", new_key))
        w["channel"].transfer(bundle2, w["dest"])
        w["dest"].execute(bundle2["envelope"]["routing"]["envelope_id"])
        # Revoke locally and immediately.
        revoke_key(w["policy"], fingerprint=new_key.fingerprint,
                   reason="decommissioned", node_id="node-c")
        with self.assertRaises(Refusal) as ctx:
            w["channel"].transfer(_wrap_with_origin(
                w, OriginNode("node-c", new_key)), w["dest"])
        self.assertEqual("key_revoked", ctx.exception.check)


if __name__ == "__main__":
    unittest.main()
