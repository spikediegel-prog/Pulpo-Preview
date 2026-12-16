"""GROM cartridge adversarial tests: stream-and-verify only."""

import ast
import json
import unittest
from hashlib import sha256
from pathlib import Path

from pulpo.grom_cartridge import (
    BindingContext,
    CartridgeRejected,
    CartridgeTrust,
    build_cartridge,
    load_cartridge,
    open_cartridge,
)
from pulpo.regulation_packs import PackTrustConfig
from tests.authority_support import HmacTestVerifier

NOW = 2_000_000_000
FAR = 9_000_000_000_000


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def pack_bundle(signer, *, pack_id="eu-ai-act", version="1.0.0",
                jurisdiction="EU", rules=None, **manifest_over):
    raw_rules = rules if rules is not None else [
        {"rule_id": "deny-x", "effect": "narrow", "prohibited": True,
         "match": {"action": "identify"}},
    ]
    manifest = {
        "pack_id": pack_id, "pack_name": "Test", "version": version,
        "jurisdiction": jurisdiction, "core_version_min": "0.1.0",
        "core_version_max": None, "arch_version_min": "0.1.0",
        "arch_version_max": None, "signature": "", "hash": "",
        "expires_ns": FAR, "languages": ["en"], "coverage": {},
    }
    manifest.update(manifest_over)
    normalized = [{
        "rule_id": r["rule_id"], "effect": r["effect"],
        "match": dict(r.get("match") or {}),
        "prohibited": bool(r.get("prohibited", False)),
        "approval": r.get("approval"), "evidence": list(r.get("evidence") or []),
    } for r in raw_rules]
    content = {
        "manifest": {k: v for k, v in manifest.items()
                     if k not in ("signature", "hash")},
        "rules": normalized, "prohibited": [], "notices": {},
    }
    signing = canonical(content)
    manifest["hash"] = sha256(signing).hexdigest()
    manifest["signature"] = signer.sign(signing)
    return canonical({"manifest": manifest, "rules": raw_rules,
                      "prohibited": [], "notices": {}})


class Sink:
    def __init__(self, refuse=False):
        self.calls = []
        self.refuse = refuse

    def prepare(self, payload):
        self.calls.append(payload)
        if self.refuse:
            raise RuntimeError("staging refused")
        return "staging-bank-hash"


class GromTests(unittest.TestCase):
    def setUp(self):
        self.pack_signer = HmacTestVerifier()
        self.attester = HmacTestVerifier()
        self.attester.authority_id = "distribution:test"
        self.trust = CartridgeTrust(
            attestation_signer_id="distribution:test",
            attestation_verifier=self.attester,
            pack_trust=PackTrustConfig(
                signer_id="authority:test-owner", verifier=self.pack_signer),
            envelope_verifier=lambda data: json.loads(data),
        )
        self.binding = BindingContext(
            live_bank_hash="a" * 64, bank_epoch=3,
            live_policy_hash="b" * 64, core_version="0.1.0",
            framework_version="0.1.0")
        self.sink = Sink()

    def cartridge(self, contents=None, **kwargs):
        if contents is None:
            contents = [{
                "kind": "regulation_pack", "id": "eu-ai-act",
                "version": "1.0.0", "jurisdiction": "EU",
                "data": pack_bundle(self.pack_signer),
            }]
        return build_cartridge(
            cartridge_id="cart-1", contents=contents,
            issued_at_ns=NOW - 1000, expires_ns=FAR,
            signer=self.attester.sign, **kwargs)

    def load(self, data, binding=None, sink=None, trust=None):
        return load_cartridge(
            data, trust or self.trust, binding=binding or self.binding,
            sink=sink or self.sink, operator="operator:owner",
            load_id="load-1", clock=lambda: NOW)

    def test_happy_path_stages_once_all_or_nothing(self):
        reading = self.load(self.cartridge())
        self.assertEqual(reading["status"], "STAGED")
        self.assertEqual(len(self.sink.calls), 1)
        self.assertEqual(self.sink.calls[0]["packs"][0]["pack_id"], "eu-ai-act")
        self.assertEqual(reading["authority_effect"], "none")
        verbs = [r["verb"] for r in reading["records"]]
        self.assertEqual(verbs, ["cartridge_load_started",
                                 "cartridge_verified", "cartridge_staged"])

    def test_port_has_no_seek_or_partial_api(self):
        reader = open_cartridge(self.cartridge(), self.trust, clock=lambda: NOW)
        for name in ("seek", "rewind", "read_at", "peek", "flip", "map",
                     "execute", "prepare"):
            self.assertFalse(hasattr(reader, name), name)
        chunk = reader.next_chunk()
        self.assertIsInstance(chunk, bytes)
        reading = reader.finish(binding=self.binding, sink=self.sink,
                                operator="op", load_id="l")
        self.assertEqual(reading["status"], "STAGED")

    def test_chunk_bit_flip_quarantines_nothing_staged(self):
        data = bytearray(self.cartridge())
        data[-5] ^= 0x01
        reading = self.load(bytes(data))
        self.assertEqual(reading["status"], "UNKNOWN")
        self.assertEqual(reading["reason"], "chunk_hash_mismatch")
        self.assertEqual(self.sink.calls, [])

    def test_truncated_and_trailing_bytes_refuse(self):
        data = self.cartridge()
        self.assertEqual(self.load(data[:-10])["status"], "UNKNOWN")
        reading = self.load(data + b"extra")
        self.assertEqual(reading["reason"], "trailing_bytes")
        self.assertEqual(self.sink.calls, [])

    def test_forged_attestation_refuses_at_header(self):
        other = HmacTestVerifier(secret=b"forged-attestation")
        other.authority_id = "distribution:test"
        trust = CartridgeTrust(
            attestation_signer_id="distribution:test",
            attestation_verifier=other, pack_trust=self.trust.pack_trust)
        reading = self.load(self.cartridge(), trust=trust)
        self.assertEqual(reading["reason"], "attestation_invalid")
        self.assertEqual(reading["phase"], "header")

    def test_valid_attestation_over_widening_pack_refuses_whole(self):
        widening = pack_bundle(self.pack_signer, rules=[
            {"rule_id": "w", "effect": "allow", "match": {}}])
        good = pack_bundle(self.pack_signer, pack_id="ca", jurisdiction="CA")
        data = self.cartridge(contents=[
            {"kind": "regulation_pack", "id": "eu-ai-act", "version": "1.0.0",
             "jurisdiction": "EU", "data": widening},
            {"kind": "regulation_pack", "id": "ca", "version": "1.0.0",
             "jurisdiction": "CA", "data": good},
        ])
        reading = self.load(data)
        self.assertEqual(reading["status"], "UNKNOWN")
        self.assertEqual(self.sink.calls, [])  # no partial stage

    def test_self_required_pack_refuses(self):
        data = self.cartridge(contents=[{
            "kind": "regulation_pack", "id": "eu-ai-act", "version": "1.0.0",
            "jurisdiction": "EU",
            "data": pack_bundle(self.pack_signer, required=True)}])
        self.assertEqual(self.load(data)["status"], "UNKNOWN")
        self.assertEqual(self.sink.calls, [])

    def test_expired_and_stale_binding_refuse(self):
        expired = build_cartridge(
            cartridge_id="old", contents=[{
                "kind": "regulation_pack", "id": "eu-ai-act",
                "version": "1.0.0", "jurisdiction": "EU",
                "data": pack_bundle(self.pack_signer)}],
            issued_at_ns=1, expires_ns=NOW - 1, signer=self.attester.sign)
        self.assertEqual(self.load(expired)["reason"], "cartridge_expired")
        stale = self.cartridge(target={"min_bank_epoch": 99})
        self.assertEqual(self.load(stale)["reason"], "stale_bank_epoch")
        cas = self.cartridge(target={"expected_live_bank_hash": "c" * 64})
        self.assertEqual(self.load(cas)["reason"], "live_bank_cas_mismatch")

    def test_replay_and_revoked_refuse(self):
        data = self.cartridge()
        reader = open_cartridge(data, self.trust, clock=lambda: NOW)
        replay = BindingContext(
            loaded_cartridge_hashes=frozenset({reader.cartridge_hash}))
        self.assertEqual(self.load(data, binding=replay)["reason"],
                         "cartridge_replay")
        revoked = BindingContext(
            revoked_cartridge_hashes=frozenset({reader.cartridge_hash}))
        self.assertEqual(self.load(data, binding=revoked)["reason"],
                         "cartridge_revoked")

    def test_envelope_chain_and_stale_revocation(self):
        envelope = canonical({
            "policy_hash": "d" * 64, "previous_policy_hash": "b" * 64,
            "version": 2, "expires_ns": FAR})
        data = self.cartridge(contents=[{
            "kind": "policy_envelope", "id": "core", "version": "2",
            "data": envelope}])
        self.assertEqual(self.load(data)["status"], "STAGED")
        bad_chain = BindingContext(live_policy_hash="e" * 64)
        self.assertEqual(self.load(data, binding=bad_chain)["reason"],
                         "envelope_chain_mismatch")
        stale = BindingContext(live_policy_hash="b" * 64,
                               revocation_fresh=False)
        self.assertEqual(self.load(data, binding=stale)["reason"],
                         "revocation_state_stale")

    def test_duplicate_pack_and_entry_cap_refuse_at_header(self):
        entry = {"kind": "regulation_pack", "id": "eu-ai-act",
                 "version": "1.0.0", "jurisdiction": "EU",
                 "data": pack_bundle(self.pack_signer)}
        with self.assertRaises(CartridgeRejected):
            open_cartridge(self.cartridge(contents=[entry, entry]),
                           self.trust, clock=lambda: NOW)
        many = [dict(entry, id=f"p{i}") for i in range(18)]
        with self.assertRaises(CartridgeRejected):
            open_cartridge(self.cartridge(contents=many),
                           self.trust, clock=lambda: NOW)

    def test_prepare_refusal_quarantines_live_untouched(self):
        reading = self.load(self.cartridge(), sink=Sink(refuse=True))
        self.assertEqual(reading["status"], "UNKNOWN")
        self.assertEqual(reading["reason"], "prepare_refused")
        self.assertTrue(reading["records"][-1]["live_untouched"])

    def test_no_authority_imports(self):
        path = Path(__file__).resolve().parents[1] / "pulpo" / "grom_cartridge.py"
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            elif isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
        for banned in ("kernel", "state", "service", "cli", "control_center"):
            self.assertFalse(any(banned in name for name in imported), banned)


if __name__ == "__main__":
    unittest.main()
