import json, time, unittest
from pulpo.workspace_blocks import Bounds, WorkspaceRefusal
from pulpo.workspace_canonical import (CanonicalWorkspaceGate, serialize, deserialize, SCHEMA_V1)
from pulpo.revocation_wiring import CanonicalRevocationAuthority, CURRENT, REFUSED, UNKNOWN

class T(unittest.TestCase):
    def setUp(self):
        self.auth=CanonicalRevocationAuthority()
        self.gate=CanonicalWorkspaceGate(self.auth,policy_hash="pol",policy_version=1)
        self.block=self.gate.allocate(principal="mike",session_id="s1",intent_hash="intent",
                                      bounds=Bounds(10,5))
    def bind(self,block=None,**kw):
        d=dict(permit_ref="permit-ref",presenter="mike",nonce="n1",
               expiry_ns=time.time_ns()+10**12); d.update(kw)
        return self.gate.bind_permit(block or self.block,**d)
    def test_allocate_generation_from_authority(self):
        self.assertEqual(self.block.revocation_generation,self.auth.current())
        self.assertEqual(self.gate.validate(self.block),CURRENT)
    def test_roundtrip(self):
        self.assertEqual(deserialize(serialize(self.block)).block_hash,self.block.block_hash)
    def test_tamper_unknown(self):
        env=json.loads(serialize(self.block)); env["principal"]="mallory"
        with self.assertRaises(WorkspaceRefusal): deserialize(json.dumps(env,sort_keys=True,separators=(",",":")).encode())
    def test_extra_field_unknown(self):
        env=json.loads(serialize(self.block)); env["extra"]=1
        with self.assertRaises(WorkspaceRefusal): deserialize(json.dumps(env,sort_keys=True,separators=(",",":")).encode())
    def test_wrong_schema_unknown(self):
        env=json.loads(serialize(self.block)); env["schema"]="pulpo.workspace.v9"
        with self.assertRaises(WorkspaceRefusal): deserialize(json.dumps(env,sort_keys=True,separators=(",",":")).encode())
    def test_malformed_unknown(self):
        for raw in (b"",b"{}",b"not json",b"x"*9000):
            with self.assertRaises(WorkspaceRefusal): deserialize(raw)
    def test_bump_stales_block_refused(self):
        self.auth.bump()
        self.assertEqual(self.gate.validate(self.block),REFUSED)
        with self.assertRaises(WorkspaceRefusal): self.bind()
    def test_future_generation_unknown(self):
        from dataclasses import replace
        b=replace(self.block,revocation_generation=99,block_hash="")
        object.__setattr__(b,"block_hash",b.computed_hash())
        self.assertEqual(self.gate.validate(b),UNKNOWN)
    def test_bind_and_check_current(self):
        new,binding=self.bind()
        self.assertEqual(new.permit_ref,"permit-ref"); self.assertTrue(binding.verify())
        self.assertEqual(self.gate.check_binding(new,binding),CURRENT)
    def test_presenter_mismatch_refused(self):
        with self.assertRaises(WorkspaceRefusal): self.bind(presenter="mallory")
    def test_nonce_replay_refused(self):
        self.bind()
        with self.assertRaises(WorkspaceRefusal): self.bind()
    def test_expired_refused(self):
        with self.assertRaises(WorkspaceRefusal): self.bind(expiry_ns=time.time_ns()-1)
    def test_binding_tamper_unknown(self):
        new,binding=self.bind()
        object.__setattr__(binding,"presenter","mallory")
        self.assertEqual(self.gate.check_binding(new,binding),UNKNOWN)
    def test_binding_dies_at_bump(self):
        new,binding=self.bind(); self.auth.bump()
        self.assertEqual(self.gate.check_binding(new,binding),REFUSED)
    def test_jobview_readonly(self):
        view=self.gate.job_view(self.block)
        self.assertEqual(view.job_id,self.block.job_id)
        for verb in ("allocate","bind_permit","write_permit_ref","switch_in"):
            self.assertFalse(hasattr(view,verb))
    def test_evidence_chain_and_tamper(self):
        self.bind(); self.assertTrue(self.gate.verify_evidence())
        self.gate._evidence[0].detail="forged"
        self.assertFalse(self.gate.verify_evidence())
    def test_unknown_authority_allocate_fails_closed(self):
        self.auth._unknown_reason="test"
        with self.assertRaises(WorkspaceRefusal):
            self.gate.allocate(principal="mike",session_id="s",intent_hash="i",bounds=Bounds(1,1))
    def test_reading_boundary(self):
        r=self.gate.reading()
        self.assertEqual(r["schema"],SCHEMA_V1); self.assertFalse(r["wired"])
        self.assertEqual(r["authority_effect"],"none")
if __name__=="__main__": unittest.main()
