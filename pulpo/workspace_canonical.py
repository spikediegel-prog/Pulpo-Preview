"""Workspace canonical schema/evidence/permit binding (Austin seq #2).

Wraps workspace_blocks with: versioned canonical envelope + strict
deserialize (unknown/malformed/tampered = UNKNOWN, never repaired),
generation only via CanonicalRevocationAuthority (seq #1; caller-
supplied generation ends), permit reference binding to exact block /
presenter / session / intent / policy / generation / nonce / expiry
(replay refused), hash-chained evidence. Permit slot stays
reference-only; consume remains canonical atomic elsewhere, never
group-commit. JobView read-only unchanged. Library surface,
wired=False until kernel/service adopts; grants no authority.
"""
from __future__ import annotations
import hashlib, json, threading, time
from dataclasses import dataclass
from typing import Any, Optional
from .workspace_blocks import (Bounds, JobView, WorkspaceBlock, WorkspaceGate,
                               WorkspaceLane, WorkspaceRefusal, WorkspaceRegistry)
from .revocation_wiring import CanonicalRevocationAuthority, CURRENT, REFUSED, UNKNOWN

SCHEMA_V1 = "pulpo.workspace.v1"
MAX_ENVELOPE_BYTES = 8192
_FIELDS = {"schema","job_id","parent_job_id","principal","session_id","intent_hash",
 "policy_hash","policy_version","revocation_generation","pack_epochs","audit_head_hash",
 "audit_seq","bounds","sensor_pricing_hash","execution_context_hash","return_wp",
 "permit_ref","evidence_cursor","return_pc","status","block_version","prev_block_hash","block_hash"}

def _canon(v): return json.dumps(v, sort_keys=True, separators=(",",":")).encode()

@dataclass(frozen=True)
class PermitBinding:
    permit_ref: str; presenter: str; principal: str; session_id: str
    intent_hash: str; policy_hash: str; policy_version: int
    revocation_generation: int; nonce: str; issued_ns: int; expiry_ns: int
    block_hash: str; binding_hash: str = ""
    def compute(self):
        body=[self.permit_ref,self.presenter,self.principal,self.session_id,self.intent_hash,
              self.policy_hash,self.policy_version,self.revocation_generation,self.nonce,
              self.issued_ns,self.expiry_ns,self.block_hash]
        return hashlib.sha256(_canon(body)).hexdigest()
    def verify(self): return bool(self.binding_hash) and self.binding_hash==self.compute()

@dataclass
class _Evidence:
    seq:int; kind:str; detail:str; prev_hash:str; ts_ns:int; hash:str=""
    def compute(self):
        return hashlib.sha256(_canon([self.seq,self.kind,self.detail,self.prev_hash,self.ts_ns])).hexdigest()
    def as_dict(self): return {"seq":self.seq,"kind":self.kind,"detail":self.detail,
        "prev_hash":self.prev_hash,"hash":self.hash,"ts_ns":self.ts_ns}

def serialize(block: WorkspaceBlock) -> bytes:
    env={"schema":SCHEMA_V1,"job_id":block.job_id,"parent_job_id":block.parent_job_id,
     "principal":block.principal,"session_id":block.session_id,"intent_hash":block.intent_hash,
     "policy_hash":block.policy_hash,"policy_version":block.policy_version,
     "revocation_generation":block.revocation_generation,
     "pack_epochs":[list(p) for p in block.pack_epochs],"audit_head_hash":block.audit_head_hash,
     "audit_seq":block.audit_seq,"bounds":block.bounds.as_dict(),
     "sensor_pricing_hash":block.sensor_pricing_hash,
     "execution_context_hash":block.execution_context_hash,"return_wp":block.return_wp,
     "permit_ref":block.permit_ref,"evidence_cursor":block.evidence_cursor,
     "return_pc":list(block.return_pc) if block.return_pc else None,
     "status":list(block.status) if block.status else None,
     "block_version":block.block_version,"prev_block_hash":block.prev_block_hash,
     "block_hash":block.block_hash}
    raw=_canon(env)
    if len(raw)>MAX_ENVELOPE_BYTES: raise WorkspaceRefusal("envelope_over_cap")
    return raw

def deserialize(raw: bytes) -> WorkspaceBlock:
    """Strict: any deviation raises WorkspaceRefusal('unknown_*')."""
    try:
        if not isinstance(raw,(bytes,bytearray)) or len(raw)>MAX_ENVELOPE_BYTES:
            raise ValueError("size")
        env=json.loads(bytes(raw).decode())
        if not isinstance(env,dict) or set(env)!=_FIELDS: raise ValueError("fields")
        if env["schema"]!=SCHEMA_V1: raise ValueError("schema")
        for k in ("job_id","principal","session_id","intent_hash","policy_hash","audit_head_hash",
                  "sensor_pricing_hash","execution_context_hash","block_hash"):
            if not isinstance(env[k],str) or not env[k] and k in ("job_id","principal","session_id","intent_hash","policy_hash","block_hash"):
                raise ValueError(k)
        for k in ("policy_version","audit_seq","evidence_cursor","block_version"):
            if not isinstance(env[k],int) or isinstance(env[k],bool) or env[k]<0: raise ValueError(k)
        gen=env["revocation_generation"]
        if gen is not None and (not isinstance(gen,int) or isinstance(gen,bool) or gen<0):
            raise ValueError("generation")
        b=env["bounds"]
        if not isinstance(b,dict) or set(b)!={"cost_budget","max_commands","deadline_ns"}:
            raise ValueError("bounds")
        bounds=Bounds(b["cost_budget"],b["max_commands"],b["deadline_ns"])
        packs=[]
        if not isinstance(env["pack_epochs"],list) or len(env["pack_epochs"])>16: raise ValueError("packs")
        for p in env["pack_epochs"]:
            if not (isinstance(p,list) and len(p)==2 and all(isinstance(x,str) for x in p)):
                raise ValueError("pack")
            packs.append((p[0],p[1]))
        def pair(v):
            if v is None: return None
            if not (isinstance(v,list) and len(v)==2): raise ValueError("pair")
            return (v[0],v[1])
        block=WorkspaceBlock(job_id=env["job_id"],parent_job_id=env["parent_job_id"],
         principal=env["principal"],session_id=env["session_id"],intent_hash=env["intent_hash"],
         policy_hash=env["policy_hash"],policy_version=env["policy_version"],
         revocation_generation=gen,pack_epochs=tuple(packs),audit_head_hash=env["audit_head_hash"],
         audit_seq=env["audit_seq"],bounds=bounds,sensor_pricing_hash=env["sensor_pricing_hash"],
         execution_context_hash=env["execution_context_hash"],return_wp=env["return_wp"],
         permit_ref=env["permit_ref"],evidence_cursor=env["evidence_cursor"],
         return_pc=pair(env["return_pc"]),status=pair(env["status"]),
         block_version=env["block_version"],prev_block_hash=env["prev_block_hash"],
         block_hash=env["block_hash"])
        if not block.verify(): raise ValueError("hash")
        if serialize(block)!=bytes(raw): raise ValueError("noncanonical")
        return block
    except WorkspaceRefusal: raise
    except Exception as exc:
        raise WorkspaceRefusal("unknown_envelope", str(exc)) from exc

class CanonicalWorkspaceGate:
    """Gate side only. Job receives JobView; no write verbs there."""
    def __init__(self, authority: CanonicalRevocationAuthority, *,
                 policy_hash: str, policy_version: int, wired: bool=False):
        self._authority=authority; self._policy_hash=policy_hash
        self._policy_version=policy_version; self.wired=wired
        self._gate=WorkspaceGate(authority.workspace_source(policy_hash,policy_version))
        self._lock=threading.Lock(); self._nonces:set[str]=set()
        self._evidence:list[_Evidence]=[]
    def _record(self,kind,detail):
        prev=self._evidence[-1].hash if self._evidence else "0"*64
        rec=_Evidence(len(self._evidence),kind,detail,prev,time.time_ns())
        rec.hash=rec.compute(); self._evidence.append(rec); return rec
    @property
    def evidence(self): return tuple(r.as_dict() for r in self._evidence)
    def verify_evidence(self):
        prev="0"*64
        for i,r in enumerate(self._evidence):
            if r.seq!=i or r.prev_hash!=prev or r.hash!=r.compute(): return False
            prev=r.hash
        return True
    def allocate(self, **kw) -> WorkspaceBlock:
        if self._authority.current() is None:
            with self._lock: self._record("allocate_unknown","generation_unreadable")
            raise WorkspaceRefusal("unknown_generation","revocation authority UNKNOWN; fail closed")
        block=self._gate.allocate(**kw)
        with self._lock: self._record("allocate",block.block_hash)
        return block
    def validate(self, block: WorkspaceBlock) -> str:
        """CURRENT / REFUSED stale / UNKNOWN forged-future-unreadable."""
        if not block.verify(): verdict=UNKNOWN
        elif block.policy_hash!=self._policy_hash or block.policy_version!=self._policy_version:
            verdict=REFUSED
        else: verdict=self._authority.check(block.revocation_generation)
        with self._lock: self._record("validate_"+verdict.lower(),block.block_hash)
        return verdict
    def bind_permit(self, block: WorkspaceBlock, *, permit_ref: str, presenter: str,
                    nonce: str, expiry_ns: int, issued_ns: Optional[int]=None,
                    now_ns: Optional[int]=None) -> tuple[WorkspaceBlock, PermitBinding]:
        now=now_ns if now_ns is not None else time.time_ns()
        issued=issued_ns if issued_ns is not None else now
        def refuse(reason):
            with self._lock: self._record("bind_refused",reason)
            raise WorkspaceRefusal(reason)
        if not permit_ref or not nonce: refuse("unknown_permit_ref")
        if presenter!=block.principal: refuse("presenter_mismatch")
        if expiry_ns<=now or issued>now or expiry_ns<=issued: refuse("permit_expired_or_future")
        verdict=self.validate(block)
        if verdict!=CURRENT: refuse("stale_workspace" if verdict==REFUSED else "unknown_workspace")
        with self._lock:
            if nonce in self._nonces: 
                self._record("bind_refused","nonce_replay"); raise WorkspaceRefusal("nonce_replay")
            self._nonces.add(nonce)
        new=self._gate.write_permit_ref(block, permit_ref)
        binding=PermitBinding(permit_ref,presenter,block.principal,block.session_id,
            block.intent_hash,block.policy_hash,block.policy_version,
            block.revocation_generation,nonce,issued,expiry_ns,new.block_hash)
        object.__setattr__(binding,"binding_hash",binding.compute())
        with self._lock: self._record("permit_bound",binding.binding_hash)
        return new,binding
    def check_binding(self, block: WorkspaceBlock, binding: PermitBinding,
                      *, now_ns: Optional[int]=None) -> str:
        now=now_ns if now_ns is not None else time.time_ns()
        if not binding.verify() or binding.block_hash!=block.block_hash \
           or binding.permit_ref!=block.permit_ref: return UNKNOWN
        if binding.presenter!=block.principal or binding.session_id!=block.session_id \
           or binding.intent_hash!=block.intent_hash: return REFUSED
        if binding.expiry_ns<=now: return REFUSED
        return self.validate(block)
    def lane(self, registry: Optional[WorkspaceRegistry]=None) -> WorkspaceLane:
        return WorkspaceLane(self._gate, registry or WorkspaceRegistry())
    @staticmethod
    def job_view(block: WorkspaceBlock) -> JobView: return JobView(block)
    def reading(self):
        return {"schema":SCHEMA_V1,"wired":self.wired,
         "generation_source":"canonical_revocation_authority",
         "generation":self._authority.current(),
         "evidence_records":len(self._evidence),"evidence_valid":self.verify_evidence(),
         "authority_effect":"none",
         "boundary":"library surface; kernel/service adoption canonical step" if not self.wired else "wired"}
