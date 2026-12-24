"""AD Phase 1: read-only identity reader (Linux).

Mike's point (2026-12-17): enterprise already runs CA servers issuing
signed certs managed through Active Directory. Pulpo integrates that
verification; it does not replace it. Phase 1 per the design sketch
(pulpo-ad-integration-design-2026-12-17.md) is the identity-source
role only: read users, groups, computers, service accounts, and
certificate templates; resolve a certificate identity to a directory
object; check their template against Pulpo's published spec; refresh
CRL pins. AD/GPO management surfaces remain the Windows version
(Mike, 2026-11-08). Nothing here writes to a directory -- write
operations are absent from the code, not disabled.

Transport is a deployment-supplied callback seam, the same pattern as
the KMS/OCSP callbacks in signer_adapters: the deployment owns the
LDAPS connection (pinned directory CA, least-privilege read-only
bind, credential from its own env-file/secret store) and supplies a
search callable. Pulpo ships no LDAP dependency and never sees,
logs, or stores the bind credential -- readings carry the bind
identity *class* only. A snapshot transport (JSON export) backs the
CLI and tests; it is labelled snapshot, never live.

Doctrine, same as every seam: group membership informs bounds, never
authority. A bounds proposal is an intersection, never wider than
requested. Ambiguous identity REFUSES; not-found and directory
outage read UNKNOWN; disabled accounts REFUSE for new enrollment.
Enrolled signers keep verifying on pinned material during a
directory outage so automation does not hiccup.

Live AD proof is UNKNOWN: no real AD instance was available for this
layer. Mock/snapshot fixtures are synthetic and labelled as such.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import Callable, Optional

from .signer_adapters import OK, REFUSED, UNKNOWN, Bounds

PASS = "PASS"
PASS_WITH_BOUNDARIES = "PASS_WITH_BOUNDARIES"
FAIL = "FAIL"

SCHEMA = "pulpo.ad-identity.v1"

# AD attribute / flag constants (MS-ADTS / MS-CRTD shapes).
UAC_ACCOUNTDISABLE = 0x0002
CT_FLAG_EXPORTABLE_KEY = 0x00000001        # msPKI-Private-Key-Flag
CT_FLAG_PEND_ALL_REQUESTS = 0x00000002      # msPKI-Enrollment-Flag
CT_FLAG_SUBJECT_ALT_REQUIRE_UPN = 0x02000000  # msPKI-Certificate-Name-Flag
CT_FLAG_SUBJECT_ALT_REQUIRE_DNS = 0x08000000
CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH = 0x01000000

EKU_OIDS = {
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.4.1.311.20.2.2": "smartCardLogon",
}

MAX_GROUP_DEPTH = 16
MAX_ENTRIES = 100_000


class AdIdentityError(Exception):
    """Verdict-carrying refusal/unknown, coachable reason."""

    def __init__(self, verdict: str, reason: str):
        super().__init__(reason)
        self.verdict = verdict
        self.reason = reason


def _refuse(reason: str):
    raise AdIdentityError(REFUSED, reason)


def _unknown(reason: str):
    raise AdIdentityError(UNKNOWN, reason)


# ------------------------------------------------------------------ model

@dataclass(frozen=True)
class DirectoryUser:
    dn: str
    upn: Optional[str]
    sam_account_name: Optional[str]
    display_name: Optional[str]
    enabled: bool
    member_of: tuple = ()
    is_service_account: bool = False
    is_gmsa: bool = False


@dataclass(frozen=True)
class DirectoryGroup:
    dn: str
    name: Optional[str]
    members: tuple = ()
    member_of: tuple = ()


@dataclass(frozen=True)
class DirectoryComputer:
    dn: str
    name: Optional[str]
    dns_host_name: Optional[str]
    enabled: bool
    member_of: tuple = ()


@dataclass(frozen=True)
class CertificateTemplate:
    dn: str
    name: Optional[str]
    oid: Optional[str]
    eku: tuple = ()                # friendly names where known
    eku_oids: tuple = ()
    min_key_size: Optional[int] = None
    key_algorithm: Optional[str] = None
    validity_days: Optional[float] = None
    renewal_days: Optional[float] = None
    private_key_exportable: Optional[bool] = None
    manager_approval: Optional[bool] = None
    subject_alt_upn: bool = False
    subject_alt_dns: bool = False
    enrollment_permissions_known: bool = False


@dataclass
class DirectorySnapshot:
    users: tuple = ()
    groups: tuple = ()
    computers: tuple = ()
    templates: tuple = ()
    source_label: str = "mock"
    live: bool = False


# -------------------------------------------------------------- transport
# The transport seam is search-only by construction. There is no
# add/modify/delete/bind-with-write surface to call, misuse, or
# accidentally widen. Deployment supplies LDAPS; tests/CLI supply a
# labelled snapshot.

@dataclass(frozen=True)
class SearchRequest:
    base_dn: str
    object_class: str
    attributes: tuple


# search(request) -> list of {"dn": str, "attributes": {name: [values]}}
SearchTransport = Callable[[SearchRequest], list]


class SnapshotTransport:
    """Search over an in-memory entry list (mock fixture or JSON export).

    Labelled honestly: a snapshot proves parsing and policy logic,
    never live directory behaviour.
    """

    def __init__(self, entries, *, label="snapshot"):
        if len(entries) > MAX_ENTRIES:
            _unknown(f"snapshot too large: {len(entries)} entries")
        self._entries = list(entries)
        self.label = label

    def search(self, request: SearchRequest) -> list:
        out = []
        for entry in self._entries:
            attrs = entry.get("attributes") or {}
            classes = [str(c).lower()
                       for c in _values(attrs, "objectClass")]
            if request.object_class.lower() not in classes:
                continue
            dn = entry.get("dn") or ""
            if request.base_dn and not dn.lower().endswith(
                    request.base_dn.lower()):
                continue
            out.append({"dn": dn, "attributes": attrs})
        return out


def _values(attrs: dict, name: str) -> list:
    raw = attrs.get(name)
    if raw is None:
        # AD attribute names are case-insensitive; snapshots vary.
        for key, value in attrs.items():
            if key.lower() == name.lower():
                raw = value
                break
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        return list(raw)
    return [raw]


def _first(attrs: dict, name: str):
    values = _values(attrs, name)
    return values[0] if values else None


def _as_int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _period_days(value) -> Optional[float]:
    """AD pKIExpirationPeriod: negative 100ns intervals (FILETIME)."""
    raw = _as_int(value)
    if raw is None:
        return None
    return abs(raw) / 10_000_000 / 86_400


# ------------------------------------------------------------------ reader

class AdIdentityReader:
    """Read-only directory reader over a search transport.

    `bind_identity_class` names the class of bind the deployment
    uses (e.g. "read-only service bind"); the credential itself
    never enters this object.
    """

    def __init__(self, transport, *, base_dn: str = "",
                 bind_identity_class: str = "read-only bind",
                 source_label: str = "mock", live: bool = False):
        search = getattr(transport, "search", transport)
        if not callable(search):
            _unknown("directory transport has no search callable")
        self._search = search
        self.base_dn = base_dn
        self.bind_identity_class = bind_identity_class
        self.source_label = source_label
        self.live = live
        self._snapshot: Optional[DirectorySnapshot] = None

    # -- loading ----------------------------------------------------
    def _run_search(self, object_class: str, attributes: tuple) -> list:
        try:
            entries = self._search(SearchRequest(
                base_dn=self.base_dn, object_class=object_class,
                attributes=attributes))
        except AdIdentityError:
            raise
        except Exception as exc:  # outage / transport failure
            _unknown(
                f"directory search failed ({type(exc).__name__}); "
                "directory state UNKNOWN, new enrollment decisions "
                "refuse until it answers")
        if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
            _unknown("directory search returned malformed/oversized "
                     "result; state UNKNOWN")
        return entries

    def load(self, *, refresh: bool = False) -> DirectorySnapshot:
        if self._snapshot is not None and not refresh:
            return self._snapshot
        users = []
        for entry in self._run_search("user", (
                "userPrincipalName", "sAMAccountName", "displayName",
                "userAccountControl", "memberOf", "objectClass")):
            attrs = entry.get("attributes") or {}
            classes = [str(c).lower()
                       for c in _values(attrs, "objectClass")]
            if "computer" in classes:
                continue  # computers also carry user class in AD
            uac = _as_int(_first(attrs, "userAccountControl")) or 0
            users.append(DirectoryUser(
                dn=entry.get("dn") or "",
                upn=_first(attrs, "userPrincipalName"),
                sam_account_name=_first(attrs, "sAMAccountName"),
                display_name=_first(attrs, "displayName"),
                enabled=not (uac & UAC_ACCOUNTDISABLE),
                member_of=tuple(str(m) for m in
                                _values(attrs, "memberOf")),
                is_service_account=(
                    "msds-groupmanagedserviceaccount" in classes
                    or "msds-managedserviceaccount" in classes),
                is_gmsa="msds-groupmanagedserviceaccount" in classes,
            ))
        groups = tuple(DirectoryGroup(
            dn=e.get("dn") or "",
            name=_first(e.get("attributes") or {}, "cn")
            or _first(e.get("attributes") or {}, "sAMAccountName"),
            members=tuple(str(m) for m in _values(
                e.get("attributes") or {}, "member")),
            member_of=tuple(str(m) for m in _values(
                e.get("attributes") or {}, "memberOf")),
        ) for e in self._run_search(
            "group", ("cn", "sAMAccountName", "member", "memberOf")))
        computers = []
        for entry in self._run_search("computer", (
                "cn", "dNSHostName", "userAccountControl", "memberOf")):
            attrs = entry.get("attributes") or {}
            uac = _as_int(_first(attrs, "userAccountControl")) or 0
            computers.append(DirectoryComputer(
                dn=entry.get("dn") or "",
                name=_first(attrs, "cn"),
                dns_host_name=_first(attrs, "dNSHostName"),
                enabled=not (uac & UAC_ACCOUNTDISABLE),
                member_of=tuple(str(m) for m in
                                _values(attrs, "memberOf")),
            ))
        templates = tuple(self._parse_template(e) for e in
                          self._run_search("pKICertificateTemplate", (
                              "cn", "msPKI-Cert-Template-OID",
                              "pKIExtendedKeyUsage",
                              "msPKI-Minimal-Key-Size",
                              "msPKI-Asymmetric-Algorithm",
                              "pKIExpirationPeriod", "pKIOverlapPeriod",
                              "msPKI-Private-Key-Flag",
                              "msPKI-Enrollment-Flag",
                              "msPKI-Certificate-Name-Flag")))
        self._snapshot = DirectorySnapshot(
            users=tuple(users), groups=groups,
            computers=tuple(computers), templates=templates,
            source_label=self.source_label, live=self.live)
        return self._snapshot

    @staticmethod
    def _parse_template(entry) -> CertificateTemplate:
        attrs = entry.get("attributes") or {}
        eku_oids = tuple(str(o) for o in
                         _values(attrs, "pKIExtendedKeyUsage"))
        private_flag = _as_int(_first(attrs, "msPKI-Private-Key-Flag"))
        enroll_flag = _as_int(_first(attrs, "msPKI-Enrollment-Flag"))
        name_flag = _as_int(_first(attrs,
                                   "msPKI-Certificate-Name-Flag")) or 0
        return CertificateTemplate(
            dn=entry.get("dn") or "",
            name=_first(attrs, "cn"),
            oid=_first(attrs, "msPKI-Cert-Template-OID"),
            eku=tuple(EKU_OIDS.get(o, o) for o in eku_oids),
            eku_oids=eku_oids,
            min_key_size=_as_int(_first(attrs,
                                        "msPKI-Minimal-Key-Size")),
            key_algorithm=_first(attrs, "msPKI-Asymmetric-Algorithm"),
            validity_days=_period_days(
                _first(attrs, "pKIExpirationPeriod")),
            renewal_days=_period_days(_first(attrs, "pKIOverlapPeriod")),
            private_key_exportable=(
                None if private_flag is None
                else bool(private_flag & CT_FLAG_EXPORTABLE_KEY)),
            manager_approval=(
                None if enroll_flag is None
                else bool(enroll_flag & CT_FLAG_PEND_ALL_REQUESTS)),
            subject_alt_upn=bool(
                name_flag & CT_FLAG_SUBJECT_ALT_REQUIRE_UPN),
            subject_alt_dns=bool(
                name_flag & CT_FLAG_SUBJECT_ALT_REQUIRE_DNS),
            # nTSecurityDescriptor parsing is out of phase 1; stated,
            # never guessed.
            enrollment_permissions_known=False,
        )

    # -- groups -----------------------------------------------------
    def group_closure(self, member_of) -> tuple:
        """Transitive group DNs for a memberOf list.

        Cycle-safe, depth-capped: a nesting loop or runaway chain
        truncates at the cap and says so via the returned flag --
        membership beyond the cap is UNKNOWN, never assumed.
        Returns (group_dns_tuple, truncated_bool).
        """
        snapshot = self.load()
        by_dn = {g.dn.lower(): g for g in snapshot.groups}
        seen: dict = {}
        frontier = [(dn, 0) for dn in member_of]
        truncated = False
        while frontier:
            dn, depth = frontier.pop()
            key = dn.lower()
            if key in seen:
                continue
            seen[key] = dn
            group = by_dn.get(key)
            if group is None:
                continue
            if depth >= MAX_GROUP_DEPTH:
                if group.member_of:
                    truncated = True
                continue
            frontier.extend((parent, depth + 1)
                            for parent in group.member_of)
        return tuple(sorted(seen.values())), truncated

    def group_names(self, group_dns) -> tuple:
        snapshot = self.load()
        by_dn = {g.dn.lower(): g for g in snapshot.groups}
        names = []
        for dn in group_dns:
            group = by_dn.get(dn.lower())
            names.append(group.name if group and group.name else dn)
        return tuple(names)

    # -- identity resolution ----------------------------------------
    def resolve_identity(self, identity: str) -> dict:
        """Cert identity (UPN or DNS SAN) -> directory object.

        Ambiguous REFUSES, not-found UNKNOWN, disabled REFUSES.
        Membership informs bounds; this grants nothing.
        """
        if not identity or not isinstance(identity, str):
            _unknown("identity missing; cannot resolve")
        snapshot = self.load()
        wanted = identity.strip().lower()
        user_hits = [u for u in snapshot.users
                     if (u.upn or "").lower() == wanted]
        computer_hits = [c for c in snapshot.computers
                         if (c.dns_host_name or "").lower() == wanted]
        hits = user_hits + computer_hits
        if len(hits) > 1:
            _refuse(
                f"ambiguous identity {identity!r}: {len(hits)} "
                "directory objects claim it; enrollment refuses "
                "until the directory is unambiguous")
        if not hits:
            _unknown(
                f"identity {identity!r} not found in directory; "
                "state UNKNOWN, enrollment cannot proceed on an "
                "unresolved identity")
        obj = hits[0]
        if not obj.enabled:
            _refuse(
                f"identity {identity!r} is a disabled account; "
                "new enrollment refuses (existing enrolled signers "
                "are unaffected until revoked)")
        groups, truncated = self.group_closure(obj.member_of)
        return {
            "verdict": PASS_WITH_BOUNDARIES if truncated else PASS,
            "identity": identity,
            "dn": obj.dn,
            "kind": ("gmsa" if getattr(obj, "is_gmsa", False)
                     else "service_account"
                     if getattr(obj, "is_service_account", False)
                     else "computer" if computer_hits else "user"),
            "enabled": True,
            "groups": list(self.group_names(groups)),
            "group_dns": list(groups),
            "boundaries": (
                ["group nesting exceeded depth cap; membership "
                 "beyond the cap is UNKNOWN"] if truncated else [])
            + ([] if self.live else
               [f"directory source is {self.source_label}, not a "
                "live AD instance; live proof UNKNOWN"]),
            "note": "membership informs bounds; it is never a permit",
        }

    # -- bounds proposal (narrow-only) -------------------------------
    def propose_bounds(self, identity: str, requested: Bounds,
                       group_policy: dict) -> dict:
        """Intersect requested bounds with group policy. Never wider.

        `group_policy` maps group name -> Bounds ceiling signed by a
        human. No matching group = no proposal (REFUSED), because
        membership that grants nothing must not silently become
        unrestricted bounds.
        """
        resolved = self.resolve_identity(identity)
        ceilings = [group_policy[name] for name in resolved["groups"]
                    if name in group_policy]
        if not ceilings:
            _refuse(
                f"no group bounds policy matches {identity!r} "
                f"(groups: {resolved['groups'] or 'none'}); "
                "no bounds proposed -- a human must sign a ceiling "
                "for one of its groups first")
        verbs = tuple(v for v in requested.verbs
                      if all(v in c.verbs for c in ceilings))
        # Target prefixes: keep a requested prefix only where every
        # ceiling either is unrestricted or contains it. If the
        # request is unrestricted but a ceiling restricts, adopt the
        # ceiling's prefixes (narrowing, never widening).
        prefixes = tuple(requested.target_prefixes)
        for ceiling in ceilings:
            if not ceiling.target_prefixes:
                continue
            if not prefixes:
                prefixes = tuple(ceiling.target_prefixes)
            else:
                prefixes = tuple(
                    p for p in prefixes
                    if any(p.startswith(cp)
                           for cp in ceiling.target_prefixes))
        amounts = [a for a in [requested.max_amount]
                   + [c.max_amount for c in ceilings] if a is not None]
        proposed = Bounds(
            verbs=verbs, target_prefixes=prefixes,
            max_amount=min(amounts) if amounts else None,
            envelope_hash=requested.envelope_hash)
        if not verbs:
            _refuse(
                "requested verbs sit entirely outside the group "
                "ceiling; no bounds proposed")
        if requested.target_prefixes and not prefixes:
            _refuse(
                "requested target prefixes sit entirely outside "
                "the group ceiling; no bounds proposed")
        return {
            "verdict": PASS,
            "identity": identity,
            "groups": resolved["groups"],
            "proposed_bounds": {
                "verbs": list(proposed.verbs),
                "target_prefixes": list(proposed.target_prefixes),
                "max_amount": proposed.max_amount,
                "bounds_hash": proposed.bounds_hash,
            },
            "note": ("proposal only: intersection of request and "
                     "human-signed group ceiling; enrollment still "
                     "needs a named human and step-up"),
        }

    # -- templates ----------------------------------------------------
    def template(self, name: str) -> CertificateTemplate:
        snapshot = self.load()
        hits = [t for t in snapshot.templates
                if (t.name or "").lower() == name.lower()]
        if len(hits) > 1:
            _refuse(f"ambiguous template name {name!r}: "
                    f"{len(hits)} templates claim it")
        if not hits:
            _unknown(f"template {name!r} not found in directory")
        return hits[0]

    def reading(self) -> dict:
        try:
            snapshot = self.load()
        except AdIdentityError as exc:
            return {
                "schema": SCHEMA, "verdict": exc.verdict,
                "detail": exc.reason, "live": self.live,
                "source": self.source_label,
                "bind_identity_class": self.bind_identity_class,
                "boundaries": ["directory unreachable; enrolled "
                               "signers keep verifying on pinned "
                               "material"],
            }
        template_verdicts = {}
        for template in snapshot.templates:
            check = check_template(template)
            template_verdicts[template.name or template.dn] = \
                check["verdict"]
        boundaries = [
            "read-only identity source; no directory write surface "
            "exists in this code",
            "group membership informs bounds, never authority",
            "enrollment permissions (template ACL) not parsed in "
            "phase 1: UNKNOWN, verify in AD",
        ]
        if not self.live:
            boundaries.append(
                f"directory source is {self.source_label}, not a "
                "live AD instance; live proof UNKNOWN")
        verdict = PASS if self.live else PASS_WITH_BOUNDARIES
        return {
            "schema": SCHEMA,
            "verdict": verdict,
            "live": self.live,
            "source": self.source_label,
            "bind_identity_class": self.bind_identity_class,
            "counts": {
                "users": len(snapshot.users),
                "service_accounts": sum(
                    1 for u in snapshot.users if u.is_service_account),
                "gmsa": sum(1 for u in snapshot.users if u.is_gmsa),
                "groups": len(snapshot.groups),
                "computers": len(snapshot.computers),
                "templates": len(snapshot.templates),
            },
            "template_verdicts": template_verdicts,
            "boundaries": boundaries,
        }


# ------------------------------------------------------- template checker

PULPO_TEMPLATE_SPEC = {
    "required_eku_any": ("clientAuth", "codeSigning"),
    "forbidden_eku": ("serverAuth",),
    "min_rsa_bits": 2048,
    "min_ec_bits": 256,
    "max_validity_days": 825,
    "private_key_exportable": False,
    "subject_alt_identity_required": True,
}


def check_template(template: CertificateTemplate,
                   spec: dict = PULPO_TEMPLATE_SPEC) -> dict:
    """Does their template match Pulpo's published spec?

    Coachable per-item findings in sysadmin language. Missing data
    reads UNKNOWN, never assumed good.
    """
    findings = []

    def add(item, verdict, detail):
        findings.append({"item": item, "verdict": verdict,
                         "detail": detail})

    if not template.eku_oids:
        add("eku", UNKNOWN,
            "template lists no extended key usage; cannot tell "
            "what these certs are for")
    else:
        if any(e in template.eku
               for e in spec["required_eku_any"]):
            add("eku", PASS,
                f"EKU {list(template.eku)} includes a signer usage")
        else:
            add("eku", FAIL,
                f"EKU {list(template.eku)} has neither clientAuth "
                "nor codeSigning; these certs cannot sign for Pulpo")
        bad = [e for e in template.eku if e in spec["forbidden_eku"]]
        if bad:
            add("eku_scope", PASS_WITH_BOUNDARIES,
                f"template also allows {bad}; signer certs should "
                "not double as TLS server certs -- consider a "
                "dedicated template")
    algorithm = (template.key_algorithm or "").lower()
    if template.min_key_size is None:
        add("key_size", UNKNOWN,
            "template states no minimum key size")
    elif "ec" in algorithm or "ecdsa" in algorithm:
        if template.min_key_size >= spec["min_ec_bits"]:
            add("key_size", PASS,
                f"EC minimum {template.min_key_size} bits")
        else:
            add("key_size", FAIL,
                f"EC minimum {template.min_key_size} bits is below "
                f"P-{spec['min_ec_bits']}")
    else:
        if template.min_key_size >= spec["min_rsa_bits"]:
            add("key_size", PASS,
                f"RSA minimum {template.min_key_size} bits")
        else:
            add("key_size", FAIL,
                f"RSA minimum {template.min_key_size} bits is below "
                f"{spec['min_rsa_bits']}; weak keys refuse")
    if template.private_key_exportable is None:
        add("private_key_export", UNKNOWN,
            "template does not say whether private keys are "
            "exportable")
    elif template.private_key_exportable:
        add("private_key_export", FAIL,
            "private key is exportable; a signer key that can be "
            "copied out is a key anyone with the file can use -- "
            "turn export off in the template")
    else:
        add("private_key_export", PASS,
            "private key not exportable")
    if template.validity_days is None:
        add("validity", UNKNOWN, "template states no validity period")
    elif template.validity_days > spec["max_validity_days"]:
        add("validity", FAIL,
            f"validity {template.validity_days:.0f} days exceeds "
            f"the {spec['max_validity_days']}-day cap; long-lived "
            "signer certs outlive their welcome")
    else:
        add("validity", PASS,
            f"validity {template.validity_days:.0f} days")
    if spec["subject_alt_identity_required"]:
        if template.subject_alt_upn or template.subject_alt_dns:
            add("subject_identity", PASS,
                "subject alternative name carries "
                + ("UPN" if template.subject_alt_upn else "DNS")
                + "; Pulpo binds identity there")
        else:
            add("subject_identity", FAIL,
                "template puts no UPN/DNS in the subject alternative "
                "name; Pulpo binds identity there, not in CN")
    if template.manager_approval:
        add("manager_approval", PASS,
            "issuance needs manager approval")
    elif template.manager_approval is False:
        add("manager_approval", PASS_WITH_BOUNDARIES,
            "no manager approval on issuance; enrollment into "
            "Pulpo is still named-human + step-up gated")
    else:
        add("manager_approval", UNKNOWN,
            "template does not say whether issuance needs approval")
    if not template.enrollment_permissions_known:
        add("enrollment_permissions", UNKNOWN,
            "who may enroll under this template (template ACL) is "
            "not parsed in phase 1; verify the ACL in AD")
    verdicts = [f["verdict"] for f in findings]
    if FAIL in verdicts:
        verdict = FAIL
    elif UNKNOWN in verdicts and not any(
            v in (PASS, PASS_WITH_BOUNDARIES) for v in verdicts):
        verdict = UNKNOWN
    elif UNKNOWN in verdicts or PASS_WITH_BOUNDARIES in verdicts:
        verdict = PASS_WITH_BOUNDARIES
    else:
        verdict = PASS
    return {
        "schema": SCHEMA,
        "template": template.name,
        "template_oid": template.oid,
        "verdict": verdict,
        "findings": findings,
        "note": ("template check is an input to enrollment, never "
                 "authority; conformance gate and step-up still "
                 "decide"),
    }


# ---------------------------------------------------------- CRL refresh

def refresh_crl_pin(fetch: Callable[[], bytes], *,
                    pinned_ca_pem: bytes,
                    previous_pin: Optional[dict] = None,
                    now: Optional[datetime.datetime] = None) -> dict:
    """Fetch-and-pin a CRL, verified against the pinned CA.

    Deployment supplies the fetch (HTTP/LDAP CDP); Pulpo verifies
    issuer + signature + freshness before pinning. Stale, failed, or
    substituted fetch reads UNKNOWN and retains the previous pin
    with its staleness stated -- never silent, never repaired.
    """
    now = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        from cryptography import x509
        ca = x509.load_pem_x509_certificate(pinned_ca_pem)
    except Exception:
        return _crl_unknown(previous_pin, now,
                            "pinned CA unusable or cryptography "
                            "extra absent; CRL state UNKNOWN")
    try:
        raw = fetch()
    except Exception as exc:
        return _crl_unknown(
            previous_pin, now,
            f"CRL fetch failed ({type(exc).__name__}); previous "
            "pin retained, freshness UNKNOWN")
    try:
        crl = x509.load_pem_x509_crl(raw)
    except Exception:
        try:
            crl = x509.load_der_x509_crl(raw)
        except Exception:
            return _crl_unknown(previous_pin, now,
                                "fetched CRL unparseable; previous "
                                "pin retained")
    if crl.issuer != ca.subject:
        return _crl_unknown(
            previous_pin, now,
            "fetched CRL issuer does not match the pinned CA; "
            "substituted CRL refused, previous pin retained")
    try:
        valid = crl.is_signature_valid(ca.public_key())
    except Exception:
        valid = False
    if not valid:
        return _crl_unknown(previous_pin, now,
                            "fetched CRL signature invalid against "
                            "pinned CA; previous pin retained")
    next_update = crl.next_update_utc
    this_update = crl.last_update_utc
    if next_update is None or next_update <= this_update:
        return _crl_unknown(
            previous_pin, now,
            "fetched CRL freshness window malformed; previous "
            "pin retained")
    if this_update > now + datetime.timedelta(seconds=300):
        return _crl_unknown(
            previous_pin, now,
            "fetched CRL thisUpdate is in the future beyond clock "
            "skew; previous pin retained")
    if next_update <= now:
        return _crl_unknown(
            previous_pin, now,
            f"fetched CRL already stale (next update "
            f"{next_update.isoformat()}); previous pin retained")
    try:
        number = int(crl.extensions.get_extension_for_class(
            x509.CRLNumber).value.crl_number)
    except Exception:
        number = None
    if previous_pin:
        pinned_number = previous_pin.get("crl_number")
        if pinned_number is not None and number is None:
            return _crl_unknown(
                previous_pin, now,
                "fetched CRL carries no CRLNumber while the pin "
                f"is number {pinned_number}; monotonic advance "
                "unprovable, rollback cannot be excluded")
        if pinned_number is not None and number < pinned_number:
            return _crl_unknown(
                previous_pin, now,
                f"CRL rollback refused: fetched number {number} "
                f"is older than pinned number {pinned_number}; "
                "replaying an older CRL never un-revokes")
        pinned_this = previous_pin.get("this_update") or ""
        if pinned_this and this_update.isoformat() < pinned_this:
            return _crl_unknown(
                previous_pin, now,
                "CRL rollback refused: fetched thisUpdate goes "
                "backward against the pin; previous pin retained")
    from cryptography.hazmat.primitives import serialization
    pem = crl.public_bytes(serialization.Encoding.PEM)
    return {
        "verdict": PASS,
        "pin": {
            "crl_pem": pem.decode(),
            "issuer": ca.subject.rfc4514_string(),
            "crl_number": number,
            "this_update": this_update.isoformat(),
            "next_update": next_update.isoformat(),
            "fetched_at": now.isoformat(),
        },
        "boundaries": [],
        "note": ("pin verified against pinned CA before acceptance; "
                 "enrollment store holds the pin, this function "
                 "grants nothing"),
    }


def _crl_unknown(previous_pin, now, detail) -> dict:
    boundaries = [detail]
    if previous_pin:
        next_update = previous_pin.get("next_update", "")
        stale = bool(next_update) and next_update <= now.isoformat()
        boundaries.append(
            "previous pin retained"
            + (" and is itself stale; revocation state UNKNOWN"
               if stale else "; still within its freshness window"))
    else:
        boundaries.append("no previous pin; revocation state UNKNOWN")
    return {"verdict": UNKNOWN, "pin": previous_pin,
            "boundaries": boundaries,
            "note": "stale/failed refresh never silently passes"}


# ------------------------------------------------------------ mock fixture

def mock_directory_entries() -> list:
    """Synthetic AD-shaped fixture. Labelled mock, never live proof."""
    base = "DC=example,DC=local"
    day = 10_000_000 * 86_400
    return [
        {"dn": f"CN=Alice Operator,OU=People,{base}", "attributes": {
            "objectClass": ["top", "person", "user"],
            "userPrincipalName": ["alice@example.local"],
            "sAMAccountName": ["alice"], "displayName": ["Alice"],
            "userAccountControl": ["512"],
            "memberOf": [f"CN=AI-Operators,OU=Groups,{base}"]}},
        {"dn": f"CN=Bob Disabled,OU=People,{base}", "attributes": {
            "objectClass": ["top", "person", "user"],
            "userPrincipalName": ["bob@example.local"],
            "sAMAccountName": ["bob"], "displayName": ["Bob"],
            "userAccountControl": ["514"], "memberOf": []}},
        {"dn": f"CN=svc-orders,OU=Service,{base}", "attributes": {
            "objectClass": ["top", "person", "user",
                            "msDS-GroupManagedServiceAccount"],
            "userPrincipalName": ["svc-orders@example.local"],
            "sAMAccountName": ["svc-orders$"],
            "displayName": ["Orders service"],
            "userAccountControl": ["512"],
            "memberOf": [f"CN=AI-Services,OU=Groups,{base}"]}},
        {"dn": f"CN=AI-Operators,OU=Groups,{base}", "attributes": {
            "objectClass": ["top", "group"], "cn": ["AI-Operators"],
            "member": [f"CN=Alice Operator,OU=People,{base}"],
            "memberOf": [f"CN=AI-All,OU=Groups,{base}"]}},
        {"dn": f"CN=AI-Services,OU=Groups,{base}", "attributes": {
            "objectClass": ["top", "group"], "cn": ["AI-Services"],
            "member": [f"CN=svc-orders,OU=Service,{base}"],
            "memberOf": [f"CN=AI-All,OU=Groups,{base}"]}},
        {"dn": f"CN=AI-All,OU=Groups,{base}", "attributes": {
            "objectClass": ["top", "group"], "cn": ["AI-All"],
            "member": [], "memberOf": []}},
        {"dn": f"CN=APP01,OU=Computers,{base}", "attributes": {
            "objectClass": ["top", "person", "user", "computer"],
            "cn": ["APP01"], "dNSHostName": ["app01.example.local"],
            "userAccountControl": ["4096"],
            "memberOf": [f"CN=AI-Services,OU=Groups,{base}"]}},
        {"dn": f"CN=Pulpo-Service-Signer,CN=Certificate Templates,"
               f"CN=Public Key Services,CN=Services,CN=Configuration,"
               f"{base}", "attributes": {
            "objectClass": ["top", "pKICertificateTemplate"],
            "cn": ["Pulpo-Service-Signer"],
            "msPKI-Cert-Template-OID": ["1.3.6.1.4.1.99999.1"],
            "pKIExtendedKeyUsage": ["1.3.6.1.5.5.7.3.2",
                                    "1.3.6.1.5.5.7.3.3"],
            "msPKI-Minimal-Key-Size": ["2048"],
            "msPKI-Asymmetric-Algorithm": ["RSA"],
            "pKIExpirationPeriod": [str(-365 * day)],
            "pKIOverlapPeriod": [str(-30 * day)],
            "msPKI-Private-Key-Flag": ["0"],
            "msPKI-Enrollment-Flag": ["2"],
            "msPKI-Certificate-Name-Flag": [str(
                CT_FLAG_SUBJECT_ALT_REQUIRE_UPN)]}},
    ]


def mock_reader() -> AdIdentityReader:
    return AdIdentityReader(
        SnapshotTransport(mock_directory_entries(), label="mock"),
        base_dn="DC=example,DC=local",
        bind_identity_class="mock (no bind)",
        source_label="mock", live=False)
