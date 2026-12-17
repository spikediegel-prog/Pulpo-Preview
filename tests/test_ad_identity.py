"""AD phase 1 read-only identity reader tests.

All directory data is a synthetic mock fixture, labelled as such;
no live AD instance exists for this layer (live proof UNKNOWN).
"""

import datetime
import json
import subprocess
import sys
import unittest

from pulpo import ad_identity as ad
from pulpo.signer_adapters import REFUSED, UNKNOWN, Bounds

NOW = datetime.datetime(2026, 12, 17, 12, 0,
                        tzinfo=datetime.timezone.utc)


def reader_with(entries):
    return ad.AdIdentityReader(
        ad.SnapshotTransport(entries, label="mock"),
        base_dn="DC=example,DC=local",
        bind_identity_class="mock (no bind)",
        source_label="mock", live=False)


class ResolveTests(unittest.TestCase):
    def test_user_nested_groups(self):
        resolved = ad.mock_reader().resolve_identity(
            "alice@example.local")
        self.assertEqual(resolved["kind"], "user")
        self.assertEqual(resolved["groups"],
                         ["AI-All", "AI-Operators"])

    def test_gmsa_kind(self):
        resolved = ad.mock_reader().resolve_identity(
            "svc-orders@example.local")
        self.assertEqual(resolved["kind"], "gmsa")

    def test_computer_dns(self):
        resolved = ad.mock_reader().resolve_identity(
            "app01.example.local")
        self.assertEqual(resolved["kind"], "computer")

    def test_ambiguous_refused(self):
        entries = ad.mock_directory_entries()
        clone = {"dn": "CN=Clone,OU=People,DC=example,DC=local",
                 "attributes": dict(entries[0]["attributes"])}
        with self.assertRaises(ad.AdIdentityError) as ctx:
            reader_with(entries + [clone]).resolve_identity(
                "alice@example.local")
        self.assertEqual(ctx.exception.verdict, REFUSED)

    def test_disabled_refused(self):
        with self.assertRaises(ad.AdIdentityError) as ctx:
            ad.mock_reader().resolve_identity("bob@example.local")
        self.assertEqual(ctx.exception.verdict, REFUSED)

    def test_not_found_unknown(self):
        with self.assertRaises(ad.AdIdentityError) as ctx:
            ad.mock_reader().resolve_identity("nobody@example.local")
        self.assertEqual(ctx.exception.verdict, UNKNOWN)

    def test_outage_unknown(self):
        def boom(request):
            raise ConnectionError("down")
        reader = ad.AdIdentityReader(boom, source_label="mock")
        with self.assertRaises(ad.AdIdentityError) as ctx:
            reader.resolve_identity("alice@example.local")
        self.assertEqual(ctx.exception.verdict, UNKNOWN)
        self.assertEqual(reader.reading()["verdict"], UNKNOWN)

    def test_group_cycle_terminates(self):
        entries = ad.mock_directory_entries()
        for entry in entries:
            if entry["attributes"].get("cn") == ["AI-All"]:
                entry["attributes"]["memberOf"] = [
                    "CN=AI-Operators,OU=Groups,DC=example,DC=local"]
        groups, truncated = reader_with(entries).group_closure(
            ["CN=AI-Operators,OU=Groups,DC=example,DC=local"])
        self.assertEqual(len(groups), 2)
        self.assertFalse(truncated)

    def test_group_depth_cap_truncates(self):
        entries = []
        for i in range(ad.MAX_GROUP_DEPTH + 5):
            entries.append({
                "dn": f"CN=G{i},DC=example,DC=local",
                "attributes": {
                    "objectClass": ["group"], "cn": [f"G{i}"],
                    "member": [],
                    "memberOf": [f"CN=G{i + 1},DC=example,DC=local"]
                    if i < ad.MAX_GROUP_DEPTH + 4 else []}})
        groups, truncated = reader_with(entries).group_closure(
            ["CN=G0,DC=example,DC=local"])
        self.assertTrue(truncated)
        self.assertLessEqual(len(groups), ad.MAX_GROUP_DEPTH + 1)


class BoundsProposalTests(unittest.TestCase):
    def test_intersection_never_widens(self):
        proposal = ad.mock_reader().propose_bounds(
            "alice@example.local",
            Bounds(verbs=("append", "delete"),
                   target_prefixes=("audit/", "etc/"),
                   max_amount=10000.0),
            {"AI-Operators": Bounds(verbs=("append",),
                                    target_prefixes=("audit/",),
                                    max_amount=50.0)})
        proposed = proposal["proposed_bounds"]
        self.assertEqual(proposed["verbs"], ["append"])
        self.assertEqual(proposed["target_prefixes"], ["audit/"])
        self.assertEqual(proposed["max_amount"], 50.0)

    def test_unrestricted_request_adopts_ceiling_prefixes(self):
        proposal = ad.mock_reader().propose_bounds(
            "alice@example.local",
            Bounds(verbs=("append",)),
            {"AI-Operators": Bounds(verbs=("append",),
                                    target_prefixes=("audit/",))})
        self.assertEqual(proposal["proposed_bounds"]
                         ["target_prefixes"], ["audit/"])

    def test_no_policy_refused(self):
        with self.assertRaises(ad.AdIdentityError) as ctx:
            ad.mock_reader().propose_bounds(
                "alice@example.local", Bounds(verbs=("append",)), {})
        self.assertEqual(ctx.exception.verdict, REFUSED)

    def test_all_verbs_outside_ceiling_refused(self):
        with self.assertRaises(ad.AdIdentityError):
            ad.mock_reader().propose_bounds(
                "alice@example.local", Bounds(verbs=("delete",)),
                {"AI-Operators": Bounds(verbs=("append",))})


class TemplateCheckTests(unittest.TestCase):
    def check_with(self, **changes):
        entries = []
        for entry in ad.mock_directory_entries():
            entry = {"dn": entry["dn"],
                     "attributes": dict(entry["attributes"])}
            if "pKICertificateTemplate" in str(
                    entry["attributes"].get("objectClass")):
                entry["attributes"].update(changes)
            entries.append(entry)
        return ad.check_template(
            reader_with(entries).template("Pulpo-Service-Signer"))

    def test_good_template_pass_with_boundaries(self):
        check = self.check_with()
        self.assertEqual(check["verdict"], "PASS_WITH_BOUNDARIES")
        items = {f["item"]: f["verdict"] for f in check["findings"]}
        self.assertEqual(items["enrollment_permissions"], UNKNOWN)

    def test_exportable_key_fails(self):
        check = self.check_with(**{"msPKI-Private-Key-Flag": ["1"]})
        self.assertEqual(check["verdict"], "FAIL")

    def test_weak_rsa_fails(self):
        check = self.check_with(**{"msPKI-Minimal-Key-Size": ["1024"]})
        self.assertEqual(check["verdict"], "FAIL")

    def test_missing_signer_eku_fails(self):
        check = self.check_with(
            **{"pKIExtendedKeyUsage": ["1.3.6.1.5.5.7.3.1"]})
        self.assertEqual(check["verdict"], "FAIL")

    def test_long_validity_fails(self):
        day = 10_000_000 * 86_400
        check = self.check_with(
            **{"pKIExpirationPeriod": [str(-3650 * day)]})
        self.assertEqual(check["verdict"], "FAIL")

    def test_no_san_identity_fails(self):
        check = self.check_with(
            **{"msPKI-Certificate-Name-Flag": ["0"]})
        self.assertEqual(check["verdict"], "FAIL")

    def test_missing_data_unknown_items(self):
        template = ad.CertificateTemplate(
            dn="CN=X", name="X", oid=None)
        check = ad.check_template(template)
        items = {f["item"]: f["verdict"] for f in check["findings"]}
        self.assertEqual(items["eku"], UNKNOWN)
        self.assertEqual(items["key_size"], UNKNOWN)


class CrlRefreshTests(unittest.TestCase):
    def setUp(self):
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("cryptography extra absent")
        from pulpo.signer_conformance import _TestCa
        self.fixture = _TestCa()
        self.ca_pem = self.fixture.pem(self.fixture.ca)

    def test_valid_crl_pins(self):
        result = ad.refresh_crl_pin(
            lambda: self.fixture.pem(self.fixture.good_crl),
            pinned_ca_pem=self.ca_pem, now=NOW)
        self.assertEqual(result["verdict"], "PASS")
        self.assertIn("BEGIN X509 CRL", result["pin"]["crl_pem"])

    def test_substituted_issuer_unknown_keeps_previous(self):
        from pulpo.signer_conformance import _TestCa
        other = _TestCa()
        previous = {"crl_pem": "old", "next_update":
                    "2027-01-01T00:00:00+00:00"}
        result = ad.refresh_crl_pin(
            lambda: other.pem(other.good_crl),
            pinned_ca_pem=self.ca_pem, previous_pin=previous, now=NOW)
        self.assertEqual(result["verdict"], UNKNOWN)
        self.assertIs(result["pin"], previous)

    def test_fetch_failure_unknown(self):
        def boom():
            raise ConnectionError("CDP down")
        result = ad.refresh_crl_pin(
            boom, pinned_ca_pem=self.ca_pem, now=NOW)
        self.assertEqual(result["verdict"], UNKNOWN)
        self.assertIsNone(result["pin"])

    def test_stale_crl_unknown(self):
        stale = self.fixture._make_crl(
            self.fixture.ca, self.fixture.ca_key,
            last_update=NOW - datetime.timedelta(days=60),
            next_update=NOW - datetime.timedelta(days=1))
        result = ad.refresh_crl_pin(
            lambda: self.fixture.pem(stale),
            pinned_ca_pem=self.ca_pem, now=NOW)
        self.assertEqual(result["verdict"], UNKNOWN)


class SurfaceTests(unittest.TestCase):
    def test_no_write_surface(self):
        names = [n for n in dir(ad.AdIdentityReader)
                 + dir(ad.SnapshotTransport)
                 if any(w in n.lower() for w in
                        ("add", "modify", "delete", "write"))]
        self.assertEqual(names, [])

    def test_reading_has_no_credential(self):
        reading = ad.mock_reader().reading()
        blob = json.dumps(reading).lower()
        for word in ("password", "secret", "credential_value"):
            self.assertNotIn(word, blob)
        self.assertEqual(reading["bind_identity_class"],
                         "mock (no bind)")
        self.assertFalse(reading["live"])

    def test_cli_status_and_resolve(self):
        for argv in (["ad", "status"],
                     ["ad", "resolve", "alice@example.local"],
                     ["ad", "template-check", "Pulpo-Service-Signer"]):
            proc = subprocess.run(
                [sys.executable, "-m", "pulpo.cli"] + argv,
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("PASS", proc.stdout)

    def test_cli_resolve_disabled_exit_1(self):
        proc = subprocess.run(
            [sys.executable, "-m", "pulpo.cli", "ad", "resolve",
             "bob@example.local"],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("REFUSED", proc.stdout)


if __name__ == "__main__":
    unittest.main()
