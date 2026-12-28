"""CLI Batch 1 (read-only): --version, status, proposals list,
evidence verify, exit-code contract. Nothing here grants authority."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from pulpo import cli




class ExitContractTests(unittest.TestCase):
    def test_verdict_exit_codes(self):
        self.assertEqual(cli._verdict_exit("PASS"), 0)
        self.assertEqual(cli._verdict_exit("PASS_WITH_BOUNDARIES"), 0)
        self.assertEqual(cli._verdict_exit("FAIL"), 1)
        self.assertEqual(cli._verdict_exit("UNKNOWN"), 3)


class ReadOnlyCommandTests(unittest.TestCase):
    def parse(self, argv):
        return cli.build_parser().parse_args(argv)

    def test_status_unknown_without_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            args = self.parse(["status", "--frames", f"{td}/none.frames",
                               "--checkpoint", f"{td}/none.checkpoint"])
            out = io.StringIO()
            with redirect_stdout(out):
                code = args.func(args)
            self.assertEqual(code, 3)
            self.assertIn("UNKNOWN", out.getvalue())

    def test_proposals_list_reads_waiting_only(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "gate-proposals.json"
            path.write_text(json.dumps([
                {"receipt_id": "prop-1", "recorded_at": "2026-12-27",
                 "changes": {"ntp_primary": "pool.ntp.org"},
                 "status": "pending_gate_approval"},
                {"receipt_id": "prop-2", "changes": {},
                 "status": "dropped"},
            ]))
            args = self.parse(["proposals", "list", "--file", str(path)])
            out = io.StringIO()
            with redirect_stdout(out):
                code = args.func(args)
            self.assertEqual(code, 0)
            self.assertIn("prop-1", out.getvalue())
            self.assertNotIn("prop-2", out.getvalue())

    def test_evidence_verify_missing_is_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            args = self.parse(["evidence", "verify", "--json",
                               "--frames", f"{td}/x", "--checkpoint", f"{td}/y"])
            out = io.StringIO()
            with redirect_stdout(out):
                code = args.func(args)
            self.assertEqual(code, 3)
            self.assertEqual(json.loads(out.getvalue())["verdict"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
