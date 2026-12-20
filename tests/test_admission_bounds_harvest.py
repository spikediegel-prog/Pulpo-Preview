"""Admission-bounds harvest pins (canonical #275/#282/#237/#236).

Preview already carried all four in superset shape; these pin the gaps the
equivalence probe reproduced on main 59b4a03: the secure opener could open
file/data/http schemes, bounded JSON accepted duplicate keys and non-JSON
constants, and header admission counted payload bytes only.
"""

import asyncio
import importlib.util
from pathlib import Path
import unittest
from urllib.error import URLError
from urllib.request import Request

from pulpo.http_limits import RequestBodyLimitMiddleware
from pulpo.resource_limits import ResourceLimitError, load_bounded_json
from pulpo.transport import build_secure_opener, secure_urlopen


def _authority_middleware():
    path = (
        Path(__file__).resolve().parents[1]
        / "authority-service/src/pulpo_authority_service/request_limits.py"
    )
    spec = importlib.util.spec_from_file_location("authority_request_limits", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.RequestBodyLimitMiddleware


class TransportSchemeTests(unittest.TestCase):
    def test_secure_opener_refuses_non_https_schemes(self):
        for url in (
            "file:///etc/hostname",
            "data:text/plain,hi",
            "http://127.0.0.1:9/",
            "ftp://127.0.0.1/",
        ):
            with self.subTest(url=url):
                with self.assertRaisesRegex(URLError, "https_required"):
                    secure_urlopen(Request(url), timeout=2)
                with self.assertRaisesRegex(URLError, "https_required"):
                    build_secure_opener().open(Request(url), timeout=2)

    def test_secure_opener_has_no_cleartext_or_local_handlers(self):
        names = {type(h).__name__ for h in build_secure_opener().handlers}
        self.assertTrue(
            names.isdisjoint({"HTTPHandler", "FTPHandler", "FileHandler", "DataHandler"})
        )
        self.assertIn("HTTPSHandler", names)


class BoundedJsonStrictnessTests(unittest.TestCase):
    def test_duplicate_keys_refused_at_any_depth(self):
        for data in (b'{"a":1,"a":2}', b'{"a":{"b":1,"b":2}}'):
            with self.assertRaisesRegex(ResourceLimitError, "duplicate"):
                load_bounded_json(data, max_bytes=1024)

    def test_non_json_constants_and_overflow_float_refused(self):
        for data in (b'{"a":NaN}', b"[Infinity]", b"[-Infinity]", b"[1e999]"):
            with self.assertRaisesRegex(ResourceLimitError, "constant"):
                load_bounded_json(data, max_bytes=1024)

    def test_oversized_integer_is_resource_limit_not_bare_value_error(self):
        with self.assertRaisesRegex(ResourceLimitError, "integer"):
            load_bounded_json(b"[" + b"9" * 5000 + b"]", max_bytes=100_000)
        # Nanosecond timestamps and ordinary amounts still parse.
        value = load_bounded_json(b"[1766000000000000000,42]", max_bytes=1024)
        self.assertEqual(1766000000000000000, value[0])


class HeaderAdmissionTests(unittest.TestCase):
    def run_middleware(self, middleware_cls, headers, body=b"{}"):
        reached = []
        messages = []
        sent = False

        async def app(scope, receive, send):
            reached.append(True)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        async def receive():
            nonlocal sent
            if sent:
                return {"type": "http.request", "body": b"", "more_body": False}
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            messages.append(message)

        scope = {
            "type": "http",
            "path": "/x",
            "raw_path": b"/x",
            "query_string": b"",
            "headers": headers,
        }
        asyncio.run(middleware_cls(app)(scope, receive, send))
        status = next(m["status"] for m in messages if m["type"] == "http.response.start")
        return status, bool(reached)

    def test_both_middleware_copies_bound_header_count_and_duplicates(self):
        for cls in (RequestBodyLimitMiddleware, _authority_middleware()):
            with self.subTest(cls=cls.__module__):
                self.assertEqual(
                    (431, False),
                    self.run_middleware(cls, [(b"x-a", b"")] * 101),
                )
                self.assertEqual(
                    (400, False),
                    self.run_middleware(cls, [(b"", b"v")]),
                )
                self.assertEqual(
                    (400, False),
                    self.run_middleware(
                        cls,
                        [(b"content-length", b"999999999"), (b"content-length", b"2")],
                    ),
                )
                self.assertEqual(
                    (200, True),
                    self.run_middleware(cls, [(b"content-length", b"2")]),
                )


if __name__ == "__main__":
    unittest.main()
