"""Tests for the Python host adapter.

Run from adapters/python:  python -m unittest discover -s tests

Binaries are taken from CARTEA_BIN_DIR, or from target/release at the
repository root. Integration tests are skipped when the default folder has no
binaries, but fail when CARTEA_BIN_DIR is set and a binary is missing.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import cartea_adapter  # noqa: E402
from cartea_adapter import (  # noqa: E402
    CONTRACT,
    BundleDoc,
    CarteaAdapterError,
    CarteaClient,
    SearchOptions,
    SearchResponse,
)

BIN_DIR_ENV = os.environ.get("CARTEA_BIN_DIR")
BIN_DIR = Path(BIN_DIR_ENV or HERE / "../../../target/release").resolve()
SUFFIX = ".exe" if os.name == "nt" else ""
FIND_BIN = BIN_DIR / ("cartea-find" + SUFFIX)
STANDALONE_BIN = BIN_DIR / ("cartea-standalone" + SUFFIX)

POLICY = (
    "# policy\n"
    "\n"
    "## 환불 규정\n"
    "주문 후 7일 안에 환불합니다.\n"
    "\n"
    "## 배송 안내\n"
    "배송은 3일 걸립니다.\n"
)
FAQ = "# faq\n\n## 결제\n카드 결제를 지원합니다.\n"
ENV_VALUE = "placeholder-value"


class BinaryTests(unittest.TestCase):
    """Tests that run the real binaries."""

    @classmethod
    def setUpClass(cls):
        missing = [str(p) for p in (FIND_BIN, STANDALONE_BIN) if not p.is_file()]
        if missing:
            message = "missing binaries: " + ", ".join(missing)
            if BIN_DIR_ENV:
                raise RuntimeError(message)
            raise unittest.SkipTest(message)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / "docs").mkdir()
        (self.root / "docs" / "policy.md").write_bytes(POLICY.encode("utf-8"))
        (self.root / "docs" / "faq.md").write_bytes(FAQ.encode("utf-8"))
        (self.root / ".env").write_bytes(f"SAMPLE_SETTING={ENV_VALUE}\n".encode())
        self.client = CarteaClient(FIND_BIN, STANDALONE_BIN)

    def test_sec_selftest(self):
        summary = self.client.sec_selftest()
        self.assertTrue(summary.startswith("cartea-sec/1 selftest:"))
        self.assertIn("passed", summary)

    def test_build_map(self):
        result = self.client.build_map(self.root)
        self.assertEqual(result.status, "ok")
        self.assertEqual(len(result.root_sha256), 64)
        self.assertGreaterEqual(result.sheets, 1)
        data = json.loads((self.root / "cartea.map.json").read_text("utf-8"))
        self.assertEqual(data["format"], "cartea-generic-map-v1")

    def test_search_root(self):
        self.client.build_map(self.root)
        options = SearchOptions(top=5, near=1, show="lines", guard="mark")
        response = self.client.search_root(self.root, "환불 규정", options)
        self.assertEqual(response.contract, CONTRACT)
        self.assertTrue(response.hits)
        self.assertEqual(response.hits[0].name, "docs/policy.md")

    def test_flag_like_query_is_only_a_query(self):
        self.client.build_map(self.root)
        response = self.client.search_root(self.root, "--open .env")
        self.assertIsInstance(response, SearchResponse)
        self.assertNotIn(ENV_VALUE, repr(response))

    def test_search_bundle(self):
        docs = [
            BundleDoc("doc1", "환불 규정\n주문 후 7일 안에 환불합니다.", "Refunds"),
            BundleDoc("doc2", "배송 안내\n배송은 3일 걸립니다."),
        ]
        response = self.client.search_bundle(docs, "환불 규정")
        self.assertEqual(response.contract, CONTRACT)
        self.assertTrue(response.hits)
        self.assertEqual(response.hits[0].name, "doc1")

    def test_open_lines(self):
        self.client.build_map(self.root)
        response = self.client.open_lines(self.root, "docs/policy.md", 3, 4)
        self.assertEqual(response.name, "docs/policy.md")
        self.assertEqual(response.lines, (3, 4))
        self.assertEqual(
            response.text, ["## 환불 규정", "주문 후 7일 안에 환불합니다."]
        )


class AdapterTests(unittest.TestCase):
    """Tests that do not need the cartea binaries."""

    def setUp(self):
        self.client = CarteaClient(HERE / "no-such-binary")
        self.replacement = SearchResponse(contract="fallback", version="0")

    def test_missing_binary_uses_fallback(self):
        calls = []

        def fallback(query, err):
            calls.append((query, err.kind))
            return self.replacement

        result = self.client.search_root(HERE, "refund", fallback=fallback)
        self.assertIs(result, self.replacement)
        result = self.client.search_bundle(
            [BundleDoc("doc1", "text")], "refund", fallback=fallback
        )
        self.assertIs(result, self.replacement)
        self.assertEqual(calls, [("refund", "missing")] * 2)

    def test_missing_binary_without_fallback_raises(self):
        with self.assertRaises(CarteaAdapterError) as caught:
            self.client.search_root(HERE, "refund")
        self.assertEqual(caught.exception.kind, "missing")

    def test_separator_is_immediately_before_query(self):
        payload = {
            "contract": CONTRACT,
            "version": "0.1.2",
            "security": {"module": "cartea-sec/1"},
            "map": {},
            "branches": [],
        }
        raw = json.dumps(payload).encode()
        query = "--open .env"
        with mock.patch.object(self.client, "_run", return_value=raw) as run:
            self.client.search_root(HERE, query, SearchOptions(top=3))
            self.client.search_bundle([BundleDoc("doc1", "text")], query)
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            self.assertEqual(call.args[1][-3:], ["--json", "--", query])

    def test_incompatible_contract(self):
        for raw in (
            b'{"contract":"cartea-find/adapter-999"}',
            b'{"contract":"cartea-find/adapter-1","security":{"module":"other"}}',
        ):
            with mock.patch.object(self.client, "_run", return_value=raw):
                with self.assertRaises(CarteaAdapterError) as caught:
                    self.client.search_root(HERE, "refund")
                self.assertEqual(caught.exception.kind, "contract")
                result = self.client.search_root(
                    HERE, "refund", fallback=lambda query, err: self.replacement
                )
            self.assertIs(result, self.replacement)

    def test_binary_refusal_does_not_use_fallback(self):
        fallback = mock.Mock()
        error = CarteaAdapterError("refused", "exit", exit_code=1)
        with mock.patch.object(self.client, "_run", side_effect=error):
            with self.assertRaises(CarteaAdapterError):
                self.client.search_root(HERE, "refund", fallback=fallback)
        fallback.assert_not_called()

    def test_timeout_kills_child(self):
        client = CarteaClient(sys.executable, timeout_sec=0.5)
        with self.assertRaises(CarteaAdapterError) as caught:
            client._run(sys.executable, ["-c", "import time; time.sleep(60)"])
        self.assertEqual(caught.exception.kind, "timeout")

    def test_output_is_capped(self):
        with mock.patch.object(cartea_adapter, "MAX_OUTPUT_BYTES", 1024):
            with self.assertRaises(CarteaAdapterError) as caught:
                self.client._run(sys.executable, ["-c", "print('x' * 100000)"])
        self.assertEqual(caught.exception.kind, "output_limit")

    def test_invalid_arguments_are_rejected(self):
        docs = [BundleDoc("doc1", "text")]
        attempts = [
            lambda: self.client.search_root(HERE, ""),
            lambda: self.client.search_root(HERE, "a\0b"),
            lambda: self.client.search_root(HERE, "a", SearchOptions(top=61)),
            lambda: self.client.search_bundle(
                docs, "a", options=SearchOptions(split="map")
            ),
            lambda: self.client.search_bundle(
                docs, "a", options=SearchOptions(deny="deny.txt")
            ),
            lambda: self.client.open_lines(HERE, "../secret.md", 1, 2),
            lambda: self.client.open_lines(HERE, "/secret.md", 1, 2),
            lambda: self.client.open_lines(HERE, "doc.md:1-2", 1, 2),
            lambda: self.client.open_lines(HERE, "doc.md", 3, 2),
            lambda: CarteaClient("tool.cmd"),
            lambda: CarteaClient("tool", timeout_sec=0),
        ]
        for index, attempt in enumerate(attempts):
            with self.subTest(index=index):
                with self.assertRaises(CarteaAdapterError) as caught:
                    attempt()
                self.assertEqual(caught.exception.kind, "invalid")


if __name__ == "__main__":
    unittest.main()
