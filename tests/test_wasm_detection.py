import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR / "src"))

from bd import BancoDeDados  # noqa: E402
from wasm_classifier import classify_wasm  # noqa: E402
from wasm_detection import inspect_wasm_response  # noqa: E402


WASM_HEADER = b"\x00asm\x01\x00\x00\x00"


def wasm_event(event_type, module_id="wasm-1", epoch=1000, evidence=None, sequence=1):
    return {
        "event_type": event_type,
        "module_id": module_id,
        "document_id": "document-1",
        "sequence": sequence,
        "observed_at_epoch_ms": epoch,
        "evidence": evidence or {},
    }


def fingerprint_event(api="canvas", epoch=1100, score=9):
    return {
        "api": api,
        "score": score,
        "observed_at_epoch_ms": epoch,
        "sink_evidence": {},
    }


class WasmDetectionTests(unittest.TestCase):
    def test_magic_detects_wasm_without_extension_or_mime(self):
        result = inspect_wasm_response(
            "https://example.test/resource", "application/octet-stream", WASM_HEADER
        )
        self.assertTrue(result["valid_magic"])
        self.assertEqual(result["wasm_version"], 1)
        self.assertEqual(result["detection"], ["magic"])
        self.assertEqual(result["size"], 8)

    def test_plain_response_is_not_wasm(self):
        self.assertIsNone(
            inspect_wasm_response("https://example.test/app.js", "text/javascript", b"alert(1)")
        )

    def test_presence_alone_is_not_classified_as_fingerprinting(self):
        result = classify_wasm([wasm_event("network-detected")])
        self.assertEqual(result["state"], "W0_PRESENT")
        self.assertEqual(result["detection_level"], "observado")
        self.assertLess(result["detection_score"], 50)

    def test_module_count_deduplicates_metadata_and_network_runtime_url(self):
        result = classify_wasm([
            wasm_event("module-observed", evidence={"url": "https://cdn.test/a.wasm"}),
            wasm_event("module-metadata", evidence={
                "url": "https://cdn.test/a.wasm", "sha256": "a" * 64,
            }, sequence=2),
            wasm_event(
                "network-detected", module_id="net-aaaa", evidence={
                    "url": "https://cdn.test/a.wasm", "sha256": "a" * 64,
                }, sequence=0,
            ),
        ])
        self.assertEqual(result["module_count"], 1)

    def test_causal_import_api_call_is_stronger_than_temporal_association(self):
        causal = classify_wasm([
            wasm_event("instantiated"),
            wasm_event("runtime-summary", evidence={
                "causal_sensitive_calls": 2,
                "sensitive_families": ["canvas", "navigator"],
                "import_names": ["env.collect"],
            }, sequence=2),
        ])
        temporal = classify_wasm(
            [wasm_event("instantiated", epoch=1000)],
            [fingerprint_event(epoch=1200)],
        )
        self.assertEqual(causal["state"], "W3_AGGREGATION")
        self.assertEqual(causal["api_association_score"], 100)
        self.assertEqual(temporal["state"], "W2_FP_ASSOCIATED")
        self.assertEqual(temporal["api_association_score"], 60)

    def test_hardware_measurement_and_cross_origin_sink_reach_w4(self):
        result = classify_wasm([
            wasm_event("instantiated"),
            wasm_event("runtime-summary", evidence={
                "timer_calls": 1500,
                "atomics_calls": 100,
                "shared_memory": True,
                "temporally_correlated_sinks": 1,
                "temporally_correlated_cross_origin_sinks": 1,
            }, sequence=2),
        ])
        self.assertEqual(result["state"], "W4_EXFILTRATION")
        self.assertGreaterEqual(result["timing_score"], 60)

    def test_database_persists_wasm_inventory_events_and_assessment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "stateful.db"
            database = BancoDeDados("chrome", "normal", path)
            self.assertEqual(database.cria_tabelas_wasm(), 0)
            self.assertEqual(database.cria_tabela_fingerprints(), 0)
            self.assertEqual(database.insere_fingerprint(
                "example.test", "https://example.test/", "https://example.test/",
                "canvas", "{}", 5, "médio", "[]", "visit-1", 1,
                10, 1000, "{}", "document-1",
            ), 0)
            database.insere_wasm_module(
                "visit-1", "example.test", "https://example.test/", "https://example.test/",
                "document-1", "wasm-1", "https://cdn.test/module.wasm", "network",
                "magic,mime,extension", "a" * 64, 8, "application/wasm", 1, True,
            )
            evidence = json.dumps({"timer_calls": 100})
            database.insere_wasm_event(
                "visit-1", "example.test", "https://example.test/", "https://example.test/",
                "document-1", "wasm-1", "runtime-summary", 1, 10, 1000, evidence,
            )
            assessment = classify_wasm([
                wasm_event("runtime-summary", evidence={"timer_calls": 100})
            ])
            database.salva_wasm_assessment(
                "visit-1", "example.test", "https://example.test/", assessment
            )
            with sqlite3.connect(path) as connection:
                self.assertEqual(
                    connection.execute("SELECT COUNT(*) FROM chrome_normal_wasm_modules").fetchone()[0],
                    1,
                )
                epoch = connection.execute(
                    "SELECT observed_at_epoch_ms FROM chrome_normal_fingerprints"
                ).fetchone()[0]
                self.assertEqual(epoch, 1000)
                self.assertEqual(
                    connection.execute("SELECT COUNT(*) FROM chrome_normal_wasm_events").fetchone()[0],
                    1,
                )
                state = connection.execute(
                    "SELECT state FROM chrome_normal_wasm_assessments"
                ).fetchone()[0]
            self.assertEqual(state, "W1_MEASUREMENT")


if __name__ == "__main__":
    unittest.main()
