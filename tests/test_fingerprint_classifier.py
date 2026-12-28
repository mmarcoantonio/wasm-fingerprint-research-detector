import json
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR / "src"))

from fingerprint_classifier import classify_session, load_model, tsallis_q2  # noqa: E402


def event(api, score, origins=None, sink=None, frame="https://example.test/"):
    return {
        "api": api,
        "score": score,
        "source_origins": origins or ["https://example.test"],
        "sink_evidence": sink or {},
        "frame_url": frame,
    }


class FingerprintClassifierTests(unittest.TestCase):
    def test_isolated_storage_access_is_not_fingerprinting(self):
        result = classify_session([event("storage", 5)], site="example.test")
        self.assertEqual(result["risk_level"], "L0")
        self.assertIsNone(result["risk_score"])
        self.assertEqual(result["entropy_method"], "tsallis_q2_not_estimable_single_visit")

    def test_strong_canvas_pattern_crosses_detection_gate(self):
        result = classify_session([event("canvas", 9)], site="example.test")
        self.assertGreaterEqual(result["detection_score"], 50)
        self.assertIn(result["risk_level"], {"L1", "L2", "L3"})
        self.assertFalse(result["calibrated"])
        self.assertIn("canvas", result["surfaces"])

    def test_information_gain_is_progressive_and_bounded(self):
        first = classify_session([event("canvas", 9)], site="example.test")
        second = classify_session(
            [event("canvas", 9), event("webgl", 9)],
            site="example.test",
            previous_information=first["information_score"] / 100,
        )
        self.assertGreater(second["information_score"], first["information_score"])
        self.assertGreater(second["information_gain"], 0)
        self.assertLessEqual(second["information_score"], 100)

    def test_temporal_cross_origin_sink_is_labeled_as_proxy_not_proof(self):
        sink = {
            "total_calls": 1,
            "cross_origin_calls": 1,
            "temporally_correlated_calls": 1,
            "temporally_correlated_cross_origin_calls": 1,
        }
        result = classify_session([event("navigator", 5, sink=sink)], site="example.test")
        self.assertGreaterEqual(result["flow_evidence"]["strength"], 100)
        self.assertFalse(result["flow_evidence"]["proves_information_flow"])
        self.assertIn("proximidade temporal", " ".join(result["reasons"]))

    def test_third_party_script_origin_increases_scope_explanation(self):
        result = classify_session(
            [event("canvas", 9, origins=["https://cdn.tracker.test"])],
            site="example.test",
        )
        self.assertEqual(result["source_origin_scope"], "third_party_observed")
        self.assertIn("terceiro", " ".join(result["reasons"]))

    def test_tsallis_q2_collision_probability(self):
        self.assertAlmostEqual(tsallis_q2(["a", "a", "b", "b"]), 0.5)
        self.assertIsNone(tsallis_q2(["a"]))

    def test_model_file_is_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.json"
            path.write_text(json.dumps({"version": "calibrated-test", "calibrated": True}), encoding="utf-8")
            model = load_model(path)
            self.assertTrue(model.calibrated)
            self.assertEqual(model.version, "calibrated-test")

            path.write_text(json.dumps({"unknown": 1}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_model(path)


if __name__ == "__main__":
    unittest.main()
