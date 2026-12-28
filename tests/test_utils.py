import sys
import unittest
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR / "src"))

from utils import is_disconnect_domain, parse_disconnect_domains  # noqa: E402


class DisconnectListTests(unittest.TestCase):
    def test_extracts_domains_from_official_services_shape(self):
        document = {
            "categories": {
                "Analytics": [
                    {"Example": {"https://example.test/": ["tracker.test", "CDN.TRACKER.TEST"]}}
                ]
            }
        }
        domains = parse_disconnect_domains(document)
        self.assertEqual(domains, frozenset({"tracker.test", "cdn.tracker.test"}))

    def test_matches_subdomains_without_scanning_the_whole_list(self):
        domains = frozenset({"tracker.test"})
        self.assertTrue(is_disconnect_domain("pixel.eu.tracker.test", domains))
        self.assertFalse(is_disconnect_domain("nottracker.test", domains))

    def test_rejects_document_without_categories(self):
        with self.assertRaises(ValueError):
            parse_disconnect_domains({})


if __name__ == "__main__":
    unittest.main()
