import json
import os
import unittest
from pathlib import Path


try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.support.ui import WebDriverWait
except ModuleNotFoundError:  # Permite executar os testes unitários sem o extra de navegador.
    webdriver = None


RUN_BROWSER_TESTS = os.environ.get("RUN_BROWSER_TESTS") == "1"


@unittest.skipUnless(webdriver is not None and RUN_BROWSER_TESTS, "teste de navegador desativado")
class ChromiumWasmProbeTests(unittest.TestCase):
    def test_runtime_timing_and_import_provenance(self):
        options = Options()
        options.binary_location = os.environ.get("BROWSER_PATH", "/usr/bin/chromium")
        options.add_argument("--headless=new")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        driver = webdriver.Chrome(options=options)
        try:
            fixture = Path(__file__).with_name("fingerprint_probe_wasm.html").resolve()
            driver.get(fixture.as_uri())
            WebDriverWait(driver, 10).until(
                lambda current: current.find_element("id", "result").text != "waiting"
            )
            payloads = json.loads(driver.find_element("id", "result").text)
        finally:
            driver.quit()

        event_types = {payload["event_type"] for payload in payloads}
        self.assertIn("module-observed", event_types)
        self.assertIn("compiled", event_types)
        self.assertIn("instantiated", event_types)
        self.assertIn("instance-created", event_types)
        summaries = [
            payload["evidence"] for payload in payloads
            if payload["event_type"] == "runtime-summary"
        ]
        self.assertTrue(any(summary.get("timer_calls", 0) >= 100 for summary in summaries))
        self.assertTrue(any(summary.get("causal_sensitive_calls", 0) >= 1 for summary in summaries))
        self.assertTrue(any("env.collect" in summary.get("import_names", []) for summary in summaries))


if __name__ == "__main__":
    unittest.main()
