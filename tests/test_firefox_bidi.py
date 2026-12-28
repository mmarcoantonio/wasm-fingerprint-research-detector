"""Teste manual do preload do probe em uma sessão Firefox real."""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from selenium.webdriver.support.ui import WebDriverWait


PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR / "src"))

from browser import Browser  # noqa: E402


class ProbeHandler(BaseHTTPRequestHandler):
    payloads = []

    def do_GET(self):
        content = (PROJECT_DIR / "tests" / "firefox_bidi_preload.html").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.payloads.append(json.loads(self.rfile.read(length)))
        self.send_response(204)
        self.end_headers()

    def log_message(self, _format, *_args):
        pass


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), ProbeHandler)
    server_thread = Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    browser = Browser("firefox")
    try:
        browser.driver.get(f"http://127.0.0.1:{server.server_port}/")
        result_element = WebDriverWait(browser.driver, 10).until(
            lambda driver: driver.find_element("id", "result")
            if driver.find_element("id", "result").text != "waiting"
            else False
        )
        result = json.loads(result_element.text)
        print("Firefox BiDi preload result:", result)
        assert result["preloaded"] is True, "o probe não executou antes do script da página"
        assert all(result["wrappers"].values()), result
        WebDriverWait(browser.driver, 10).until(
            lambda _driver: {"navigator", "screen", "consistency"}.issubset(
                {payload["api"] for payload in ProbeHandler.payloads}
            )
        )
        print("Firefox BiDi preload: ok", sorted(payload["api"] for payload in ProbeHandler.payloads))
    finally:
        browser.quit()
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
