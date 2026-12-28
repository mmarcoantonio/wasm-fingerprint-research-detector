import json
import os
from pathlib import Path
from time import sleep
from selenium.webdriver.chrome.webdriver import WebDriver as ChromeDriver
from selenium.webdriver.firefox.webdriver import WebDriver as FirefoxDriver
from selenium.webdriver.edge.webdriver import WebDriver as EdgeDriver
from selenium.webdriver.safari.webdriver import WebDriver as SafariDriver
from selenium.webdriver.chrome.options import Options as ChromeOptions
from selenium.webdriver.firefox.options import Options as FirefoxOptions
from selenium.webdriver.edge.options import Options as EdgeOptions
from selenium.webdriver.safari.options import Options as SafariOptions
from selenium.webdriver.chrome import service
import requests

from process_cleanup import kill_tree

FINGERPRINT_PROBE = Path(__file__).with_name("fingerprint_probe.js")
CONTROL_URL = "http://tracking.internal/__tracking_visit_control__"
PROXIES = {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}

class Browser:
    def __init__(self, browser_name, profile=None, browser_path=None, driver_path=None,
                 page_load_timeout=60):
        self.browser_name = browser_name
        self._preload_script_id = None
        self._visit_preload_script_id = None
        self._current_visit = None
        self.last_error = ""
        accept_insecure = os.environ.get("TRACKING_ACCEPT_INSECURE_CERTS") == "1"
        if browser_name == "firefox":
            options = FirefoxOptions()
            options.enable_bidi = True
            options.accept_insecure_certs = accept_insecure
            if (profile):
                options.add_argument("-profile")
                options.add_argument(profile)
            options.set_preference("network.proxy.http", "127.0.0.1")
            options.set_preference("network.proxy.http_port", 8080)
            options.set_preference("network.proxy.share_proxy_settings", True)
            options.set_preference("network.proxy.ssl", "127.0.0.1")
            options.set_preference("network.proxy.ssl_port", 8080)
            options.set_preference("network.proxy.type", 1)
            self.driver = FirefoxDriver(options=options)
        elif browser_name == "edge":
            options = EdgeOptions()
            options.accept_insecure_certs = accept_insecure
            if (profile):
                prof_dir = Path(profile)
                options.add_argument(f"--user-data-dir={prof_dir.parent}")
                options.add_argument(f"--profile-directory={prof_dir.name}")
            options.add_argument("--start-maximized")
            options.add_argument("--proxy-server=http://localhost:8080")
            self.driver = EdgeDriver(options=options)
        elif browser_name == "safari":
            options = SafariOptions()
            options.accept_insecure_certs = accept_insecure
            self.driver = SafariDriver(options=options)
        elif browser_name == "opera" and browser_path and driver_path:
            webdriver_service = service.Service(driver_path)
            webdriver_service.start()
            options = ChromeOptions()
            options.accept_insecure_certs = accept_insecure
            options.binary_location = browser_path
            options.add_experimental_option("w3c", True)
            if (profile):
                prof_dir = Path(profile)
                options.add_argument(f"--user-data-dir={prof_dir.parent}")
                options.add_argument(f"--profile-directory={prof_dir.name}")
            options.add_argument("--start-maximized")
            options.add_argument("--proxy-server=http://localhost:8080")
            if os.environ.get("TRACKING_CONTAINER") == "1":
                options.add_argument("--no-sandbox")
                options.add_argument("--disable-dev-shm-usage")
            self.driver = ChromeDriver(options=options, service=webdriver_service)
        else:
            options = ChromeOptions()
            options.accept_insecure_certs = accept_insecure
            if browser_path:
                options.binary_location = browser_path
            if browser_name == "brave":
                # Brave 1.92.140 encerra com STATUS_BREAKPOINT quando o
                # ChromeDriver adiciona --test-type=webdriver.
                options.add_experimental_option("excludeSwitches", ["test-type"])
            if (profile):
                prof_dir = Path(profile)
                options.add_argument(f"--user-data-dir={prof_dir.parent}")
                options.add_argument(f"--profile-directory={prof_dir.name}")
            options.add_argument("--start-maximized")
            options.add_argument("--proxy-server=http://localhost:8080")
            if os.environ.get("TRACKING_CONTAINER") == "1":
                # O sandbox setuid/userns do Chromium não é utilizável em todos
                # os hosts Docker. O contêiner continua não-root, com seccomp,
                # no-new-privileges e limites de recursos aplicados pelo Compose.
                options.add_argument("--no-sandbox")
                # Usa /tmp em vez do /dev/shm limitado do contêiner; segmentos
                # deixados por renderers que crasham esgotavam o /dev/shm.
                options.add_argument("--disable-dev-shm-usage")
            self.driver = ChromeDriver(options=options)
        self.driver.set_page_load_timeout(page_load_timeout)
        self._instala_detector_fingerprint()

    def _instala_detector_fingerprint(self):
        """Instala o probe de APIs de fingerprint antes de cada documento."""
        if self.browser_name not in ["chrome", "edge", "opera", "brave", "firefox"]:
            print(f"Detector de fingerprints indisponível para {self.browser_name}: não há estratégia de preload.")
            return
        try:
            script = FINGERPRINT_PROBE.read_text(encoding="utf-8")
            if self.browser_name == "firefox":
                function_declaration = f"() => {{\n{script}\n}}"
                self._preload_script_id = self.driver.script.pin(function_declaration)
                print("Detector de chamadas de fingerprint instalado via WebDriver BiDi.")
            else:
                self.driver.execute_cdp_cmd(
                    "Page.addScriptToEvaluateOnNewDocument", {"source": script}
                )
                print("Detector de chamadas de fingerprint instalado via CDP.")
        except Exception as erro:
            print(f"Não foi possível instalar o detector de fingerprints: {erro}")

    def _define_visit_id(self, visit_id):
        """Injeta o id somente em documentos criados na próxima navegação."""
        source = f"globalThis.__trackingVisitId = {json.dumps(visit_id)};"
        if self.browser_name == "firefox":
            if self._visit_preload_script_id:
                self.driver.script.unpin(self._visit_preload_script_id)
            self._visit_preload_script_id = self.driver.script.pin(f"() => {{ {source} }}")
        elif self.browser_name in ["chrome", "edge", "opera", "brave"]:
            if self._visit_preload_script_id:
                self.driver.execute_cdp_cmd(
                    "Page.removeScriptToEvaluateOnNewDocument",
                    {"identifier": self._visit_preload_script_id},
                )
            result = self.driver.execute_cdp_cmd(
                "Page.addScriptToEvaluateOnNewDocument", {"source": source}
            )
            self._visit_preload_script_id = result.get("identifier")

    def _controle_visita(self, action, context):
        payload = {"action": action, **context}
        response = requests.post(CONTROL_URL, json=payload, proxies=PROXIES, timeout=10)
        response.raise_for_status()

    def get(self, site, visit_context=None):
        self.last_error = ""
        try:
            context = dict(visit_context or {})
            context.setdefault("visit_id", "")
            context.setdefault("site", site.removeprefix("https://").removeprefix("http://").split("/", 1)[0])
            self._controle_visita("start", context)
            self._define_visit_id(context["visit_id"])
            self._current_visit = context
            self.driver.get(site)
            return 0
        except Exception as erro:
            self.last_error = str(erro)
            print(erro)
        return 1

    def finish_current(self):
        """Força pagehide e dá tempo para o último snapshot chegar ao proxy."""
        if not self._current_visit:
            return
        context = self._current_visit
        try:
            self.driver.get("about:blank")
            sleep(0.75)
        except Exception:
            pass
        try:
            self._controle_visita("end", context)
        except Exception:
            pass
        self._current_visit = None

    def quit(self):
        self.finish_current()
        if self._visit_preload_script_id:
            try:
                if self.browser_name == "firefox":
                    self.driver.script.unpin(self._visit_preload_script_id)
                else:
                    self.driver.execute_cdp_cmd(
                        "Page.removeScriptToEvaluateOnNewDocument",
                        {"identifier": self._visit_preload_script_id},
                    )
            except Exception:
                pass
        if self._preload_script_id:
            try:
                self.driver.script.unpin(self._preload_script_id)
            except Exception:
                pass
        try:
            self.driver.quit()
        except Exception as erro:
            # Um Chrome travado deixava processos vivos no contêiner até
            # esgotar o limite de processos; encerra a árvore do chromedriver.
            print(f"Falha ao encerrar o navegador ({erro}); encerrando processos à força.")
            self._encerra_processos_a_forca()

    def _encerra_processos_a_forca(self):
        service = getattr(self.driver, "service", None)
        process = getattr(service, "process", None)
        if process is None:
            return
        try:
            kill_tree(process.pid)
            process.wait(timeout=10)
        except Exception as erro:
            print(f"Não foi possível encerrar o chromedriver: {erro}")
