import argparse
import os
import socket
import sys
import uuid
from pathlib import Path
from subprocess import Popen
from time import monotonic, sleep

from bd import BancoDeDados
from browser import Browser


SOURCE_DIR = Path(__file__).resolve().parent
DEFAULT_SITES_FILE = SOURCE_DIR / "data" / "top-1m-test.txt"


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--navegador", required=True)
    parser.add_argument("--nivel", default="normal")
    parser.add_argument("--path-perfil", default=None)
    parser.add_argument("--path-navegador", default=None)
    parser.add_argument("--path-webdriver", default=None)
    parser.add_argument("--sites-file", default=str(DEFAULT_SITES_FILE))
    parser.add_argument("--output-db", default="stateful.db")
    parser.add_argument("--run-id", default="manual")
    parser.add_argument("--shard-id", default="manual")
    parser.add_argument("--observation-seconds", type=float, default=5.0)
    parser.add_argument("--page-load-timeout", type=float, default=60.0)
    parser.add_argument("--restart-every", type=int, default=50)
    parser.add_argument("--max-sites", type=int)
    parser.add_argument("--whois-lookup-budget", type=int, default=20)
    parser.add_argument("--whois-timeout", type=int, default=2)
    parser.add_argument(
        "--mitm-verbose", action="store_true",
        help="Exibe o fluxo do mitmproxy; evite em coletas grandes.",
    )
    parser.add_argument(
        "--modelo-fingerprint", default=None,
        help="JSON opcional com coeficientes calibrados para o classificador."
    )
    return parser.parse_args()


def read_sites(path, max_sites=None):
    sites = []
    with Path(path).open("r", encoding="utf-8") as source:
        for position, raw_line in enumerate(source, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t", 1)
            if len(parts) == 2 and parts[0].isdigit():
                rank, site = int(parts[0]), parts[1].strip()
            else:
                rank, site = position, line
            if site:
                sites.append((rank, site))
            if max_sites and len(sites) >= max_sites:
                break
    return sites


# Erros que indicam navegador ou renderer morto, e não falha do site. Antes eram
# gravados como navigation_error sem reiniciar o navegador, e todos os sites
# seguintes falhavam em 0 s.
BROWSER_FAILURE_MARKERS = (
    "tab crashed",
    "invalid session id",
    "chrome not reachable",
    "session deleted because of page crash",
)


def classify_visit_error(error):
    """Classifica o erro de ``Browser.get`` em browser_error, timeout ou navigation_error."""
    lowered = (error or "").lower()
    if any(marker in lowered for marker in BROWSER_FAILURE_MARKERS):
        return "browser_error"
    if "timeout" in lowered:
        return "timeout"
    return "navigation_error"


def wait_for_proxy(process, timeout=30):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"mitmdump encerrou com código {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", 8080), timeout=1):
                return
        except OSError:
            sleep(0.25)
    raise TimeoutError("mitmdump não abriu a porta 8080 dentro do prazo")


def new_browser(args):
    return Browser(
        args.navegador,
        args.path_perfil,
        args.path_navegador,
        args.path_webdriver,
        page_load_timeout=args.page_load_timeout,
    )


def validate_args(args):
    browsers = ["chrome", "edge", "firefox", "opera", "brave", "safari"]
    if sys.platform != "darwin":
        browsers = browsers[:5]
    if args.navegador not in browsers:
        raise ValueError(f"Navegador não suportado. Valores aceitos: {browsers}.")
    if args.nivel not in ["normal", "rigoroso"]:
        raise ValueError("Nível desconhecido. Valores aceitos: normal e rigoroso.")
    if args.navegador in ["opera", "brave"] and not args.path_navegador:
        raise ValueError(f"É obrigatório especificar o caminho para o {args.navegador}.")
    if args.navegador == "opera" and not args.path_webdriver:
        raise ValueError("É obrigatório especificar o WebDriver do Opera.")
    if args.restart_every < 1:
        raise ValueError("--restart-every deve ser maior que zero")
    if args.observation_seconds < 0 or args.page_load_timeout <= 0:
        raise ValueError("tempos de observação e carregamento são inválidos")
    if args.whois_lookup_budget < 0 or args.whois_timeout < 1:
        raise ValueError("limite e timeout WHOIS são inválidos")


def run():
    args = parse_args()
    validate_args(args)
    sites = read_sites(args.sites_file, args.max_sites)
    if not sites:
        raise ValueError("o shard não contém sites")

    output_db = Path(args.output_db).resolve()
    output_db.parent.mkdir(parents=True, exist_ok=True)
    database = BancoDeDados(args.navegador, args.nivel, output_db)
    database.cria_tabela_crawl_status()
    completed = database.sites_concluidos(args.run_id, args.shard_id)

    virtual_env = os.environ.get("VIRTUAL_ENV")
    if not virtual_env:
        raise RuntimeError("VIRTUAL_ENV não está definido")
    executable = Path(virtual_env) / ("Scripts/mitmdump.exe" if sys.platform == "win32" else "bin/mitmdump")
    mitm_args = [str(executable)]
    if not args.mitm_verbose:
        mitm_args.append("--quiet")
    mitm_args.extend([
        "-s", str(SOURCE_DIR / "pega_mensagens.py"),
        "--set", f"navegador={args.navegador}",
        "--set", f"nivel={args.nivel}",
        "--set", f"output_db={output_db}",
        "--set", f"whois_lookup_budget={args.whois_lookup_budget}",
        "--set", f"whois_timeout={args.whois_timeout}",
    ])
    if args.modelo_fingerprint:
        mitm_args.extend(["--set", f"fingerprint_model={Path(args.modelo_fingerprint).resolve()}"])

    proxy = Popen(mitm_args)
    browser = None
    processed_with_browser = 0
    try:
        wait_for_proxy(proxy)
        for index, (rank, site) in enumerate(sites, start=1):
            if (rank, site) in completed:
                print(f"[{index}/{len(sites)}] já concluído: {rank}\t{site}")
                continue
            if browser is None or processed_with_browser >= args.restart_every:
                if browser is not None:
                    browser.quit()
                browser = new_browser(args)
                processed_with_browser = 0

            visit_id = uuid.uuid4().hex
            context = {
                "visit_id": visit_id,
                "run_id": args.run_id,
                "shard_id": args.shard_id,
                "rank": rank,
                "site": site,
            }
            database.inicia_site(args.run_id, args.shard_id, rank, site, visit_id)
            started = monotonic()
            status = "success"
            error = ""
            try:
                result = browser.get(f"https://{site}", context)
                if result != 0:
                    error = browser.last_error
                    status = classify_visit_error(error)
                else:
                    sleep(args.observation_seconds)
            except KeyboardInterrupt:
                status = "interrupted"
                error = "execução interrompida durante a visita"
                raise
            except Exception as exc:
                status = "browser_error"
                error = str(exc)
            finally:
                browser.finish_current()
                elapsed = monotonic() - started
                database.finaliza_site(
                    args.run_id, args.shard_id, rank, site, status, elapsed, error
                )
                print(
                    f"[{index}/{len(sites)}] {status}: {rank}\t{site} "
                    f"({elapsed:.1f}s)",
                    flush=True,
                )

            processed_with_browser += 1
            if status in {"browser_error", "timeout"}:
                browser.quit()
                browser = None
                processed_with_browser = 0
    finally:
        if browser is not None:
            browser.quit()
        proxy.terminate()
        try:
            proxy.wait(timeout=15)
        except Exception:
            proxy.kill()
            proxy.wait()

    assessments = database.get_fingerprint_assessments()
    detected = sum(1 for assessment in assessments if assessment[7] != "L0")
    print(f"Shard concluído: {len(sites)} sites; {detected} visitas com evidência suficiente.")
    return 0


def main():
    try:
        return run()
    except KeyboardInterrupt:
        print("Execução interrompida.", file=sys.stderr)
        return 130
    except Exception as error:
        print(f"Falha na execução: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
