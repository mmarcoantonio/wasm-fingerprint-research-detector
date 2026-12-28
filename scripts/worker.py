"""Worker recuperável que reivindica shards por renomeação atômica."""

import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from process_cleanup import (  # noqa: E402
    kill_by_name, kill_tree, remove_chromium_tmp, resource_snapshot,
)


RUN_DIR = Path(os.environ.get("RUN_DIR", "/work/runs/default")).resolve()
WORKER_ID = os.environ.get("WORKER_ID") or socket.gethostname()
MAX_ATTEMPTS = int(os.environ.get("MAX_SHARD_ATTEMPTS", "2"))
LEASE_SECONDS = int(os.environ.get("SHARD_LEASE_SECONDS", "180"))
HEARTBEAT_SECONDS = int(os.environ.get("SHARD_HEARTBEAT_SECONDS", "30"))
# Uma tentativa que falha mais rápido que isso é tratada como falha de
# infraestrutura do contêiner (ex.: Chrome não abre), não do shard.
FAST_FAILURE_SECONDS = int(os.environ.get("FAST_FAILURE_SECONDS", "120"))
# Após N falhas rápidas seguidas o worker encerra com EXIT_UNHEALTHY para que o
# Docker reinicie o contêiner (restart: on-failure) com processos e /dev/shm limpos.
FAST_FAILURE_LIMIT = int(os.environ.get("FAST_FAILURE_LIMIT", "3"))
# Um shard que causa falhas rápidas repetidamente passa a consumir tentativas,
# evitando um ciclo infinito por defeito do próprio shard.
MAX_INFRA_FAILURES_PER_SHARD = int(os.environ.get("MAX_INFRA_FAILURES_PER_SHARD", "5"))
EXIT_UNHEALTHY = 75
IN_CONTAINER = os.environ.get("TRACKING_CONTAINER") == "1"
STOP_REQUESTED = False
ACTIVE_PROCESS = None


def sha256_file(path):
    path = Path(path)
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def command_version(command):
    try:
        return subprocess.check_output(
            command, text=True, stderr=subprocess.STDOUT
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def collection_config():
    return {
        "browser": os.environ.get("BROWSER", "chrome"),
        "browser_version": command_version([
            os.environ.get("BROWSER_PATH", "/usr/bin/chromium"), "--version"
        ]),
        "level": os.environ.get("LEVEL", "normal"),
        "observation_seconds": os.environ.get("OBSERVATION_SECONDS", "5"),
        "page_load_timeout": os.environ.get("PAGE_LOAD_TIMEOUT", "60"),
        "restart_every": os.environ.get("RESTART_EVERY", "50"),
        "whois_lookup_budget": os.environ.get("WHOIS_LOOKUP_BUDGET", "20"),
        "whois_timeout_seconds": os.environ.get("WHOIS_TIMEOUT_SECONDS", "2"),
        "python_version": sys.version.split()[0],
        "easyprivacy_sha256": sha256_file("/app/.cache/easyprivacy.txt"),
        "disconnect_sha256": sha256_file("/app/.cache/disconnect-services.json"),
        "fingerprint_model": os.environ.get("FINGERPRINT_MODEL") or "builtin",
    }


def queue_dir(state):
    return RUN_DIR / "queue" / state


def recover_stale():
    now = time.time()
    for claimed in queue_dir("running").glob("*.json"):
        try:
            if now - claimed.stat().st_mtime <= LEASE_SECONDS:
                continue
            manifest = json.loads(claimed.read_text(encoding="utf-8"))
            target = queue_dir("pending") / f"{manifest['shard_id']}.json"
            os.replace(claimed, target)
            print(f"Shard órfão devolvido à fila: {manifest['shard_id']}", flush=True)
        except FileNotFoundError:
            continue


def claim():
    for pending in sorted(queue_dir("pending").glob("*.json")):
        claimed = queue_dir("running") / f"{pending.stem}.{WORKER_ID}.json"
        try:
            os.replace(pending, claimed)
            return claimed, json.loads(claimed.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
    return None, None


def command_for(manifest, database_path):
    command = [
        sys.executable,
        "/app/src/main.py",
        "--navegador", os.environ.get("BROWSER", "chrome"),
        "--nivel", os.environ.get("LEVEL", "normal"),
        "--sites-file", str(RUN_DIR / manifest["sites_file"]),
        "--output-db", str(database_path),
        "--run-id", RUN_DIR.name,
        "--shard-id", manifest["shard_id"],
        "--observation-seconds", os.environ.get("OBSERVATION_SECONDS", "5"),
        "--page-load-timeout", os.environ.get("PAGE_LOAD_TIMEOUT", "60"),
        "--restart-every", os.environ.get("RESTART_EVERY", "50"),
        "--whois-lookup-budget", os.environ.get("WHOIS_LOOKUP_BUDGET", "20"),
        "--whois-timeout", os.environ.get("WHOIS_TIMEOUT_SECONDS", "2"),
    ]
    browser_path = os.environ.get("BROWSER_PATH")
    webdriver_path = os.environ.get("WEBDRIVER_PATH")
    model_path = os.environ.get("FINGERPRINT_MODEL")
    if browser_path:
        command.extend(["--path-navegador", browser_path])
    if webdriver_path:
        command.extend(["--path-webdriver", webdriver_path])
    if model_path:
        command.extend(["--modelo-fingerprint", model_path])
    if os.environ.get("MITM_VERBOSE") == "1":
        command.append("--mitm-verbose")
    return command


def cleanup_container(process=None):
    """Remove processos e perfis do Chromium que sobraram da tentativa anterior.

    Só atua dentro do contêiner, onde o worker é o único usuário do navegador.
    """
    if process is not None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    if not IN_CONTAINER:
        return {}
    killed = kill_by_name()
    if process is not None:
        killed += kill_tree(process.pid, include_root=False)
    removed = remove_chromium_tmp()
    return {"killed_processes": killed, "removed_tmp_entries": removed}


def outcome_for(return_code, duration, attempt, max_attempts, infra_failures,
                stop_requested=False):
    """Decide o destino do shard e se a tentativa conta como falha rápida.

    Retorna (estado, consome_tentativa, falha_rapida).
    """
    if stop_requested:
        return "pending", False, False
    if return_code == 0:
        return "done", True, False
    fast = duration < FAST_FAILURE_SECONDS
    if fast and infra_failures < MAX_INFRA_FAILURES_PER_SHARD:
        return "pending", False, True
    if attempt < max_attempts:
        return "pending", True, fast
    return "failed", True, fast


def run_shard(claimed, manifest):
    global ACTIVE_PROCESS
    attempt = int(manifest.get("attempt", 0)) + 1
    manifest["attempt"] = attempt
    manifest["worker_id"] = WORKER_ID
    manifest["started_at"] = datetime.now(timezone.utc).isoformat()
    manifest["collection_config"] = collection_config()
    claimed.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    relative_shard = Path("results") / manifest["shard_id"]
    shard_dir = RUN_DIR / relative_shard
    shard_dir.mkdir(parents=True, exist_ok=True)
    database_path = shard_dir / "stateful.db"
    log_path = shard_dir / f"attempt-{attempt:02d}.log"
    resources = json.dumps(resource_snapshot(), sort_keys=True)
    print(f"Executando {manifest['shard_id']} tentativa {attempt} recursos={resources}", flush=True)
    started = time.monotonic()
    with log_path.open("a", encoding="utf-8") as log:
        log.write(f"[worker] {WORKER_ID} recursos no início: {resources}\n")
        log.flush()
        process = subprocess.Popen(
            command_for(manifest, database_path),
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        ACTIVE_PROCESS = process
        while True:
            try:
                os.utime(claimed, None)
            except FileNotFoundError:
                pass
            try:
                process.wait(timeout=HEARTBEAT_SECONDS)
                break
            except subprocess.TimeoutExpired:
                continue
    ACTIVE_PROCESS = None
    duration = time.monotonic() - started
    return_code = process.returncode
    cleanup = cleanup_container(process)
    if cleanup:
        with log_path.open("a", encoding="utf-8") as log:
            log.write(f"[worker] limpeza após a tentativa: {json.dumps(cleanup, sort_keys=True)}\n")
    manifest["finished_at"] = datetime.now(timezone.utc).isoformat()
    manifest["return_code"] = return_code
    manifest["result_db"] = str(relative_shard / "stateful.db")
    manifest["log_file"] = str(relative_shard / f"attempt-{attempt:02d}.log")

    infra_failures = int(manifest.get("infra_failures", 0))
    state, consumes_attempt, fast_failure = outcome_for(
        return_code, duration, attempt, MAX_ATTEMPTS, infra_failures, STOP_REQUESTED
    )
    if not consumes_attempt:
        # Paradas administrativas e falhas rápidas de infraestrutura não
        # consomem tentativa. O SQLite fixo do shard preserva os checkpoints.
        manifest["attempt"] = attempt - 1
    if STOP_REQUESTED:
        manifest["interrupted_at"] = manifest["finished_at"]
    elif fast_failure:
        manifest["infra_failures"] = infra_failures + 1
    claimed.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    target = queue_dir(state) / f"{manifest['shard_id']}.json"
    os.replace(claimed, target)
    if STOP_REQUESTED:
        print(f"Interrompido e devolvido à fila: {manifest['shard_id']}", flush=True)
    elif state == "done":
        print(f"Concluído: {manifest['shard_id']}", flush=True)
    elif fast_failure and not consumes_attempt:
        print(
            f"Falha rápida de infraestrutura ({duration:.0f}s); devolvido sem consumir "
            f"tentativa: {manifest['shard_id']}", flush=True,
        )
    elif state == "pending":
        print(f"Nova tentativa agendada: {manifest['shard_id']}", flush=True)
    else:
        print(f"Falhou definitivamente: {manifest['shard_id']}", flush=True)
    return fast_failure


def request_stop(signum, _frame):
    global STOP_REQUESTED
    STOP_REQUESTED = True
    print(f"Sinal {signum} recebido; encerrando o shard com checkpoint.", flush=True)
    if ACTIVE_PROCESS is not None and ACTIVE_PROCESS.poll() is None:
        try:
            os.killpg(ACTIVE_PROCESS.pid, signal.SIGINT)
        except ProcessLookupError:
            pass


def main():
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    if not (RUN_DIR / "run.json").exists():
        print(f"Execução não preparada: {RUN_DIR}", file=sys.stderr)
        return 1
    recover_stale()
    startup_cleanup = cleanup_container()
    if startup_cleanup:
        print(f"Limpeza inicial do contêiner: {json.dumps(startup_cleanup, sort_keys=True)}", flush=True)
    consecutive_fast_failures = 0
    while True:
        claimed, manifest = claim()
        if claimed is None:
            print(f"Fila vazia; worker {WORKER_ID} encerrando.", flush=True)
            return 0
        fast_failure = run_shard(claimed, manifest)
        if STOP_REQUESTED:
            return 0
        consecutive_fast_failures = consecutive_fast_failures + 1 if fast_failure else 0
        if consecutive_fast_failures >= FAST_FAILURE_LIMIT:
            print(
                f"{consecutive_fast_failures} falhas rápidas seguidas; worker {WORKER_ID} "
                f"encerrando para o contêiner ser reiniciado.", flush=True,
            )
            return EXIT_UNHEALTHY


if __name__ == "__main__":
    sys.exit(main())
