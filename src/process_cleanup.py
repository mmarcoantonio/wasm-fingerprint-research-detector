"""Limpeza de processos e resíduos do navegador em Linux.

Usado somente para infraestrutura: não altera o que é coletado nas visitas.
As funções leem ``/proc`` diretamente porque a imagem Docker não inclui
``ps``/``pkill``. Fora do Linux elas não fazem nada.
"""

import os
import shutil
import signal
from pathlib import Path

PROC = Path("/proc")
BROWSER_PROCESS_NAMES = ("chromium", "chrome", "chromedriver", "chrome_crashpad", "mitmdump")
CHROMIUM_TMP_PATTERNS = ("org.chromium.Chromium.*", ".org.chromium.Chromium.*")


def _process_table():
    """Retorna {pid: (ppid, nome)} dos processos visíveis."""
    table = {}
    if not PROC.is_dir():
        return table
    for entry in PROC.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # Formato: pid (comm) estado ppid ... ; comm pode conter espaços.
        start, end = stat.find("("), stat.rfind(")")
        if start < 0 or end < 0:
            continue
        name = stat[start + 1:end]
        fields = stat[end + 2:].split()
        if len(fields) < 2:
            continue
        table[int(entry.name)] = (int(fields[1]), name)
    return table


def descendants(pid):
    """Lista os descendentes de ``pid`` (filhos, netos...)."""
    table = _process_table()
    children = {}
    for child, (parent, _name) in table.items():
        children.setdefault(parent, []).append(child)
    found, stack = [], list(children.get(pid, []))
    while stack:
        current = stack.pop()
        found.append(current)
        stack.extend(children.get(current, []))
    return found


def _kill(pid):
    try:
        os.kill(pid, signal.SIGKILL)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def kill_tree(pid, include_root=True):
    """Encerra com SIGKILL um processo e todos os seus descendentes."""
    killed = 0
    for child in reversed(descendants(pid)):
        killed += _kill(child)
    if include_root:
        killed += _kill(pid)
    return killed


def kill_by_name(names=BROWSER_PROCESS_NAMES, exclude=()):
    """Encerra processos cujo nome começa com um dos prefixos informados."""
    killed = 0
    protected = {os.getpid(), *exclude}
    for pid, (_parent, name) in _process_table().items():
        if pid in protected:
            continue
        if any(name.startswith(prefix) for prefix in names):
            killed += _kill(pid)
    return killed


def remove_chromium_tmp(tmp_dir="/tmp"):
    """Apaga perfis e diretórios temporários deixados pelo Chromium."""
    removed = 0
    base = Path(tmp_dir)
    for pattern in CHROMIUM_TMP_PATTERNS:
        for path in base.glob(pattern):
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path, ignore_errors=True)
            else:
                try:
                    path.unlink()
                except OSError:
                    continue
            removed += 1
    return removed


def resource_snapshot(tmp_dir="/tmp"):
    """Resumo barato dos recursos que se esgotaram nas falhas anteriores."""
    snapshot = {}
    for candidate in ("/sys/fs/cgroup/pids.current", "/sys/fs/cgroup/pids/pids.current"):
        try:
            snapshot["pids"] = int(Path(candidate).read_text().strip())
            break
        except (OSError, ValueError):
            continue
    try:
        usage = shutil.disk_usage("/dev/shm")
        snapshot["shm_used_mb"] = round(usage.used / 1024 / 1024, 1)
    except OSError:
        pass
    table = _process_table()
    snapshot["processes"] = len(table)
    snapshot["browser_processes"] = sum(
        1 for _parent, name in table.values()
        if any(name.startswith(prefix) for prefix in BROWSER_PROCESS_NAMES)
    )
    base = Path(tmp_dir)
    snapshot["chromium_tmp_dirs"] = sum(
        1 for pattern in CHROMIUM_TMP_PATTERNS for _ in base.glob(pattern)
    )
    return snapshot
