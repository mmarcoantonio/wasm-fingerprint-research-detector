"""Mostra progresso, falhas por site e projeção simples de disco da execução."""

import argparse
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True)
    return parser.parse_args()


def collect(run_dir):
    metadata = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    queue = {
        state: len(list((run_dir / "queue" / state).glob("*.json")))
        for state in ("pending", "running", "done", "failed")
    }
    site_status = Counter()
    database_bytes = 0
    for database_path in sorted((run_dir / "results").glob("*/stateful.db")):
        database_bytes += database_path.stat().st_size
        try:
            with sqlite3.connect(f"file:{database_path}?mode=ro", uri=True) as connection:
                tables = connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%_crawl_status'"
                ).fetchall()
                for (table,) in tables:
                    escaped = '"' + table.replace('"', '""') + '"'
                    site_status.update(dict(connection.execute(
                        f"SELECT status, COUNT(*) FROM {escaped} GROUP BY status"
                    )))
        except sqlite3.Error as error:
            site_status[f"database_error:{database_path.parent.name}"] += 1
            print(f"Aviso: {database_path}: {error}", file=sys.stderr)

    observed = sum(site_status.values())
    projected = None
    if observed:
        projected = round(database_bytes * metadata["site_count"] / observed)
    return {
        "run_id": run_dir.name,
        "sites_total": metadata["site_count"],
        "shards_total": metadata["shard_count"],
        "queue": queue,
        "site_status": dict(sorted(site_status.items())),
        "result_database_bytes": database_bytes,
        "projected_database_bytes": projected,
    }


def main():
    try:
        status = collect(Path(parse_args().run_dir).resolve())
        print(json.dumps(status, ensure_ascii=False, indent=2))
        return 0
    except Exception as error:
        print(f"Falha ao ler execução: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
