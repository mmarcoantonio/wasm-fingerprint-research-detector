"""Consolida shards concluídos em CSVs gzip e os empacota em um único ZIP."""

import argparse
import csv
import gzip
import json
import os
import re
import sqlite3
import sys
import unicodedata
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


TABLE_PATTERN = re.compile(
    r"^([A-Za-z0-9]+(?:_[A-Za-z0-9]+)*)_"
    r"(fingerprint_assessments|fingerprint_timeline|fingerprints|"
    r"wasm_assessments|wasm_events|wasm_modules|crawl_status|cookies|csync|trackers)$"
)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--output-dir")
    return parser.parse_args()


def table_columns(connection, table):
    escaped = '"' + table.replace('"', '""') + '"'
    columns = [row[1] for row in connection.execute(f"PRAGMA table_info({escaped})")]
    return escaped, columns


def safe_filename_component(value, fallback):
    normalized = unicodedata.normalize("NFKD", str(value))
    ascii_value = normalized.encode("ascii", "ignore").decode("ascii")
    component = re.sub(r"[^A-Za-z0-9.-]+", "-", ascii_value).strip("._-")
    return component or fallback


def execution_timestamp(metadata, metadata_path):
    raw_timestamp = metadata.get("created_at")
    if raw_timestamp:
        try:
            parsed = datetime.fromisoformat(str(raw_timestamp).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError as error:
            raise ValueError(f"created_at invalido em {metadata_path}: {raw_timestamp}") from error
    return datetime.fromtimestamp(metadata_path.stat().st_mtime, timezone.utc)


def archive_name(run_dir, prefixes):
    if len(prefixes) != 1:
        found = ", ".join(sorted(prefixes)) or "nenhum"
        raise ValueError(
            "a execucao deve ter exatamente um navegador/nivel para gerar o ZIP; "
            f"encontrados: {found}"
        )
    prefix = next(iter(prefixes))
    browser, separator, level = prefix.rpartition("_")
    if not separator:
        raise ValueError(f"prefixo de tabela invalido: {prefix}")

    metadata_path = run_dir / "run.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    timestamp = execution_timestamp(metadata, metadata_path)
    source_path = str(metadata.get("source_file") or "sites").replace("\\", "/")
    source = Path(source_path.rsplit("/", 1)[-1]).stem
    return (
        f"{timestamp:%Y-%m-%d}_{timestamp:%H-%M-%S}UTC_"
        f"{safe_filename_component(browser, 'browser')}_"
        f"{safe_filename_component(level, 'level')}_"
        f"{safe_filename_component(source, 'sites')}.zip"
    )


def create_archive(archive_path, files):
    temporary_path = archive_path.with_suffix(archive_path.suffix + ".tmp")
    archive_root = archive_path.stem
    try:
        with zipfile.ZipFile(temporary_path, "w", allowZip64=True) as archive:
            for path in sorted(files, key=lambda item: item.name):
                # CSVs já estão comprimidos com gzip; recomprimi-los consumiria
                # CPU sem redução relevante em campanhas grandes.
                compression = (
                    zipfile.ZIP_STORED if path.suffix == ".gz" else zipfile.ZIP_DEFLATED
                )
                archive.write(
                    path,
                    arcname=f"{archive_root}/{path.name}",
                    compress_type=compression,
                )
        os.replace(temporary_path, archive_path)
    finally:
        temporary_path.unlink(missing_ok=True)


def consolidate(run_dir, output_dir):
    done = sorted((run_dir / "queue" / "done").glob("*.json"))
    if not done:
        raise ValueError("nenhum shard concluído")
    output_dir.mkdir(parents=True, exist_ok=True)
    streams = {}
    writers = {}
    schemas = {}
    counts = Counter()
    prefixes = set()
    generated_files = []
    try:
        for manifest_path in done:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            database_path = run_dir / manifest["result_db"]
            if not database_path.is_file():
                raise FileNotFoundError(f"resultado ausente: {database_path}")
            with sqlite3.connect(database_path) as connection:
                tables = connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
                ).fetchall()
                for (table,) in tables:
                    match = TABLE_PATTERN.fullmatch(table)
                    if not match:
                        continue
                    prefix, result_type = match.groups()
                    prefixes.add(prefix)
                    escaped, columns = table_columns(connection, table)
                    if result_type not in writers:
                        result_path = output_dir / f"{result_type}.csv.gz"
                        stream = gzip.open(
                            result_path,
                            "wt", newline="", encoding="utf-8",
                        )
                        writer = csv.writer(stream)
                        writer.writerow(["run_id", "shard_id", "attempt", "prefix", *columns])
                        streams[result_type] = stream
                        writers[result_type] = writer
                        schemas[result_type] = columns
                        generated_files.append(result_path)
                    elif schemas[result_type] != columns:
                        raise ValueError(f"schema divergente para {result_type} em {database_path}")
                    for row in connection.execute(f"SELECT * FROM {escaped}"):
                        writers[result_type].writerow([
                            run_dir.name, manifest["shard_id"], manifest["attempt"], prefix, *row,
                        ])
                        counts[result_type] += 1
    finally:
        for stream in streams.values():
            stream.close()

    archive_path = run_dir / archive_name(run_dir, prefixes)
    summary = {
        "run_id": run_dir.name,
        "archive_file": archive_path.name,
        "completed_shards": len(done),
        "failed_shards": len(list((run_dir / "queue" / "failed").glob("*.json"))),
        "pending_shards": len(list((run_dir / "queue" / "pending").glob("*.json"))),
        "rows_by_type": dict(sorted(counts.items())),
    }
    summary_path = output_dir / "summary.json"
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    generated_files.append(summary_path)
    create_archive(archive_path, generated_files)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"ZIP criado: {archive_path}")
    return archive_path


def main():
    args = parse_args()
    try:
        run_dir = Path(args.run_dir).resolve()
        output_dir = Path(args.output_dir).resolve() if args.output_dir else run_dir / "consolidated"
        consolidate(run_dir, output_dir)
        return 0
    except Exception as error:
        print(f"Falha na consolidação: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
