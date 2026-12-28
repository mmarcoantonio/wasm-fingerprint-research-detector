"""Cria shards determinísticos e uma fila de arquivos para os workers Docker."""

import argparse
import hashlib
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sites-file", required=True)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--shard-size", type=int, default=250)
    parser.add_argument("--limit", type=int, help="Limita sites para um piloto.")
    parser.add_argument(
        "--shuffle-seed", type=int,
        help="Embaralha deterministicamente, preservando o rank original.",
    )
    return parser.parse_args()


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def normalized_sites(path, limit=None):
    count = 0
    with path.open("r", encoding="utf-8") as source:
        for source_rank, raw_line in enumerate(source, start=1):
            site = raw_line.strip()
            if not site or site.startswith("#"):
                continue
            if "\t" in site:
                possible_rank, possible_site = site.split("\t", 1)
                rank = int(possible_rank) if possible_rank.isdigit() else source_rank
                site = possible_site.strip()
            else:
                rank = source_rank
            if site:
                yield rank, site
                count += 1
            if limit and count >= limit:
                return


def write_shard(run_dir, shard_number, rows):
    shard_id = f"shard-{shard_number:06d}"
    relative_sites = Path("shards") / f"{shard_id}.tsv"
    sites_path = run_dir / relative_sites
    sites_path.write_text(
        "".join(f"{rank}\t{site}\n" for rank, site in rows),
        encoding="utf-8",
    )
    manifest = {
        "schema_version": 1,
        "shard_id": shard_id,
        "sites_file": str(relative_sites),
        "first_rank": rows[0][0],
        "last_rank": rows[-1][0],
        "site_count": len(rows),
        "attempt": 0,
    }
    manifest_path = run_dir / "queue" / "pending" / f"{shard_id}.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def prepare(args):
    if args.shard_size < 1:
        raise ValueError("--shard-size deve ser maior que zero")
    sites_file = Path(args.sites_file).resolve()
    run_dir = Path(args.run_dir).resolve()
    metadata_path = run_dir / "run.json"
    if metadata_path.exists():
        raise FileExistsError(
            f"execução já preparada em {run_dir}; escolha outro RUN_ID ou use os shards existentes"
        )

    for relative in ("shards", "queue/pending", "queue/running", "queue/done", "queue/failed", "results"):
        (run_dir / relative).mkdir(parents=True, exist_ok=True)

    shard_count = 0
    site_count = 0
    batch = []
    rows = normalized_sites(sites_file, args.limit)
    if getattr(args, "shuffle_seed", None) is not None:
        rows = list(rows)
        random.Random(args.shuffle_seed).shuffle(rows)
    for row in rows:
        batch.append(row)
        site_count += 1
        if len(batch) == args.shard_size:
            write_shard(run_dir, shard_count, batch)
            shard_count += 1
            batch = []
    if batch:
        write_shard(run_dir, shard_count, batch)
        shard_count += 1
    if not site_count:
        raise ValueError("a lista de sites está vazia")

    metadata = {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_file": str(sites_file),
        "source_sha256": file_sha256(sites_file),
        "site_count": site_count,
        "shard_count": shard_count,
        "shard_size": args.shard_size,
        "limit": args.limit,
        "shuffle_seed": getattr(args, "shuffle_seed", None),
    }
    metadata_path.write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Preparados {site_count} sites em {shard_count} shards: {run_dir}")


def main():
    try:
        prepare(parse_args())
        return 0
    except Exception as error:
        print(f"Falha ao preparar execução: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
