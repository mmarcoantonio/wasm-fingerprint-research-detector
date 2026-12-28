import gzip
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace


PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR))
sys.path.insert(0, str(PROJECT_DIR / "src"))

from bd import BancoDeDados  # noqa: E402
from main import read_sites  # noqa: E402
from scripts.consolidate_run import consolidate  # noqa: E402
from scripts.prepare_run import prepare  # noqa: E402
from scripts.run_status import collect  # noqa: E402
from wasm_classifier import classify_wasm  # noqa: E402


class BatchTests(unittest.TestCase):
    def test_prepare_creates_deterministic_small_shards(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sites.txt"
            source.write_text("a.test\nb.test\nc.test\nd.test\ne.test\n", encoding="utf-8")
            run_dir = root / "run-1"
            prepare(SimpleNamespace(
                sites_file=str(source), run_dir=str(run_dir), shard_size=2, limit=None,
                shuffle_seed=None,
            ))
            pending = sorted((run_dir / "queue" / "pending").glob("*.json"))
            self.assertEqual(len(pending), 3)
            self.assertEqual(
                (run_dir / "shards" / "shard-000000.tsv").read_text(encoding="utf-8"),
                "1\ta.test\n2\tb.test\n",
            )
            metadata = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(metadata["site_count"], 5)
            self.assertEqual(metadata["shard_count"], 3)

    def test_prepare_shuffle_is_reproducible_and_keeps_original_rank(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "sites.txt"
            source.write_text("a.test\nb.test\nc.test\nd.test\n", encoding="utf-8")
            outputs = []
            for name in ("run-a", "run-b"):
                run_dir = root / name
                prepare(SimpleNamespace(
                    sites_file=str(source), run_dir=str(run_dir), shard_size=4,
                    limit=None, shuffle_seed=42,
                ))
                outputs.append(
                    (run_dir / "shards" / "shard-000000.tsv").read_text(encoding="utf-8")
                )
            self.assertEqual(outputs[0], outputs[1])
            self.assertNotEqual(
                outputs[0], "1\ta.test\n2\tb.test\n3\tc.test\n4\td.test\n"
            )
            self.assertEqual(
                {line.split("\t")[0] for line in outputs[0].splitlines()},
                {"1", "2", "3", "4"},
            )

    def test_read_sites_accepts_ranked_and_plain_input(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sites.tsv"
            source.write_text("42\ta.test\nb.test\n", encoding="utf-8")
            self.assertEqual(read_sites(source), [(42, "a.test"), (2, "b.test")])

    def test_checkpoint_and_consolidation_use_only_completed_shard(self):
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory) / "run-1"
            done_dir = run_dir / "queue" / "done"
            result_dir = run_dir / "results" / "shard-000000"
            done_dir.mkdir(parents=True)
            result_dir.mkdir(parents=True)
            (run_dir / "run.json").write_text(json.dumps({
                "created_at": "2026-08-24T15:30:45+00:00",
                "source_file": "/data/top-1m-tranco.txt",
                "site_count": 1,
                "shard_count": 1,
            }), encoding="utf-8")
            database_path = result_dir / "stateful.db"
            database = BancoDeDados("chrome", "normal", database_path)
            database.cria_tabela_crawl_status()
            database.cria_tabela_csync()
            database.cria_tabelas_wasm()
            database.insere_csync(
                "a.test", "b.test", "id", "value", "unknown", "", ""
            )
            with sqlite3.connect(database_path) as connection:
                relation = connection.execute(
                    "SELECT owner_relation FROM chrome_normal_csync"
                ).fetchone()[0]
            self.assertEqual(relation, "unknown")
            database.inicia_site("run-1", "shard-000000", 1, "a.test", "visit")
            database.finaliza_site("run-1", "shard-000000", 1, "a.test", "success", 1.2)
            self.assertEqual(database.sites_concluidos("run-1", "shard-000000"), {(1, "a.test")})

            database.inicia_site("run-1", "shard-000000", 2, "b.test", "visit-2")
            database.finaliza_site(
                "run-1", "shard-000000", 2, "b.test", "interrupted", 0.2
            )
            self.assertEqual(
                database.sites_concluidos("run-1", "shard-000000"), {(1, "a.test")}
            )
            database.insere_wasm_module(
                "visit", "a.test", "https://a.test/", "https://a.test/", "doc-1",
                "wasm-1", "https://a.test/module.wasm", "network", "magic",
                "a" * 64, 8, "application/wasm", 1, False,
            )
            wasm_evidence = json.dumps({"timer_calls": 100})
            database.insere_wasm_event(
                "visit", "a.test", "https://a.test/", "https://a.test/", "doc-1",
                "wasm-1", "runtime-summary", 1, 10, 1000, wasm_evidence,
            )
            database.salva_wasm_assessment(
                "visit", "a.test", "https://a.test/",
                classify_wasm([{
                    "event_type": "runtime-summary", "module_id": "wasm-1",
                    "document_id": "doc-1", "sequence": 1,
                    "observed_at_epoch_ms": 1000,
                    "evidence": {"timer_calls": 100},
                }]),
            )

            manifest = {
                "shard_id": "shard-000000",
                "attempt": 1,
                "result_db": "results/shard-000000/stateful.db",
            }
            (done_dir / "shard-000000.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
            output = run_dir / "consolidated"
            archive = consolidate(run_dir, output)
            with gzip.open(output / "crawl_status.csv.gz", "rt", encoding="utf-8") as result:
                content = result.read()
            self.assertIn("a.test", content)
            self.assertIn("success", content)
            self.assertEqual(
                archive.name,
                "2026-08-24_15-30-45UTC_chrome_normal_top-1m-tranco.zip",
            )
            self.assertTrue(archive.is_file())
            with zipfile.ZipFile(archive) as packaged:
                packaged_files = set(packaged.namelist())
            archive_root = archive.stem
            self.assertIn(f"{archive_root}/crawl_status.csv.gz", packaged_files)
            self.assertIn(f"{archive_root}/csync.csv.gz", packaged_files)
            self.assertIn(f"{archive_root}/wasm_modules.csv.gz", packaged_files)
            self.assertIn(f"{archive_root}/wasm_events.csv.gz", packaged_files)
            self.assertIn(f"{archive_root}/wasm_assessments.csv.gz", packaged_files)
            self.assertIn(f"{archive_root}/summary.json", packaged_files)
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["archive_file"], archive.name)

            status = collect(run_dir)
            self.assertEqual(status["queue"]["done"], 1)
            self.assertEqual(status["site_status"], {"interrupted": 1, "success": 1})
            self.assertGreater(status["projected_database_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
