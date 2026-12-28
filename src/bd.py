from datetime import datetime, timezone
from collections import deque
import sqlite3

DATABASE_FILE = "stateful.db"

class BancoDeDados:
    def __init__(self, navegador, nivel, database_file=DATABASE_FILE):
        self.nome_db = f"{navegador}_{nivel}"
        self.database_file = str(database_file)

    def _connect(self):
        conexao = sqlite3.connect(self.database_file, timeout=30)
        conexao.execute("PRAGMA busy_timeout=30000")
        return conexao

    def cria_tabela_cookie(self):
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                cursor.execute(f"""CREATE TABLE IF NOT EXISTS {self.nome_db}_cookies(
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            domain TEXT,
                            name TEXT,
                            value TEXT,
                            third_party INTEGER,
                            expires TEXT
                            );""")
                conexao.commit()
                cursor.close()
            conexao.close()
        except Exception as erro:
            print("Não foi possível criar tabela {self.nome_db}_cookies.", erro)

    def insere_cookie(self, domain, name, value, third_party, expires):
        if third_party:
            third_party_value = 1
        else:
            third_party_value = 0

        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                tupla = (domain, name, value, third_party_value, expires)
                cursor.execute(f"INSERT INTO {self.nome_db}_cookies (domain, name, value, third_party, expires) VALUES (?, ?, ?, ?, ?);", tupla)
                conexao.commit()
                cursor.close()
            conexao.close
        except Exception as erro:
            print("Não foi possível inserir na tabela {self.nome_db}_cookies.", erro)

    def get_cookies_first_party(self):
        cookies = deque()
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                consulta = cursor.execute(f"SELECT * FROM {self.nome_db}_cookies WHERE third_party=0;")
                res = consulta.fetchone()
                while(res):
                    try:
                        cookies.index(res[1:])
                    except ValueError:
                        cookies.append(res[1:])
                    res = consulta.fetchone()
                cursor.close()
            conexao.close()
        except Exception as erro:
            print("Não foi possível buscar cookies de primeiros.", erro)
        return cookies

    def get_cookies_third_party(self):
        cookies = deque()
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                consulta = cursor.execute(f"SELECT * FROM {self.nome_db}_cookies WHERE third_party=1;")
                res = consulta.fetchone()
                while(res):
                    try:
                        cookies.index(res[1:])
                    except ValueError:
                        cookies.append(res[1:])
                    res = consulta.fetchone()
                cursor.close()
            conexao.close()
        except Exception as erro:
            print("Não foi possível buscar cookies de terceiros.", erro)
        return cookies

    def cria_tabela_csync(self):
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                cursor.execute(f"""CREATE TABLE IF NOT EXISTS {self.nome_db}_csync(
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            domain_1 TEXT,
                            domain_2 TEXT,
                            name TEXT,
                            value TEXT,
                            owner_relation TEXT DEFAULT 'unknown',
                            org_1 TEXT,
                            org_2 TEXT
                            );""")
                cursor.execute(f"PRAGMA table_info({self.nome_db}_csync)")
                existentes = {linha[1] for linha in cursor.fetchall()}
                for coluna, tipo in (
                    ("owner_relation", "TEXT DEFAULT 'unknown'"),
                    ("org_1", "TEXT"),
                    ("org_2", "TEXT"),
                ):
                    if coluna not in existentes:
                        cursor.execute(
                            f"ALTER TABLE {self.nome_db}_csync ADD COLUMN {coluna} {tipo}"
                        )
                conexao.commit()
                cursor.close()
            conexao.close()
            return 0
        except Exception as erro:
            print("Não foi possível criar tabela {self.nome_db}_csync.", erro)
        return 1

    def insere_csync(self, domain_1, domain_2, name, value,
                     owner_relation="unknown", org_1="", org_2=""):
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                tupla = (domain_1, domain_2, name, value, owner_relation, org_1, org_2)
                cursor.execute(f"""INSERT INTO {self.nome_db}_csync
                            (domain_1, domain_2, name, value, owner_relation, org_1, org_2)
                            VALUES (?, ?, ?, ?, ?, ?, ?);""", tupla)
                conexao.commit()
                cursor.close()
            conexao.close()
        except Exception as erro:
            print("Não foi possível inserir na tabela {self.nome_db}_csync.", erro)

    def conta_csync(self):
        quant = -1
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                consulta = cursor.execute(f"SELECT * FROM {self.nome_db}_csync;")
                quant = len(consulta.fetchall())
                cursor.close()
            conexao.close()
        except Exception as erro:
            print("Não foi possível contar instâncias de cookie syncing.", erro)
        return quant

    def cria_tabela_trackers(self):
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                cursor.execute(f"""CREATE TABLE IF NOT EXISTS {self.nome_db}_trackers(
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            domain TEXT,
                            tracker TEXT,
                            lista TEXT
                            );""")
                conexao.commit()
                cursor.close()
            conexao.close()
            return 0
        except Exception as erro:
            print("Não foi possível criar tabela {self.nome_db}_trackers.", erro)
        return 1

    def cria_tabela_fingerprints(self):
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                cursor.execute(f"""CREATE TABLE IF NOT EXISTS {self.nome_db}_fingerprints(
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            site TEXT,
                            page_url TEXT,
                            frame_url TEXT,
                            api TEXT,
                            evidence TEXT,
                            score INTEGER,
                            confidence TEXT,
                            source_origins TEXT,
                            visit_id TEXT,
                            document_id TEXT,
                            sequence INTEGER,
                            observed_at_ms REAL,
                            observed_at_epoch_ms REAL,
                            sink_evidence TEXT,
                            created_at TEXT DEFAULT CURRENT_TIMESTAMP
                            );""")
                # Migração não destrutiva para bancos criados por versões antigas.
                cursor.execute(f"PRAGMA table_info({self.nome_db}_fingerprints)")
                existentes = {linha[1] for linha in cursor.fetchall()}
                for coluna, tipo in (
                    ("visit_id", "TEXT"),
                    ("document_id", "TEXT"),
                    ("sequence", "INTEGER"),
                    ("observed_at_ms", "REAL"),
                    ("observed_at_epoch_ms", "REAL"),
                    ("sink_evidence", "TEXT"),
                ):
                    if coluna not in existentes:
                        cursor.execute(
                            f"ALTER TABLE {self.nome_db}_fingerprints ADD COLUMN {coluna} {tipo}"
                        )
                conexao.commit()
                cursor.close()
            return 0
        except Exception as erro:
            print("Não foi possível criar tabela de fingerprints.", erro)
        return 1

    def insere_fingerprint(self, site, page_url, frame_url, api, evidence, score,
                           confidence, source_origins, visit_id="", sequence=0,
                           observed_at_ms=0, observed_at_epoch_ms=0,
                           sink_evidence="{}", document_id=""):
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                tupla = (
                    site, page_url, frame_url, api, evidence, score, confidence,
                    source_origins, visit_id, document_id, sequence, observed_at_ms,
                    observed_at_epoch_ms, sink_evidence,
                )
                cursor.execute(f"""INSERT INTO {self.nome_db}_fingerprints
                            (site, page_url, frame_url, api, evidence, score, confidence,
                             source_origins, visit_id, document_id, sequence, observed_at_ms,
                             observed_at_epoch_ms, sink_evidence)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);""", tupla)
                conexao.commit()
                cursor.close()
            return 0
        except Exception as erro:
            print("Não foi possível inserir na tabela de fingerprints.", erro)
        return 1

    def get_fingerprints(self):
        fingerprints = deque()
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                consulta = cursor.execute(f"SELECT * FROM {self.nome_db}_fingerprints;")
                for resultado in consulta.fetchall():
                    try:
                        fingerprints.index(resultado[1:])
                    except ValueError:
                        fingerprints.append(resultado[1:])
                cursor.close()
        except Exception as erro:
            print("Não foi possível buscar fingerprints.", erro)
        return fingerprints

    def cria_tabela_fingerprint_assessments(self):
        """Cria a tabela com uma avaliação cumulativa por visita."""
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                cursor.execute(f"""CREATE TABLE IF NOT EXISTS {self.nome_db}_fingerprint_assessments(
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            visit_id TEXT NOT NULL UNIQUE,
                            site TEXT,
                            page_url TEXT,
                            detection_score REAL,
                            detection_level TEXT,
                            risk_score REAL,
                            risk_level TEXT,
                            risk_name TEXT,
                            information_score REAL,
                            information_gain REAL,
                            persistence_score REAL,
                            scope_score REAL,
                            availability_score REAL,
                            dimension_basis TEXT,
                            entropy_method TEXT,
                            tsallis_q2 REAL,
                            flow_evidence TEXT,
                            surfaces TEXT,
                            source_origin_scope TEXT,
                            reasons TEXT,
                            limitations TEXT,
                            model_version TEXT,
                            calibrated INTEGER,
                            model_parameters TEXT,
                            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                            );""")
                cursor.execute(f"PRAGMA table_info({self.nome_db}_fingerprint_assessments)")
                existentes = {linha[1] for linha in cursor.fetchall()}
                if "model_parameters" not in existentes:
                    cursor.execute(
                        f"ALTER TABLE {self.nome_db}_fingerprint_assessments "
                        "ADD COLUMN model_parameters TEXT"
                    )
                conexao.commit()
            return 0
        except Exception as erro:
            print("Não foi possível criar tabela de avaliações de fingerprint.", erro)
        return 1

    def cria_tabela_fingerprint_timeline(self):
        """Preserva I(t), delta I(t), D(t) e R(t) a cada novo snapshot."""
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                cursor.execute(f"""CREATE TABLE IF NOT EXISTS {self.nome_db}_fingerprint_timeline(
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            visit_id TEXT NOT NULL,
                            step INTEGER NOT NULL,
                            triggering_api TEXT,
                            observed_at_ms REAL,
                            detection_score REAL,
                            detection_level TEXT,
                            risk_score REAL,
                            risk_level TEXT,
                            information_score REAL,
                            information_gain REAL,
                            surfaces TEXT,
                            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                            UNIQUE(visit_id, step)
                            );""")
                conexao.commit()
            return 0
        except Exception as erro:
            print("Não foi possível criar timeline de fingerprint.", erro)
        return 1

    def insere_fingerprint_timeline(self, visit_id, step, triggering_api,
                                    observed_at_ms, assessment):
        import json

        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                cursor.execute(f"""INSERT OR REPLACE INTO {self.nome_db}_fingerprint_timeline
                            (visit_id, step, triggering_api, observed_at_ms,
                             detection_score, detection_level, risk_score, risk_level,
                             information_score, information_gain, surfaces)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);""", (
                                visit_id, step, triggering_api, observed_at_ms,
                                assessment["detection_score"], assessment["detection_level"],
                                assessment["risk_score"], assessment["risk_level"],
                                assessment["information_score"], assessment["information_gain"],
                                json.dumps(assessment["surfaces"], ensure_ascii=False, separators=(",", ":")),
                            ))
                conexao.commit()
            return 0
        except Exception as erro:
            print("Não foi possível inserir na timeline de fingerprint.", erro)
        return 1

    def salva_fingerprint_assessment(self, visit_id, site, page_url, assessment):
        """Insere ou atualiza o estado final conhecido de uma visita."""
        import json

        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                tupla = (
                    visit_id, site, page_url,
                    assessment["detection_score"], assessment["detection_level"],
                    assessment["risk_score"], assessment["risk_level"], assessment["risk_name"],
                    assessment["information_score"], assessment["information_gain"],
                    assessment["persistence_score"], assessment["scope_score"],
                    assessment["availability_score"], assessment["dimension_basis"],
                    assessment["entropy_method"], assessment["tsallis_q2"],
                    json.dumps(assessment["flow_evidence"], ensure_ascii=False, separators=(",", ":")),
                    json.dumps(assessment["surfaces"], ensure_ascii=False, separators=(",", ":")),
                    assessment["source_origin_scope"],
                    json.dumps(assessment["reasons"], ensure_ascii=False, separators=(",", ":")),
                    json.dumps(assessment["limitations"], ensure_ascii=False, separators=(",", ":")),
                    assessment["model_version"], 1 if assessment["calibrated"] else 0,
                    json.dumps(assessment["model_parameters"], ensure_ascii=False, separators=(",", ":")),
                )
                cursor.execute(f"""INSERT INTO {self.nome_db}_fingerprint_assessments
                            (visit_id, site, page_url, detection_score, detection_level,
                             risk_score, risk_level, risk_name, information_score,
                             information_gain, persistence_score, scope_score,
                             availability_score, dimension_basis, entropy_method, tsallis_q2,
                             flow_evidence, surfaces, source_origin_scope, reasons, limitations,
                             model_version, calibrated, model_parameters)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(visit_id) DO UPDATE SET
                              page_url=excluded.page_url,
                              detection_score=excluded.detection_score,
                              detection_level=excluded.detection_level,
                              risk_score=excluded.risk_score,
                              risk_level=excluded.risk_level,
                              risk_name=excluded.risk_name,
                              information_score=excluded.information_score,
                              information_gain=excluded.information_gain,
                              persistence_score=excluded.persistence_score,
                              scope_score=excluded.scope_score,
                              availability_score=excluded.availability_score,
                              dimension_basis=excluded.dimension_basis,
                              entropy_method=excluded.entropy_method,
                              tsallis_q2=excluded.tsallis_q2,
                              flow_evidence=excluded.flow_evidence,
                              surfaces=excluded.surfaces,
                              source_origin_scope=excluded.source_origin_scope,
                              reasons=excluded.reasons,
                              limitations=excluded.limitations,
                              model_version=excluded.model_version,
                              calibrated=excluded.calibrated,
                              model_parameters=excluded.model_parameters,
                              updated_at=CURRENT_TIMESTAMP;""", tupla)
                conexao.commit()
            return 0
        except Exception as erro:
            print("Não foi possível salvar avaliação de fingerprint.", erro)
        return 1

    def get_fingerprint_assessments(self):
        assessments = deque()
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                consulta = cursor.execute(
                    f"SELECT * FROM {self.nome_db}_fingerprint_assessments ORDER BY id"
                )
                assessments.extend(consulta.fetchall())
                cursor.close()
        except Exception as erro:
            print("Não foi possível buscar avaliações de fingerprint.", erro)
        return assessments

    def cria_tabelas_wasm(self):
        """Cria inventário, eventos e avaliação Wasm separados do risco de API."""
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                cursor.execute(f"""CREATE TABLE IF NOT EXISTS {self.nome_db}_wasm_modules(
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            visit_id TEXT,
                            site TEXT,
                            page_url TEXT,
                            frame_url TEXT,
                            document_id TEXT,
                            module_id TEXT,
                            url TEXT,
                            source TEXT,
                            detection TEXT,
                            sha256 TEXT,
                            size INTEGER,
                            content_type TEXT,
                            wasm_version INTEGER,
                            third_party INTEGER,
                            imports TEXT,
                            exports TEXT,
                            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                            UNIQUE(visit_id, document_id, module_id, source, url)
                            );""")
                cursor.execute(f"""CREATE TABLE IF NOT EXISTS {self.nome_db}_wasm_events(
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            visit_id TEXT,
                            site TEXT,
                            page_url TEXT,
                            frame_url TEXT,
                            document_id TEXT,
                            module_id TEXT,
                            event_type TEXT,
                            sequence INTEGER,
                            observed_at_ms REAL,
                            observed_at_epoch_ms REAL,
                            evidence TEXT,
                            created_at TEXT DEFAULT CURRENT_TIMESTAMP
                            );""")
                cursor.execute(f"""CREATE TABLE IF NOT EXISTS {self.nome_db}_wasm_assessments(
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            visit_id TEXT NOT NULL UNIQUE,
                            site TEXT,
                            page_url TEXT,
                            wasm_detected INTEGER,
                            execution_detected INTEGER,
                            module_count INTEGER,
                            event_count INTEGER,
                            state TEXT,
                            detection_level TEXT,
                            detection_score REAL,
                            timing_score REAL,
                            api_association_score REAL,
                            aggregation_score REAL,
                            exfiltration_score REAL,
                            evidence TEXT,
                            reasons TEXT,
                            limitations TEXT,
                            model_version TEXT,
                            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                            );""")
                conexao.commit()
            return 0
        except Exception as erro:
            print("Não foi possível criar tabelas WebAssembly.", erro)
        return 1

    def insere_wasm_module(self, visit_id, site, page_url, frame_url,
                           document_id, module_id, url, source, detection,
                           sha256, size, content_type, wasm_version,
                           third_party, imports="[]", exports="[]"):
        try:
            with self._connect() as conexao:
                conexao.execute(f"""INSERT INTO {self.nome_db}_wasm_modules
                            (visit_id, site, page_url, frame_url, document_id,
                             module_id, url, source, detection, sha256, size,
                             content_type, wasm_version, third_party, imports, exports)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(visit_id, document_id, module_id, source, url)
                            DO UPDATE SET
                              detection=excluded.detection,
                              sha256=COALESCE(excluded.sha256, sha256),
                              size=CASE WHEN excluded.size > 0 THEN excluded.size ELSE size END,
                              content_type=COALESCE(excluded.content_type, content_type),
                              wasm_version=COALESCE(excluded.wasm_version, wasm_version),
                              imports=CASE WHEN excluded.imports != '[]' THEN excluded.imports ELSE imports END,
                              exports=CASE WHEN excluded.exports != '[]' THEN excluded.exports ELSE exports END;""", (
                    visit_id, site, page_url, frame_url, document_id,
                    module_id, url, source, detection, sha256, size,
                    content_type, wasm_version, 1 if third_party else 0,
                    imports, exports,
                ))
                conexao.commit()
            return 0
        except Exception as erro:
            print("Não foi possível inserir módulo WebAssembly.", erro)
        return 1

    def insere_wasm_event(self, visit_id, site, page_url, frame_url,
                          document_id, module_id, event_type, sequence,
                          observed_at_ms, observed_at_epoch_ms, evidence):
        try:
            with self._connect() as conexao:
                conexao.execute(f"""INSERT INTO {self.nome_db}_wasm_events
                            (visit_id, site, page_url, frame_url, document_id,
                             module_id, event_type, sequence, observed_at_ms,
                             observed_at_epoch_ms, evidence)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);""", (
                    visit_id, site, page_url, frame_url, document_id,
                    module_id, event_type, sequence, observed_at_ms,
                    observed_at_epoch_ms, evidence,
                ))
                conexao.commit()
            return 0
        except Exception as erro:
            print("Não foi possível inserir evento WebAssembly.", erro)
        return 1

    def salva_wasm_assessment(self, visit_id, site, page_url, assessment):
        import json

        try:
            evidence = {
                key: assessment[key]
                for key in (
                    "causal_import_api_calls", "timer_calls", "atomics_calls",
                    "worker_creations", "shared_memory", "associated_families",
                    "import_names", "dropped_events",
                )
            }
            with self._connect() as conexao:
                conexao.execute(f"""INSERT INTO {self.nome_db}_wasm_assessments
                            (visit_id, site, page_url, wasm_detected,
                             execution_detected, module_count, event_count, state,
                             detection_level, detection_score, timing_score,
                             api_association_score, aggregation_score,
                             exfiltration_score, evidence, reasons, limitations,
                             model_version)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(visit_id) DO UPDATE SET
                              page_url=excluded.page_url,
                              wasm_detected=excluded.wasm_detected,
                              execution_detected=excluded.execution_detected,
                              module_count=excluded.module_count,
                              event_count=excluded.event_count,
                              state=excluded.state,
                              detection_level=excluded.detection_level,
                              detection_score=excluded.detection_score,
                              timing_score=excluded.timing_score,
                              api_association_score=excluded.api_association_score,
                              aggregation_score=excluded.aggregation_score,
                              exfiltration_score=excluded.exfiltration_score,
                              evidence=excluded.evidence,
                              reasons=excluded.reasons,
                              limitations=excluded.limitations,
                              model_version=excluded.model_version,
                              updated_at=CURRENT_TIMESTAMP;""", (
                    visit_id, site, page_url,
                    1 if assessment["wasm_detected"] else 0,
                    1 if assessment["execution_detected"] else 0,
                    assessment["module_count"], assessment["event_count"],
                    assessment["state"], assessment["detection_level"],
                    assessment["detection_score"], assessment["timing_score"],
                    assessment["api_association_score"],
                    assessment["aggregation_score"],
                    assessment["exfiltration_score"],
                    json.dumps(evidence, ensure_ascii=False, separators=(",", ":")),
                    json.dumps(assessment["reasons"], ensure_ascii=False, separators=(",", ":")),
                    json.dumps(assessment["limitations"], ensure_ascii=False, separators=(",", ":")),
                    assessment["model_version"],
                ))
                conexao.commit()
            return 0
        except Exception as erro:
            print("Não foi possível salvar avaliação WebAssembly.", erro)
        return 1

    def insere_trackers(self, domain, tracker, lista):
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                tupla = (domain, tracker, lista)
                cursor.execute(f"INSERT INTO {self.nome_db}_trackers (domain, tracker, lista) VALUES (?, ?, ?);", tupla)
                conexao.commit()
                cursor.close()
            conexao.close()
            return 0
        except Exception as erro:
            print("Não foi possível inserir na tabela {self.nome_db}_trackers.", erro)
        return 1

    def get_trackers(self):
        trackers = deque()
        try:
            with self._connect() as conexao:
                cursor = conexao.cursor()
                consulta = cursor.execute(f"SELECT * FROM {self.nome_db}_trackers;")
                res = consulta.fetchone()
                while(res):
                    try:
                        trackers.index(res[1:])
                    except ValueError:
                        trackers.append(res[1:])
                    res = consulta.fetchone()
                cursor.close()
            conexao.close()
        except Exception as erro:
            print("Não foi possível buscar os trackers.", erro)
        return trackers

    def cria_tabela_crawl_status(self):
        """Registra checkpoints idempotentes de cada site do shard."""
        try:
            with self._connect() as conexao:
                conexao.execute(f"""CREATE TABLE IF NOT EXISTS {self.nome_db}_crawl_status(
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            run_id TEXT NOT NULL,
                            shard_id TEXT NOT NULL,
                            rank INTEGER,
                            site TEXT NOT NULL,
                            visit_id TEXT,
                            status TEXT NOT NULL,
                            attempts INTEGER NOT NULL DEFAULT 0,
                            started_at TEXT,
                            finished_at TEXT,
                            elapsed_seconds REAL,
                            error TEXT,
                            UNIQUE(run_id, shard_id, rank, site)
                            );""")
                conexao.commit()
            return 0
        except Exception as erro:
            print("Não foi possível criar tabela de checkpoints.", erro)
        return 1

    def inicia_site(self, run_id, shard_id, rank, site, visit_id):
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conexao:
            conexao.execute(f"""INSERT INTO {self.nome_db}_crawl_status
                        (run_id, shard_id, rank, site, visit_id, status, attempts, started_at)
                        VALUES (?, ?, ?, ?, ?, 'running', 1, ?)
                        ON CONFLICT(run_id, shard_id, rank, site) DO UPDATE SET
                          visit_id=excluded.visit_id,
                          status='running',
                          attempts={self.nome_db}_crawl_status.attempts + 1,
                          started_at=excluded.started_at,
                          finished_at=NULL,
                          elapsed_seconds=NULL,
                          error=NULL;""", (run_id, shard_id, rank, site, visit_id, now))
            conexao.commit()

    def finaliza_site(self, run_id, shard_id, rank, site, status,
                      elapsed_seconds, error=""):
        if status not in {
            "success", "navigation_error", "timeout", "browser_error", "interrupted"
        }:
            raise ValueError(f"status de site inválido: {status}")
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conexao:
            conexao.execute(f"""UPDATE {self.nome_db}_crawl_status
                        SET status=?, finished_at=?, elapsed_seconds=?, error=?
                        WHERE run_id=? AND shard_id=? AND rank IS ? AND site=?;""",
                           (status, now, elapsed_seconds, error[:4096],
                            run_id, shard_id, rank, site))
            conexao.commit()

    def sites_concluidos(self, run_id, shard_id):
        with self._connect() as conexao:
            consulta = conexao.execute(f"""SELECT rank, site
                        FROM {self.nome_db}_crawl_status
                        WHERE run_id=? AND shard_id=? AND status='success';""",
                                       (run_id, shard_id))
            return {(rank, site) for rank, site in consulta.fetchall()}
