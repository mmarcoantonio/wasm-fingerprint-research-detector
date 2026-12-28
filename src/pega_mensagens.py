from datetime import datetime
from urllib.parse import urlsplit, parse_qs, unquote
from whois import whois
from mitmproxy import ctx
from mitmproxy import http
from utils import (
    get_disconnect_domains,
    get_easyprivacy_rules,
    is_disconnect_domain,
    split_www,
)
from bd import BancoDeDados
from fingerprint_classifier import ClassificationModel, classify_session, load_model
from wasm_classifier import classify_wasm
from wasm_detection import inspect_wasm_response
import re2
import re
import json
import time

FINGERPRINT_ENDPOINT = "/__tracking_fingerprint_event__"
WASM_ENDPOINT = "/__tracking_wasm_event__"
CONTROL_ENDPOINT = "/__tracking_visit_control__"
FINGERPRINT_APIS = {
    "canvas", "webgl", "dom", "audio", "navigator", "screen", "storage",
    "network", "consistency"
}

EXPIRES = [
    "%a, %d-%b-%Y %H:%M:%S %Z",
    "%a, %d %b %Y %H:%M:%S %Z",
    "%a, %d-%b-%y %H:%M:%S %Z",
    "%a, %d %b %y %H:%M:%S %Z",
    "%a, %d-%m-%Y %H:%M:%S %Z",
    "%a, %d %m %Y %H:%M:%S %Z",
    "%a, %d-%m-%y %H:%M:%S %Z",
    "%a, %d %m %y %H:%M:%S %Z",
]

class PegaMensagens:
    def __init__(self):
        self.site_ids = {}
        self.id_cookies = []
        self.visit_id = ""
        self.current_site = ""
        self.visit_contexts = {}
        self.visit_order = []
        self.fingerprint_sessions = {}
        self.owner_cache = {}
        self.whois_queries_remaining = 0
        self.whois_timeout = 2
        self.lista_easyp = get_easyprivacy_rules()
        self.lista_disc = get_disconnect_domains()

    def load(self, loader):
        loader.add_option(
            name="navegador",
            typespec=str,
            default="",
            help="Navegador sendo utilizado."
        )
        loader.add_option(
            name="nivel",
            typespec=str,
            default="normal",
            help="Nível das defesas sendo testadas."
        )
        loader.add_option(
            name="fingerprint_model",
            typespec=str,
            default="",
            help="JSON opcional com coeficientes calibrados do classificador."
        )
        loader.add_option(
            name="output_db",
            typespec=str,
            default="stateful.db",
            help="Banco SQLite exclusivo deste shard."
        )
        loader.add_option(
            name="whois_lookup_budget",
            typespec=int,
            default=20,
            help="Máximo de consultas WHOIS por shard; zero desativa consultas.",
        )
        loader.add_option(
            name="whois_timeout",
            typespec=int,
            default=2,
            help="Timeout em segundos de cada consulta WHOIS.",
        )

    def configure(self, update):
        opt = ctx.options
        self.cookie_db = BancoDeDados(opt.navegador, opt.nivel, opt.output_db)
        self.cookie_db.cria_tabela_cookie()
        self.cookie_db.cria_tabela_csync()
        self.cookie_db.cria_tabela_trackers()
        self.cookie_db.cria_tabela_fingerprints()
        self.cookie_db.cria_tabela_fingerprint_assessments()
        self.cookie_db.cria_tabela_fingerprint_timeline()
        self.cookie_db.cria_tabelas_wasm()
        self.fingerprint_model = (
            load_model(opt.fingerprint_model)
            if opt.fingerprint_model else ClassificationModel()
        )
        self.whois_queries_remaining = max(0, opt.whois_lookup_budget)
        self.whois_timeout = max(1, opt.whois_timeout)

        ctx.log.info("Configurações alteradas!")

    def _owner(self, domain):
        if domain in self.owner_cache:
            return self.owner_cache[domain]
        if self.whois_queries_remaining <= 0:
            return None
        self.whois_queries_remaining -= 1
        organization = None
        try:
            value = whois(domain, timeout=self.whois_timeout).get("org")
            if isinstance(value, list):
                value = value[0] if value else None
            if value:
                organization = str(value).strip()[:512]
        except Exception as error:
            ctx.log.info(f"WHOIS indisponível para {domain}: {error}")
        self.owner_cache[domain] = organization
        return organization

    def _check_ids(self, site1, lista_valores):
        for valor in lista_valores:
            v = valor[0]
            if (len(v) > 8) and (re2.fullmatch(r"[a-zA-Z0-9_=-]+", v)):
                site2 = [k for k in self.site_ids.keys() if v in self.site_ids.get(k)]
                if (site2 == []):
                    self.site_ids.setdefault(site1, []).append(v)
                # verifica cookie syncing
                elif (site1 != site2[0]):
                    j = [i for i in range(len(self.id_cookies)) if v in self.id_cookies[i]]
                    if (j != []):
                        i = j[0]
                        org_1 = self._owner(site1)
                        org_2 = self._owner(site2[0])
                        if org_1 and org_2 and org_1.casefold() == org_2.casefold():
                            continue
                        relation = "different" if org_1 and org_2 else "unknown"
                        self.cookie_db.insere_csync(
                            site1, site2[0], self.id_cookies[i][0],
                            self.id_cookies[i][1], relation, org_1 or "", org_2 or "",
                        )
                        ctx.log.info(
                            f"Possível cookie syncing entre {site1} e {site2[0]} "
                            f"(proprietários={relation}): "
                            f"{self.id_cookies[i][0]}={self.id_cookies[i][1]}"
                        )

    def _check_cookie(self, vals, nome, valor, host):
        expires = vals.get("expires")
        max_age = vals.get("max-age")
        dominio = vals.get("domain")
        idade = ""
        suspeita = False
        if (max_age):
            idade = f"{max_age}"
            if (int(max_age) > 0):
                suspeita = True
        elif (expires):
            for data in EXPIRES:
                try:
                    expira = datetime.strptime(expires, data)
                    idade = f"{expira}"
                    if ((expira - datetime.today()).days > 0):
                        suspeita = True                
                except ValueError:
                    continue

        if (dominio == None):
            dominio = host
        elif (dominio[0] == '.'):
            dominio = dominio[1:]
        terceiro = bool(self.current_site and dominio != self.current_site)
        
        # pega possiveis cookies de tracking
        if (suspeita) and (len(valor) > 8):
            if (re2.fullmatch(r"[a-zA-Z0-9_=-]+", valor)) or (re2.findall(r"[a-zA-Z_]+:[a-zA-Z0-9_=-]+", valor)) or (re2.findall(r"[a-zA-Z0-9_]+=[a-zA-Z0-9_=-]+", valor)):
                self.id_cookies.append([nome,valor])
                self.cookie_db.insere_cookie(dominio, nome, valor, terceiro, idade)
                ctx.log.info(f"Possível cookie de tracking: {nome}={valor}")

    def request(self, flow):
        if flow.request.method == "POST" and flow.request.path == CONTROL_ENDPOINT:
            self._recebe_controle(flow)
            return
        if flow.request.method == "POST" and flow.request.path == FINGERPRINT_ENDPOINT:
            self._recebe_fingerprint(flow)
            return
        if flow.request.method == "POST" and flow.request.path == WASM_ENDPOINT:
            self._recebe_wasm(flow)
            return
        flow.metadata["tracking_visit_id"] = self.visit_id
        flow.metadata["tracking_site"] = self.current_site
        url_host = split_www(flow.request.host)
        if self.current_site:
            terceiro = False
            if (self.current_site != url_host):
                terceiro = True
            fetch_dest = flow.request.headers.get("sec-fetch-dest", '')
            subdocument = False
            if (fetch_dest == "iframe"):
                subdocument = True

            achou = 0
            if ("script" in flow.request.headers.get("accept", '')):
                if (terceiro):
                    regras = self.lista_easyp["script-third"]
                    options = {"third-party": True, "script": True, "domain": url_host, "subdocument": subdocument}
                else:
                    regras = self.lista_easyp["script"]
                    options = {"script": True, "domain": url_host, "subdocument": subdocument}
            elif ("image" in flow.request.headers.get("accept", '')):
                if (terceiro):
                    regras = self.lista_easyp["image-third"]
                    options = {"third-party": True, "image": True, "domain": url_host, "subdocument": subdocument}
                else:
                    regras = self.lista_easyp["image"]
                    options = {"image": True, "domain": url_host, "subdocument": subdocument}
            elif (terceiro):
                regras = self.lista_easyp["third"]
                options = {"third-party": True, "xmlhttprequest": True, "domain": url_host, "subdocument": subdocument}
            else:
                regras = self.lista_easyp["domain"]
                options = {"xmlhttprequest": True, "domain": url_host, "subdocument": subdocument}

            # verifica conteudo de tracking
            if (regras.should_block(flow.request.url, options) == True):
                status = self.cookie_db.insere_trackers(self.current_site, flow.request.url, "easyprivacy")
                if (status == 0):
                    achou = 1
                    ctx.log.info(f"Tracker {flow.request.url} encontrado.")
            if achou == 0 and terceiro and is_disconnect_domain(url_host, self.lista_disc):
                status = self.cookie_db.insere_trackers(
                    self.current_site, flow.request.url, "disconnect"
                )
                if status == 0:
                    ctx.log.info(f"Tracker {flow.request.url} encontrado.")

    def _recebe_controle(self, flow):
        try:
            payload = json.loads(flow.request.get_text(strict=False))
            action = payload.get("action")
            visit_id = payload.get("visit_id", "")
            site = payload.get("site", "")
            if action not in {"start", "end"}:
                raise ValueError("ação de controle inválida")
            if not isinstance(visit_id, str) or not 1 <= len(visit_id) <= 128:
                raise ValueError("visit_id inválido")
            if not isinstance(site, str) or not 1 <= len(site) <= 253:
                raise ValueError("site inválido")
            if action == "start":
                context = {
                    "site": site,
                    "run_id": str(payload.get("run_id", ""))[:128],
                    "shard_id": str(payload.get("shard_id", ""))[:128],
                    "rank": payload.get("rank"),
                }
                self.visit_id = visit_id
                self.current_site = site
                self.visit_contexts[visit_id] = context
                self.fingerprint_sessions[visit_id] = {
                    "events": {}, "fingerprint_history": [], "wasm_events": {},
                    "information": 0.0, "step": 0,
                }
                self.visit_order.append(visit_id)
                while len(self.visit_order) > 256:
                    expired = self.visit_order.pop(0)
                    if expired != self.visit_id:
                        self.visit_contexts.pop(expired, None)
                        self.fingerprint_sessions.pop(expired, None)
                ctx.log.info(
                    f"Iniciando visita {visit_id[:8]}: {site} "
                    f"(shard={context['shard_id']}, rank={context['rank']})"
                )
            elif visit_id == self.visit_id:
                self.current_site = ""
        except Exception as erro:
            ctx.log.warn(f"Controle de visita ignorado: {erro}")
        finally:
            flow.response = http.Response.make(204, b"", {"Cache-Control": "no-store"})

    def _recebe_fingerprint(self, flow):
        """Recebe somente resumos do probe; nunca pixels, hashes ou data URLs."""
        try:
            evento = json.loads(flow.request.get_text(strict=False))
            visit_id = evento.get("visit_id") or self.visit_id
            api = evento.get("api")
            confidence = evento.get("confidence")
            score = evento.get("score")
            evidence = evento.get("evidence")
            page_url = evento.get("page_url", "")
            frame_url = evento.get("frame_url", "")
            source_origins = evento.get("source_origins", [])
            document_id = evento.get("document_id", frame_url)
            sequence = evento.get("sequence", 0)
            observed_at_ms = evento.get("observed_at_ms", 0)
            observed_at_epoch_ms = evento.get("observed_at_epoch_ms", 0)
            sink_evidence = evento.get("sink_evidence", {})
            if api not in FINGERPRINT_APIS or confidence not in ["baixo", "médio", "alto"]:
                raise ValueError("campos de fingerprint inválidos")
            if not isinstance(score, int) or score < 0 or score > 100:
                raise ValueError("score inválido")
            if (not isinstance(evidence, dict) or not isinstance(source_origins, list)
                    or not isinstance(sink_evidence, dict)):
                raise ValueError("estrutura de fingerprint inválida")
            if (not isinstance(sequence, int) or sequence < 0
                    or not isinstance(observed_at_ms, (int, float)) or observed_at_ms < 0
                    or not isinstance(observed_at_epoch_ms, (int, float))
                    or observed_at_epoch_ms < 0):
                raise ValueError("ordenação temporal inválida")
            if not isinstance(document_id, str) or len(document_id) > 128:
                raise ValueError("identificador de documento inválido")
            if not isinstance(visit_id, str) or not 1 <= len(visit_id) <= 128:
                raise ValueError("visit_id inválido")
            if len(page_url) > 4096 or len(frame_url) > 4096 or len(source_origins) > 10:
                raise ValueError("fingerprint excede limites")
            evidence_json = json.dumps(evidence, ensure_ascii=False, separators=(",", ":"))
            sink_json = json.dumps(sink_evidence, ensure_ascii=False, separators=(",", ":"))
            if (len(evidence_json) > 32768 or len(sink_json) > 8192
                    or any(not isinstance(origem, str) or len(origem) > 2048 for origem in source_origins)):
                raise ValueError("evidência de fingerprint excede limites")
            context = self.visit_contexts.get(visit_id, {})
            site = context.get("site", self.current_site)
            session = self.fingerprint_sessions.setdefault(
                visit_id, {"events": {}, "fingerprint_history": [], "wasm_events": {},
                           "information": 0.0, "step": 0}
            )
            self.cookie_db.insere_fingerprint(
                site, page_url, frame_url, api,
                evidence_json,
                score, confidence,
                json.dumps(source_origins[:10], ensure_ascii=False, separators=(",", ":")),
                visit_id, sequence, observed_at_ms, observed_at_epoch_ms,
                sink_json, document_id,
            )

            normalized_event = {
                "api": api,
                "score": score,
                "evidence": evidence,
                "page_url": page_url,
                "frame_url": frame_url,
                "document_id": document_id,
                "source_origins": source_origins[:10],
                "sink_evidence": sink_evidence,
                "sequence": sequence,
                "observed_at_ms": observed_at_ms,
                "observed_at_epoch_ms": observed_at_epoch_ms,
            }
            event_key = (document_id, api)
            current = session["events"].get(event_key)
            if current is None or sequence >= current.get("sequence", 0):
                session["events"][event_key] = normalized_event
            session.setdefault("fingerprint_history", []).append(normalized_event)
            if len(session["fingerprint_history"]) > 4096:
                del session["fingerprint_history"][:-4096]

            assessment = classify_session(
                session["events"].values(),
                site=site,
                previous_information=session["information"],
                model=self.fingerprint_model,
            )
            session["information"] = assessment["information_score"] / 100.0
            session["step"] += 1
            self.cookie_db.salva_fingerprint_assessment(
                visit_id, site, page_url, assessment
            )
            self.cookie_db.insere_fingerprint_timeline(
                visit_id, session["step"], api, observed_at_ms, assessment
            )
            self._atualiza_wasm_assessment(visit_id, site, page_url)
            ctx.log.info(
                f"Fingerprint {api}; visita={visit_id[:8]} "
                f"D={assessment['detection_score']:.1f} "
                f"classe={assessment['risk_level']} ({assessment['risk_name']}) em {site}"
            )
        except Exception as erro:
            ctx.log.warn(f"Evento de fingerprint ignorado: {erro}")
        finally:
            flow.response = http.Response.make(204, b"", {"Cache-Control": "no-store"})

    def _atualiza_wasm_assessment(self, visit_id, site, page_url):
        session = self.fingerprint_sessions.get(visit_id)
        if not session:
            return None
        assessment = classify_wasm(
            session.get("wasm_events", {}).values(),
            session.get("fingerprint_history") or session.get("events", {}).values(),
        )
        self.cookie_db.salva_wasm_assessment(visit_id, site, page_url, assessment)
        return assessment

    def _recebe_wasm(self, flow):
        """Recebe metadados e resumos Wasm; nunca recebe o binário do módulo."""
        try:
            evento = json.loads(flow.request.get_text(strict=False))
            visit_id = evento.get("visit_id") or self.visit_id
            document_id = evento.get("document_id", "")
            module_id = evento.get("module_id", "__global__")
            event_type = evento.get("event_type", "")
            page_url = evento.get("page_url", "")
            frame_url = evento.get("frame_url", "")
            sequence = evento.get("sequence", 0)
            observed_at_ms = evento.get("observed_at_ms", 0)
            observed_at_epoch_ms = evento.get("observed_at_epoch_ms", 0)
            evidence = evento.get("evidence", {})
            allowed_events = {
                "module-observed", "module-metadata", "compiled",
                "instantiate-start", "instantiated", "instance-created",
                "memory-created", "memory-grow", "runtime-summary",
            }
            if event_type not in allowed_events:
                raise ValueError("tipo de evento Wasm inválido")
            if not isinstance(visit_id, str) or not 1 <= len(visit_id) <= 128:
                raise ValueError("visit_id Wasm inválido")
            if (not isinstance(document_id, str) or len(document_id) > 128
                    or not isinstance(module_id, str) or not 1 <= len(module_id) <= 128):
                raise ValueError("identificador Wasm inválido")
            if (not isinstance(sequence, int) or sequence < 0
                    or not isinstance(observed_at_ms, (int, float)) or observed_at_ms < 0
                    or not isinstance(observed_at_epoch_ms, (int, float))
                    or observed_at_epoch_ms < 0):
                raise ValueError("ordenação Wasm inválida")
            if not isinstance(evidence, dict):
                raise ValueError("evidência Wasm inválida")
            if len(page_url) > 4096 or len(frame_url) > 4096:
                raise ValueError("URL Wasm excede limite")
            evidence_json = json.dumps(evidence, ensure_ascii=False, separators=(",", ":"))
            if len(evidence_json) > 32768:
                raise ValueError("evidência Wasm excede limite")

            context = self.visit_contexts.get(visit_id, {})
            site = context.get("site", self.current_site)
            session = self.fingerprint_sessions.setdefault(
                visit_id, {"events": {}, "fingerprint_history": [], "wasm_events": {},
                           "information": 0.0, "step": 0}
            )
            normalized = {
                "event_type": event_type,
                "module_id": module_id,
                "document_id": document_id,
                "page_url": page_url,
                "frame_url": frame_url,
                "sequence": sequence,
                "observed_at_ms": observed_at_ms,
                "observed_at_epoch_ms": observed_at_epoch_ms,
                "evidence": evidence,
            }
            if event_type in {"runtime-summary", "module-metadata"}:
                event_key = (document_id, module_id, event_type)
            else:
                event_key = (document_id, module_id, event_type, sequence)
            current = session["wasm_events"].get(event_key)
            if current is None or sequence >= current.get("sequence", 0):
                session["wasm_events"][event_key] = normalized

            self.cookie_db.insere_wasm_event(
                visit_id, site, page_url, frame_url, document_id, module_id,
                event_type, sequence, observed_at_ms, observed_at_epoch_ms,
                evidence_json,
            )
            if event_type in {"module-observed", "module-metadata"}:
                url = str(evidence.get("url") or "")[:4096]
                source = str(evidence.get("source") or "runtime")[:80]
                imports = evidence.get("imports", [])
                exports = evidence.get("exports", [])
                if not isinstance(imports, list) or not isinstance(exports, list):
                    raise ValueError("interface Wasm inválida")
                url_host = split_www(urlsplit(url).hostname or "")
                third_party = bool(url_host and site and url_host != split_www(site))
                self.cookie_db.insere_wasm_module(
                    visit_id, site, page_url, frame_url, document_id, module_id,
                    url, source, event_type,
                    str(evidence.get("sha256") or "")[:64] or None,
                    int(evidence.get("size") or 0), "", None, third_party,
                    json.dumps(imports[:100], ensure_ascii=False, separators=(",", ":")),
                    json.dumps(exports[:100], ensure_ascii=False, separators=(",", ":")),
                )
            assessment = self._atualiza_wasm_assessment(visit_id, site, page_url)
            ctx.log.info(
                f"Wasm {event_type}; visita={visit_id[:8]} modulo={module_id} "
                f"estado={assessment['state'] if assessment else 'desconhecido'}"
            )
        except Exception as erro:
            ctx.log.warn(f"Evento WebAssembly ignorado: {erro}")
        finally:
            flow.response = http.Response.make(204, b"", {"Cache-Control": "no-store"})

    def _registra_wasm_rede(self, flow):
        try:
            content = flow.response.content or b""
            content_type = flow.response.headers.get("content-type", "")
            metadata = inspect_wasm_response(flow.request.url, content_type, content)
            if metadata is None:
                return
            visit_id = str(flow.metadata.get("tracking_visit_id") or self.visit_id)
            if not visit_id:
                return
            context = self.visit_contexts.get(visit_id, {})
            site = str(flow.metadata.get("tracking_site") or context.get("site") or self.current_site)
            page_url = flow.request.headers.get("referer", "")
            digest = metadata["sha256"]
            module_id = f"net-{digest[:16]}"
            detection = metadata["detection"]
            version = metadata["wasm_version"]
            host = split_www(flow.request.host)
            third_party = bool(site and host != split_www(site))
            observed_at_epoch_ms = time.time() * 1000
            evidence = {
                "url": flow.request.url,
                "source": "network",
                "detection": detection,
                "sha256": digest,
                "size": metadata["size"],
                "content_type": metadata["content_type"],
                "wasm_version": version,
                "valid_magic": metadata["valid_magic"],
                "third_party": third_party,
            }
            self.cookie_db.insere_wasm_module(
                visit_id, site, page_url, page_url, "", module_id,
                flow.request.url, "network", ",".join(detection), digest,
                metadata["size"], metadata["content_type"], version, third_party,
            )
            self.cookie_db.insere_wasm_event(
                visit_id, site, page_url, page_url, "", module_id,
                "network-detected", 0, 0, observed_at_epoch_ms,
                json.dumps(evidence, ensure_ascii=False, separators=(",", ":")),
            )
            session = self.fingerprint_sessions.setdefault(
                visit_id, {"events": {}, "fingerprint_history": [], "wasm_events": {},
                           "information": 0.0, "step": 0}
            )
            session["wasm_events"][("", module_id, "network-detected")] = {
                "event_type": "network-detected",
                "module_id": module_id,
                "document_id": "",
                "page_url": page_url,
                "frame_url": page_url,
                "sequence": 0,
                "observed_at_ms": 0,
                "observed_at_epoch_ms": observed_at_epoch_ms,
                "evidence": evidence,
            }
            self._atualiza_wasm_assessment(visit_id, site, page_url)
            ctx.log.info(f"WebAssembly no tráfego: {flow.request.url} sha256={digest[:12]}")
        except Exception as erro:
            ctx.log.warn(f"Resposta WebAssembly ignorada: {erro}")

    def response(self, flow):
        if flow.request.path not in {FINGERPRINT_ENDPOINT, WASM_ENDPOINT, CONTROL_ENDPOINT}:
            self._registra_wasm_rede(flow)
            url_parsed = urlsplit(flow.request.url)
            url_params = parse_qs(url_parsed.query)
            referer_parsed = urlsplit(flow.request.headers.get("referer", ''))
            referer_params = parse_qs(referer_parsed.query)

            self._check_ids(split_www(flow.request.host), url_params.values())
            self._check_ids(split_www(referer_parsed.netloc), referer_params.values())

            # verifica cookies
            cookie_header = flow.response.cookies 
            if (cookie_header):
                for (nome, v) in cookie_header.items():
                    vals = dict([[k.lower(), v[1].get(k)] for k in v[1]])
                    self._check_cookie(vals, nome, unquote(v[0]), url_parsed.netloc)

            # pega scripts
            if ("script" in flow.response.headers.get("content-type", '')) or (flow.request.path.endswith(".js")):
                javascript = re.sub(r"\s*{\s*(?!};)", "{\n", flow.response.content.decode("utf-8"))
                javascript = re2.sub(r"\s*;\s*", ";\n", javascript)
                javascript = re.sub(r"(?<!{)\s*}(;)?\s*", "\n}\n", javascript)
                for linha in javascript.splitlines(True):
                    # verifica cookies criados
                    if (re2.match(r"\s*document\.cookie\s*=", linha)):
                        cookie = re.findall(r"([^\"\'=; ]+)(?:=([^\"\';]+))?", (re2.split(r"\s*document\.cookie\s*=\s*", linha))[1])
                        if (cookie):
                            vals = dict([[k.lower(), v] if v else [k, "true"] for (k,v) in cookie[1:]])
                            self._check_cookie(vals, cookie[0][0], unquote(cookie[0][1]), url_parsed.netloc)

addons = [PegaMensagens()]
