"""Classifica, de forma explicável, a participação de Wasm em fingerprinting.

Wasm é tratado como proveniência/processamento, não como uma superfície de
entropia. A avaliação abaixo combina presença, execução, medições de hardware,
associação com APIs sensíveis e proximidade com sinks. Ela continua sendo uma
heurística não calibrada e não afirma fluxo de valores sem evidência causal.
"""

from __future__ import annotations


MODEL_VERSION = "wasm-behavioral-baseline-1.0"
CORRELATION_WINDOW_MS = 5000


def _number(value, default=0):
    if isinstance(value, (int, float)) and value >= 0:
        return value
    return default


def _clamp(value):
    return max(0.0, min(1.0, float(value)))


def _latest_summaries(events):
    """Mantém o snapshot cumulativo mais recente por documento e módulo."""

    latest = {}
    for event in events:
        if event.get("event_type") != "runtime-summary":
            continue
        key = (event.get("document_id", ""), event.get("module_id", "__global__"))
        current = latest.get(key)
        if current is None or event.get("sequence", 0) >= current.get("sequence", 0):
            latest[key] = event
    return list(latest.values())


def _temporally_associated_families(wasm_events, fingerprint_events):
    activity_types = {
        "module-observed", "compiled", "instantiated", "instance-created",
        "memory-created", "memory-grow", "runtime-summary",
    }
    wasm_times = [
        _number(event.get("observed_at_epoch_ms"), -1)
        for event in wasm_events
        if event.get("event_type") in activity_types
    ]
    wasm_times = [value for value in wasm_times if value >= 0]
    families = set()
    if not wasm_times:
        return families
    for event in fingerprint_events:
        timestamp = _number(event.get("observed_at_epoch_ms"), -1)
        if timestamp < 0 or _number(event.get("score")) < 5:
            continue
        if any(abs(timestamp - wasm_time) <= CORRELATION_WINDOW_MS for wasm_time in wasm_times):
            api = event.get("api")
            if api:
                families.add(api)
    return families


def classify_wasm(wasm_events, fingerprint_events=()):
    """Retorna uma avaliação serializável da evidência Wasm de uma visita."""

    wasm_events = list(wasm_events)
    fingerprint_events = list(fingerprint_events)
    event_types = {event.get("event_type") for event in wasm_events}
    module_observations = {}
    for event in wasm_events:
        evidence = event.get("evidence") if isinstance(event.get("evidence"), dict) else {}
        module_id = event.get("module_id")
        if module_id in {None, "", "__global__"}:
            continue
        key = (event.get("document_id", ""), module_id)
        observation = module_observations.setdefault(key, {"url": "", "sha256": ""})
        observation["url"] = evidence.get("url") or observation["url"]
        observation["sha256"] = evidence.get("sha256") or observation["sha256"]
    module_identities = {
        ("url", observation["url"])
        if observation["url"] else
        (("sha256", observation["sha256"])
         if observation["sha256"] else ("runtime", *key))
        for key, observation in module_observations.items()
    }
    present = bool(wasm_events)
    execution_events = {
        "compiled", "instantiated", "instance-created", "import-call",
        "memory-created", "memory-grow", "runtime-summary",
    }
    execution_detected = bool(event_types & execution_events)

    summaries = _latest_summaries(wasm_events)
    timer_calls = atomics_calls = worker_creations = memory_grows = dropped_events = 0
    shared_memory = False
    causal_calls = temporal_sinks = temporal_cross_origin_sinks = 0
    causal_families = set()
    import_names = set()
    for event in summaries:
        evidence = event.get("evidence") or {}
        timer_calls += _number(evidence.get("timer_calls"))
        atomics_calls += _number(evidence.get("atomics_calls"))
        worker_creations += _number(evidence.get("worker_creations"))
        memory_grows += _number(evidence.get("memory_grows"))
        dropped_events += _number(evidence.get("dropped_events"))
        shared_memory = shared_memory or bool(evidence.get("shared_memory"))
        causal_calls += _number(evidence.get("causal_sensitive_calls"))
        temporal_sinks += _number(evidence.get("temporally_correlated_sinks"))
        temporal_cross_origin_sinks += _number(
            evidence.get("temporally_correlated_cross_origin_sinks")
        )
        causal_families.update(
            value for value in evidence.get("sensitive_families", [])
            if isinstance(value, str)
        )
        import_names.update(
            value for value in evidence.get("import_names", [])
            if isinstance(value, str)
        )

    timing = 0.0
    if execution_detected and timer_calls >= 1000:
        timing += 0.65
    elif execution_detected and timer_calls >= 100:
        timing += 0.40
    elif execution_detected and timer_calls >= 20:
        timing += 0.15
    if atomics_calls >= 100:
        timing += 0.25
    elif atomics_calls >= 10:
        timing += 0.15
    if shared_memory:
        timing += 0.15
    if worker_creations:
        timing += 0.10
    if memory_grows >= 5:
        timing += 0.10
    timing = _clamp(timing)

    temporal_families = _temporally_associated_families(wasm_events, fingerprint_events)
    associated_families = causal_families | temporal_families
    if causal_calls:
        api_association = 1.0
    elif temporal_families:
        api_association = 0.60
    else:
        api_association = 0.0
    aggregation = _clamp(len(associated_families) / 3.0)

    if temporal_cross_origin_sinks:
        exfiltration = 1.0
    elif temporal_sinks:
        exfiltration = 0.70
    else:
        exfiltration = 0.0

    score = _clamp(
        (0.15 if present else 0.0)
        + 0.25 * timing
        + 0.30 * api_association
        + 0.15 * aggregation
        + 0.15 * exfiltration
    )

    if exfiltration and (api_association >= 0.6 or timing >= 0.6):
        state = "W4_EXFILTRATION"
        level = "alta"
    elif api_association and aggregation >= (2.0 / 3.0):
        state = "W3_AGGREGATION"
        level = "alta"
    elif api_association:
        state = "W2_FP_ASSOCIATED"
        level = "provavel" if causal_calls else "candidata"
    elif timing >= 0.4:
        state = "W1_MEASUREMENT"
        level = "suspeita"
    elif present:
        state = "W0_PRESENT"
        level = "observado"
    else:
        state = "W0_ABSENT"
        level = "ausente"

    reasons = []
    if present:
        reasons.append("WebAssembly observado na visita")
    if execution_detected:
        reasons.append("compilacao, instanciacao ou atividade Wasm observada")
    if timing >= 0.4:
        reasons.append("padrao de temporizacao, memoria ou concorrencia associado a Wasm")
    if causal_calls:
        reasons.append("API sensivel chamada durante uma funcao JavaScript importada pelo Wasm")
    elif temporal_families:
        reasons.append("APIs sensiveis temporalmente proximas da atividade Wasm")
    if len(associated_families) >= 2:
        reasons.append(f"associacao com {len(associated_families)} familias de sinais")
    if temporal_cross_origin_sinks:
        reasons.append("sink cross-origin temporalmente proximo da atividade Wasm")
    elif temporal_sinks:
        reasons.append("sink temporalmente proximo da atividade Wasm")
    if not reasons:
        reasons.append("nenhuma evidencia Wasm observada")

    limitations = [
        "presenca ou execucao de Wasm nao implica fingerprinting",
        "proximidade temporal nao prova fluxo do valor",
        "wrapping de imports cobre Wasm para JavaScript, mas nao todo fluxo JavaScript para Wasm",
        "workers executam fora do probe do documento e por enquanto so sua criacao e observada",
        "classificador heuristico nao calibrado com uma populacao rotulada",
        "instrumentar temporizadores introduz overhead e pode perturbar a medicao observada",
    ]
    if dropped_events:
        limitations.append("o limite de eventos Wasm foi atingido; resumos agregados foram preservados")

    return {
        "model_version": MODEL_VERSION,
        "wasm_detected": present,
        "execution_detected": execution_detected,
        "module_count": len(module_identities),
        "event_count": len(wasm_events),
        "state": state,
        "detection_level": level,
        "detection_score": round(score * 100, 2),
        "timing_score": round(timing * 100, 2),
        "api_association_score": round(api_association * 100, 2),
        "aggregation_score": round(aggregation * 100, 2),
        "exfiltration_score": round(exfiltration * 100, 2),
        "causal_import_api_calls": causal_calls,
        "timer_calls": timer_calls,
        "atomics_calls": atomics_calls,
        "worker_creations": worker_creations,
        "dropped_events": dropped_events,
        "shared_memory": shared_memory,
        "associated_families": sorted(associated_families),
        "import_names": sorted(import_names)[:50],
        "reasons": reasons,
        "limitations": limitations,
    }
