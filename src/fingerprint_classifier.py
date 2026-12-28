"""Classificação cumulativa e explicável de exposição a fingerprinting.

O classificador separa a confiança de detecção (D) do risco (R).  Os valores
retornados nesta versão são uma linha de base heurística, não probabilidades
calibradas. Entropia, persistência e escopo observados exigem uma população e
visitas longitudinais; por isso a coleta de uma única página usa apenas priors
de superfície e registra essa limitação no resultado.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from math import exp
from pathlib import Path
from urllib.parse import urlsplit


MODEL_VERSION = "behavioral-risk-baseline-1.0"

# Priors ordinais das superfícies: informação, persistência, escopo e
# disponibilidade. Eles inicializam a linha de base e devem ser substituídos
# por coeficientes aprendidos antes de interpretar R como risco empírico.
SURFACE_PRIORS = {
    "canvas": (0.82, 0.78, 0.90, 1.00),
    "webgl": (0.90, 0.86, 0.92, 1.00),
    "dom": (0.66, 0.65, 0.86, 1.00),
    "audio": (0.86, 0.82, 0.90, 1.00),
    "navigator": (0.68, 0.72, 0.88, 0.92),
    "screen": (0.50, 0.76, 0.90, 1.00),
    "storage": (0.20, 0.92, 0.25, 1.00),
    "network": (0.70, 0.55, 0.82, 0.65),
}

RISK_NAMES = {
    "L0": "sem evidência suficiente",
    "L1": "baixa exposição",
    "L2": "exposição moderada",
    "L3": "alta exposição",
    "L4": "exposição persistente",
}


@dataclass(frozen=True)
class ClassificationModel:
    """Parâmetros substituíveis por um modelo obtido em calibração empírica."""

    detection_threshold: float = 0.50
    risk_l1_l2: float = 0.40
    risk_l2_l3: float = 0.65
    risk_l3_l4: float = 0.82
    persistent_threshold: float = 0.75
    scope_threshold: float = 0.75
    beta_0: float = -2.40
    beta_information: float = 2.20
    beta_persistence: float = 0.70
    beta_scope: float = 0.70
    beta_availability: float = 0.40
    version: str = MODEL_VERSION
    calibrated: bool = False


def load_model(path):
    """Carrega parâmetros aprendidos, mantendo o formato auditável em JSON."""

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    allowed = set(ClassificationModel.__dataclass_fields__)
    unknown = set(data) - allowed
    if unknown:
        raise ValueError(f"parâmetros desconhecidos no modelo: {sorted(unknown)}")
    model = ClassificationModel(**data)
    numeric = [
        model.detection_threshold, model.risk_l1_l2, model.risk_l2_l3,
        model.risk_l3_l4, model.persistent_threshold, model.scope_threshold,
    ]
    if any(not isinstance(value, (int, float)) for value in numeric):
        raise ValueError("limiares do modelo devem ser numéricos")
    if any(not 0 <= value <= 1 for value in numeric):
        raise ValueError("limiares do modelo devem estar entre 0 e 1")
    if not model.risk_l1_l2 < model.risk_l2_l3 < model.risk_l3_l4:
        raise ValueError("limiares de risco devem ser estritamente crescentes")
    betas = [
        model.beta_0, model.beta_information, model.beta_persistence,
        model.beta_scope, model.beta_availability,
    ]
    if any(not isinstance(value, (int, float)) for value in betas):
        raise ValueError("coeficientes beta devem ser numéricos")
    if not isinstance(model.calibrated, bool):
        raise ValueError("calibrated deve ser booleano")
    if not isinstance(model.version, str) or not model.version:
        raise ValueError("modelo precisa de uma versão")
    return model


def tsallis_q2(values):
    """Estima T2=1-sum(p²) para uma amostra de valores categóricos.

    A função existe para a etapa de calibração populacional. O probe não envia
    valores de APIs, portanto ela não é aplicada aos eventos de uma visita.
    """

    sample = list(values)
    if len(sample) < 2:
        return None
    counts = {}
    for value in sample:
        counts[value] = counts.get(value, 0) + 1
    size = len(sample)
    return 1.0 - sum((count / size) ** 2 for count in counts.values())


def _clamp(value):
    return max(0.0, min(1.0, float(value)))


def _sigmoid(value):
    if value >= 0:
        return 1.0 / (1.0 + exp(-value))
    exponential = exp(value)
    return exponential / (1.0 + exponential)


def _origin_host(origin):
    try:
        return (urlsplit(origin).hostname or "").lower()
    except (TypeError, ValueError):
        return ""


def _is_third_party(origin, site):
    host = _origin_host(origin)
    site = (site or "").lower().lstrip(".")
    return bool(host and site and host != site and not host.endswith("." + site))


def _aggregate_sink(events):
    """Combina snapshots sem somar o mesmo contador repetido por API."""

    by_frame = {}
    for event in events:
        frame = event.get("document_id") or event.get("frame_url", "")
        sink = event.get("sink_evidence") or {}
        current = by_frame.setdefault(frame, {})
        for field in (
            "total_calls", "cross_origin_calls", "temporally_correlated_calls",
            "temporally_correlated_cross_origin_calls",
        ):
            value = sink.get(field, 0)
            if isinstance(value, (int, float)) and value >= 0:
                current[field] = max(current.get(field, 0), value)
    totals = {
        field: sum(frame.get(field, 0) for frame in by_frame.values())
        for field in (
            "total_calls", "cross_origin_calls", "temporally_correlated_calls",
            "temporally_correlated_cross_origin_calls",
        )
    }
    if totals["temporally_correlated_cross_origin_calls"]:
        flow_proxy = 1.0
        level = "proximidade temporal com sink cross-origin"
    elif totals["temporally_correlated_calls"]:
        flow_proxy = 0.70
        level = "proximidade temporal com sink"
    elif totals["cross_origin_calls"]:
        flow_proxy = 0.35
        level = "sink cross-origin observado, sem proximidade temporal"
    elif totals["total_calls"]:
        flow_proxy = 0.20
        level = "sink observado, sem proximidade temporal"
    else:
        flow_proxy = 0.0
        level = "nenhum sink instrumentado observado"
    return totals, flow_proxy, level


def _dimension_scores(events, site):
    strongest = {}
    origins = set()
    for event in events:
        api = event.get("api")
        if api not in SURFACE_PRIORS:
            continue
        strength = _clamp(event.get("score", 0) / 10.0)
        strongest[api] = max(strongest.get(api, 0.0), strength)
        origins.update(event.get("source_origins") or [])

    if not strongest:
        return 0.0, 0.0, 0.0, 0.0, [], False

    weighted = []
    for api, strength in strongest.items():
        prior = SURFACE_PRIORS[api]
        weighted.append((api, strength, tuple(value * strength for value in prior)))

    # Máximo + ganhos marginais limitados evita somar entropias de superfícies
    # correlacionadas como se fossem independentes (Bacis et al., WWW 2024).
    information_parts = sorted((item[2][0] for item in weighted), reverse=True)
    information = information_parts[0] + 0.15 * sum(information_parts[1:])
    total_strength = sum(item[1] for item in weighted)
    persistence = sum(item[2][1] for item in weighted) / total_strength
    scope = sum(item[2][2] for item in weighted) / total_strength
    availability = sum(item[2][3] for item in weighted) / total_strength
    third_party = any(_is_third_party(origin, site) for origin in origins)
    if third_party:
        scope += 0.05
    return (
        _clamp(information), _clamp(persistence), _clamp(scope),
        _clamp(availability), sorted(strongest), third_party,
    )


def classify_session(events, site="", previous_information=0.0, model=None):
    """Classifica snapshots acumulados de uma visita e retorna dados serializáveis."""

    model = model or ClassificationModel()
    events = list(events)
    family_scores = {}
    for event in events:
        api = event.get("api")
        if api:
            family_scores[api] = max(family_scores.get(api, 0), event.get("score", 0))

    sensing_families = [api for api in family_scores if api in SURFACE_PRIORS and api != "storage"]
    behavior = _clamp(max(family_scores.values(), default=0) / 10.0)
    breadth = _clamp(len(sensing_families) / 4.0)
    sinks, flow_proxy, flow_label = _aggregate_sink(events)
    detection = _clamp(0.55 * behavior + 0.25 * breadth + 0.20 * flow_proxy)

    information, persistence, scope, availability, surfaces, third_party = _dimension_scores(events, site)
    linear = (
        model.beta_0
        + model.beta_information * information
        + model.beta_persistence * persistence
        + model.beta_scope * scope
        + model.beta_availability * availability
    )
    risk = _sigmoid(linear) if detection >= model.detection_threshold else None

    # L4 exige métricas longitudinais observadas. Priors de uma visita nunca
    # satisfazem sozinhos esse requisito, ainda que o índice seja alto.
    if risk is None:
        level = "L0"
    elif risk < model.risk_l1_l2:
        level = "L1"
    elif risk < model.risk_l2_l3:
        level = "L2"
    else:
        level = "L3"

    if detection < model.detection_threshold:
        detection_level = "insuficiente"
    elif detection < 0.70:
        detection_level = "moderada"
    else:
        detection_level = "alta"

    reasons = []
    if behavior >= 0.8:
        reasons.append("padrão comportamental forte em pelo menos uma superfície")
    elif behavior:
        reasons.append("padrão comportamental parcial ou repetido")
    if len(sensing_families) >= 3:
        reasons.append(f"coleta ampla em {len(sensing_families)} famílias de sinais")
    if sinks["temporally_correlated_calls"]:
        reasons.append(flow_label)
    if third_party:
        reasons.append("origem de script de terceiro observada na pilha de execução")
    if "consistency" in family_scores:
        reasons.append("verificações de consistência entre fontes independentes")
    if not reasons:
        reasons.append("evidência observada abaixo do limiar operacional")

    limitations = [
        "informação, persistência e escopo são priors de superfície, não medições populacionais",
        "proximidade com sink não prova fluxo do valor; não há taint tracking",
        "Tsallis q=2 requer valores conjuntos de uma população e não é estimável nesta visita",
    ]
    if model.calibrated:
        limitations.insert(
            0,
            "validade da calibração depende da população, período e protocolo do modelo fornecido",
        )
    else:
        limitations.insert(
            0,
            "índice heurístico não calibrado; não representa probabilidade de reidentificação",
        )

    return {
        "model_version": model.version,
        "calibrated": model.calibrated,
        "model_parameters": asdict(model),
        "detection_score": round(detection * 100, 2),
        "detection_level": detection_level,
        "risk_score": None if risk is None else round(risk * 100, 2),
        "risk_level": level,
        "risk_name": RISK_NAMES[level],
        "information_score": round(information * 100, 2),
        "information_gain": round(max(0.0, information - previous_information) * 100, 2),
        "persistence_score": round(persistence * 100, 2),
        "scope_score": round(scope * 100, 2),
        "availability_score": round(availability * 100, 2),
        "dimension_basis": "surface_prior",
        "entropy_method": "tsallis_q2_not_estimable_single_visit",
        "tsallis_q2": None,
        "flow_evidence": {
            **sinks,
            "strength": round(flow_proxy * 100, 2),
            "interpretation": flow_label,
            "proves_information_flow": False,
        },
        "surfaces": surfaces,
        "source_origin_scope": "third_party_observed" if third_party else "first_party_or_unknown",
        "reasons": reasons,
        "limitations": limitations,
    }
