"""Detecção conservadora de artefatos WebAssembly em respostas HTTP."""

from __future__ import annotations

import hashlib
from urllib.parse import urlsplit


WASM_MAGIC = b"\x00asm"


def inspect_wasm_response(url, content_type, content):
    """Retorna metadados do candidato ou ``None`` quando não há sinal Wasm."""

    content = content or b""
    content_type = str(content_type or "")
    path = urlsplit(str(url or "")).path.lower()
    magic = len(content) >= 4 and content[:4] == WASM_MAGIC
    mime = "application/wasm" in content_type.lower()
    extension = path.endswith(".wasm")
    if not (magic or mime or extension):
        return None
    detection = [
        name for name, found in (("magic", magic), ("mime", mime), ("extension", extension))
        if found
    ]
    return {
        "detection": detection,
        "sha256": hashlib.sha256(content).hexdigest(),
        "size": len(content),
        "content_type": content_type[:256],
        "wasm_version": (
            int.from_bytes(content[4:8], "little")
            if magic and len(content) >= 8 else None
        ),
        "valid_magic": magic,
    }
