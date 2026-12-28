import json
from pathlib import Path

from adblockparser import AdblockRules
import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = PROJECT_ROOT / ".cache"
EASYPRIVACY_FILE = CACHE_DIR / "easyprivacy.txt"
DISCONNECT_FILE = CACHE_DIR / "disconnect-services.json"
EASYPRIVACY_URL = "https://easylist.to/easylist/easyprivacy.txt"
# Fixado em uma revisão concreta para que uma mesma imagem use sempre a mesma
# taxonomia. A atualização da lista deve ser uma mudança explícita no projeto.
DISCONNECT_REVISION = "3a1977ab51e7295afbf72b868988ba8f54c0c117"
DISCONNECT_URL = (
    "https://raw.githubusercontent.com/disconnectme/"
    f"disconnect-tracking-protection/{DISCONNECT_REVISION}/services.json"
)


def split_www(host):
    return host.removeprefix("www.")


def get_easyprivacy_rules():
    CACHE_DIR.mkdir(exist_ok=True)
    try:
        with EASYPRIVACY_FILE.open("r", encoding="utf-8") as easyprivacy:
            print("Lista EasyPrivacy já baixada.")
            easyp = easyprivacy.readlines()
            easyp = [linha.strip() for linha in easyp]
    except OSError:
        response = requests.get(EASYPRIVACY_URL, timeout=30)
        response.raise_for_status()
        EASYPRIVACY_FILE.write_text(response.text, encoding="utf-8")
        print("Lista EasyPrivacy baixada.")
        with EASYPRIVACY_FILE.open("r", encoding="utf-8") as easyprivacy:
            easyp = easyprivacy.readlines()
            easyp = [linha.strip() for linha in easyp]

    regras = {}
    regras["script"] = AdblockRules(easyp, use_re2=True, max_mem=512*1024*1024, supported_options=["script", "domain", "subdocument"], skip_unsupported_rules=False)
    regras["script-third"] = AdblockRules(easyp, use_re2=True, max_mem=512*1024*1024, supported_options=["third-party", "script", "domain", "subdocument"], skip_unsupported_rules=False)
    regras["image"] = AdblockRules(easyp, use_re2=True, max_mem=512*1024*1024, supported_options=["image", "domain", "subdocument"], skip_unsupported_rules=False)
    regras["image-third"] = AdblockRules(easyp, use_re2=True, max_mem=512*1024*1024, supported_options=["third-party", "image", "domain", "subdocument"], skip_unsupported_rules=False)
    regras["third"] = AdblockRules(easyp, use_re2=True, max_mem=512*1024*1024, supported_options=["third-party", "xmlhttprequest", "domain", "subdocument"], skip_unsupported_rules=False)
    regras["domain"] = AdblockRules(easyp, use_re2=True, max_mem=512*1024*1024, supported_options=["xmlhttprequest", "domain", "subdocument"], skip_unsupported_rules=False)
    
    print("Lista EasyPrivacy carregada.")
    return regras

def parse_disconnect_domains(document):
    """Extrai os hosts do formato oficial ``services.json`` da Disconnect."""
    categories = document.get("categories")
    if not isinstance(categories, dict):
        raise ValueError("lista Disconnect sem objeto categories")

    domains = set()
    for entries in categories.values():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, str):
                domains.add(entry.lower().strip("."))
                continue
            if not isinstance(entry, dict):
                continue
            for entity in entry.values():
                if not isinstance(entity, dict):
                    continue
                for host_list in entity.values():
                    if not isinstance(host_list, list):
                        continue
                    for host in host_list:
                        if isinstance(host, str) and "://" not in host:
                            domains.add(host.lower().strip("."))
    return frozenset(domain for domain in domains if domain)


def is_disconnect_domain(host, domains):
    """Testa o host e seus domínios-pai em tempo proporcional aos rótulos."""
    labels = host.lower().strip(".").split(".")
    return any(".".join(labels[index:]) in domains for index in range(len(labels) - 1))


def get_disconnect_domains():
    CACHE_DIR.mkdir(exist_ok=True)
    try:
        with DISCONNECT_FILE.open("r", encoding="utf-8") as disconnect:
            print("Lista Disconnect já baixada.")
            disc = json.load(disconnect)
    except (OSError, json.JSONDecodeError):
        response = requests.get(DISCONNECT_URL, timeout=30)
        response.raise_for_status()
        DISCONNECT_FILE.write_text(response.text, encoding="utf-8")
        print("Lista Disconnect baixada.")
        with DISCONNECT_FILE.open("r", encoding="utf-8") as disconnect:
            disc = json.load(disconnect)

    lista_disc = parse_disconnect_domains(disc)
    print("Lista Disconnect carregada.")
    return lista_disc
