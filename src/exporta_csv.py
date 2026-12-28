"""Exporta os resultados do stateful.db para CSVs prontos para planilhas."""

import argparse
import csv
import os
import re
import sqlite3
import sys


PADRAO_TABELA = re.compile(
    r"^([A-Za-z0-9]+(?:_[A-Za-z0-9]+)*)_"
    r"(fingerprint_assessments|fingerprint_timeline|fingerprints|"
    r"wasm_assessments|wasm_events|wasm_modules|crawl_status|cookies|csync|trackers)$"
)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="stateful.db", help="Caminho do banco SQLite.")
    parser.add_argument("--saida", default="csv", help="Diretório onde os CSVs serão criados.")
    parser.add_argument("--prefixo", help="Exporta somente tabelas de navegador_nivel informado.")
    return parser.parse_args()


def dados_tabela(cursor, tabela):
    identificador = '"' + tabela.replace('"', '""') + '"'
    cursor.execute(f"PRAGMA table_info({identificador})")
    colunas = [linha[1] for linha in cursor.fetchall()]
    cursor.execute(f"SELECT * FROM {identificador}")
    return colunas, cursor.fetchall()


def navegador_nivel(prefixo):
    navegador, separador, nivel = prefixo.rpartition("_")
    return (navegador, nivel) if separador else (prefixo, "")


def exporta_tabela(cursor, tabela, prefixo, tipo, diretorio):
    colunas, linhas = dados_tabela(cursor, tabela)
    navegador, nivel = navegador_nivel(prefixo)
    destino = os.path.join(diretorio, f"{prefixo}_{tipo}.csv")
    with open(destino, "w", newline="", encoding="utf-8-sig") as arquivo:
        escritor = csv.writer(arquivo)
        escritor.writerow(["navegador", "nivel", "tipo_resultado", *colunas])
        for linha in linhas:
            escritor.writerow([navegador, nivel, tipo, *linha])
    return destino, len(linhas)


def main():
    args = parse_args()
    if not os.path.isfile(args.db):
        print(f"Banco não encontrado: {args.db}", file=sys.stderr)
        return 1
    os.makedirs(args.saida, exist_ok=True)
    with sqlite3.connect(args.db) as conexao:
        cursor = conexao.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        tabelas = []
        for (tabela,) in cursor.fetchall():
            encontrado = PADRAO_TABELA.fullmatch(tabela)
            if not encontrado:
                continue
            prefixo, tipo = encontrado.groups()
            if args.prefixo and prefixo != args.prefixo:
                continue
            tabelas.append((tabela, prefixo, tipo))

        if not tabelas:
            print("Nenhuma tabela de resultados encontrada.", file=sys.stderr)
            return 1

        resumo = []
        for tabela, prefixo, tipo in tabelas:
            destino, quantidade = exporta_tabela(cursor, tabela, prefixo, tipo, args.saida)
            resumo.append((prefixo, tipo, quantidade, os.path.basename(destino)))

    with open(os.path.join(args.saida, "resumo.csv"), "w", newline="", encoding="utf-8-sig") as arquivo:
        escritor = csv.writer(arquivo)
        escritor.writerow(["prefixo", "tipo_resultado", "quantidade_linhas", "arquivo"])
        escritor.writerows(resumo)

    print(f"{len(resumo)} CSV(s) criado(s) em: {args.saida}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
