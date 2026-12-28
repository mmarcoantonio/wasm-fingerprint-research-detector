# Coleta de sinais de rastreamento na Web

Este projeto visita uma lista de sites com um navegador automatizado e registra
sinais que podem estar relacionados a rastreamento. Ele foi criado para
experimentos acadêmicos sobre cookies persistentes, sincronização de cookies,
trackers conhecidos e browser fingerprinting.

> **Uso responsável:** execute a coleta somente em sites e ambientes para os
> quais você tem autorização. O projeto inspeciona tráfego HTTPS por meio do
> mitmproxy.

## O que o projeto faz

Durante cada visita, o programa:

1. abre o site em Chrome, Firefox ou outro navegador compatível;
2. observa as requisições e respostas de rede;
3. procura sinais de cookies persistentes, cookie syncing e trackers;
4. conta padrões de uso de APIs que podem contribuir para um fingerprint;
5. inventaria módulos WebAssembly e correlaciona sua execução com APIs,
   medições temporais e comunicação de rede;
6. grava os resultados em um banco SQLite, um arquivo local chamado
   `stateful.db` por padrão.

O projeto não armazena pixels de canvas, áudio, identificadores de dispositivos
nem os valores retornados pelas APIs instrumentadas. Os resultados são
indicadores para análise, não provas definitivas de que um site rastreia ou
reidentifica uma pessoa.

## Por onde começar

| Se você quer... | Leia... |
| --- | --- |
| instalar o projeto e fazer uma coleta pequena | [Guia de instalação e execução](docs/SETUP.md) |
| entender o que é coletado e onde é salvo | [Fluxo da coleta](docs/FLUXO.md) |
| interpretar os níveis de fingerprinting | [Classificação de fingerprinting](docs/CLASSIFICACAO_FINGERPRINT.md) |
| processar milhares ou milhões de sites | [Execução com Docker](docs/EXECUCAO_DOCKER.md) |

Para uma primeira experiência, prefira Chrome ou Firefox e a lista de teste
incluída no repositório.

## Primeiro teste

Depois de concluir a instalação do seu sistema operacional, ative o ambiente
virtual e execute, na raiz do projeto:

> Os comandos deste README usam o formato de Linux/macOS. No Windows, copie os
> comandos da seção PowerShell do [guia de instalação](docs/SETUP.md#windows-1011).

```bash
python3 src/main.py \
  --navegador=chrome \
  --nivel=normal \
  --sites-file=src/data/top-1m-test.txt \
  --output-db=stateful.db
```

O navegador será aberto automaticamente. Para cada site, o terminal mostrará o
resultado da visita, por exemplo `success`, `timeout` ou `navigation_error`.
Pressione `Ctrl+C` se precisar interromper a execução; os resultados já gravados
permanecem no banco.

### Opções mais usadas

| Opção | Para que serve | Exemplo |
| --- | --- | --- |
| `--navegador` | escolhe o navegador | `chrome` ou `firefox` |
| `--nivel` | separa os resultados em tabelas diferentes | `normal` ou `rigoroso` |
| `--sites-file` | informa a lista de sites | `src/data/top-1m-test.txt` |
| `--output-db` | escolhe o banco de saída | `stateful.db` |
| `--path-perfil` | usa um perfil separado do navegador | `/caminho/para/Default` |
| `--max-sites` | limita a quantidade de sites | `10` |

O nível `normal` ou `rigoroso` não altera sozinho as proteções do navegador; ele
serve para identificar e separar as tabelas do experimento.

## Lista de sites

O arquivo informado em `--sites-file` aceita um domínio por linha:

```text
example.com
example.org
```

Também é possível preservar uma posição ou rank usando uma tabulação entre o
número e o domínio:

```text
1	example.com
2	example.org
```

Não inclua `https://`. Linhas vazias e comentários iniciados por `#` são
ignorados. Sem `--sites-file`, o programa usa `src/data/top-1m-test.txt`.

## Navegadores

| Navegador | Situação atual |
| --- | --- |
| Chrome e Edge | suportados |
| Firefox | suportado |
| Brave | suportado, mas exige `--path-navegador` |
| Opera | experimental; exige `--path-navegador` e `--path-webdriver` |
| Safari | pode abrir no macOS, mas ainda não recebe proxy nem detector de fingerprint |

Para reduzir diferenças entre execuções, use um perfil novo do navegador e
mantenha as mesmas versões, tempos e configurações durante toda a campanha.

## Exportar os resultados

Para abrir os resultados em Excel, LibreOffice ou outro programa de planilhas:

```bash
python3 src/exporta_csv.py --db stateful.db --saida csv
```

A pasta `csv/` terá um `resumo.csv` e um arquivo para cada tipo de resultado
encontrado:

| Resultado | Conteúdo |
| --- | --- |
| `cookies` | possíveis identificadores persistentes |
| `csync` | possíveis casos de compartilhamento de identificadores entre domínios |
| `trackers` | URLs reconhecidas pelas listas EasyPrivacy ou Disconnect |
| `fingerprints` | snapshots de padrões de chamadas de APIs |
| `fingerprint_timeline` | evolução da exposição durante a visita |
| `fingerprint_assessments` | avaliação final de fingerprinting por visita |
| `wasm_modules` | inventário de módulos Wasm observados na rede e no runtime |
| `wasm_events` | compilação, instanciação, memória, timing, imports e sinks associados |
| `wasm_assessments` | avaliação explicável `W0–W4` da participação de Wasm |
| `crawl_status` | sucesso, falhas, tentativas e duração de cada site |

Os CSVs usam UTF-8 com BOM para facilitar a abertura em programas de planilha.

Em campanhas Docker, `scripts/consolidate_run.py` reúne os resultados
comprimidos em um único ZIP na raiz da execução, com um nome semelhante a:

```text
runs/tranco1m/2026-08-24_15-30-45UTC_chrome_normal_top-1m-tranco.zip
```

## Sobre a implementação

O detector de fingerprinting separa confiança de detecção (`D`) de exposição
potencial (`R`). A classificação atual usa regras e pesos ajustáveis, não uma
probabilidade de reidentificação.

O repositório incorpora em `src/adblockparser/` uma versão modificada do
[adblockparser](https://github.com/scrapinghub/adblockparser), compatível com
[google-re2](https://pypi.org/project/google-re2). O projeto original do
`adblockparser` está arquivado.

## Agradecimentos

- A bolachamole pelo código inicial! [bolachamole/testes-tracking](https://github.com/bolachamole/testes-tracking).
