# Coleta em larga escala em um único servidor

Este guia é destinado a campanhas com milhares ou milhões de sites em um
servidor Linux. Para uma coleta pequena em um computador pessoal, use primeiro
o [guia de instalação e execução](SETUP.md).

Docker empacota o navegador e as dependências em contêineres reproduzíveis. Ele
facilita a retomada após falhas, mas não reduz o tempo necessário para visitar
cada site.

## Antes de começar

Você precisará de:

- Ubuntu Server com Docker Engine e o plugin Docker Compose;
- espaço em disco monitorado durante toda a campanha;
- uma lista de domínios, como `src/data/top-1m-tranco.txt`;
- familiaridade básica com terminal e acesso administrativo ao servidor.

Comece sempre com um piloto. Os exemplos usam quatro processos de coleta em
paralelo, chamados de workers, configuração conservadora para um servidor com
dois Xeon E5649 (12 núcleos físicos, 24 threads) e 96 GB de RAM. Ajuste esse
número somente depois de observar o consumo real de memória, CPU e disco.

### Termos usados neste guia

| Termo | Significado simples |
| --- | --- |
| execução ou run | uma campanha completa, identificada por `RUN_ID` |
| worker | contêiner que retira trabalho da fila e visita os sites |
| shard | pequeno lote de sites que pode ser repetido sem reiniciar a campanha inteira |
| fila | pastas que indicam quais shards aguardam, executam ou terminaram |
| heartbeat | atualização periódica que mostra que um worker continua ativo |
| manifest | arquivo JSON que descreve um shard e seu estado |
| consolidação | união dos bancos dos shards em CSVs e um arquivo ZIP |

## Visão geral

O processo tem três etapas: preparar a fila, executar os workers e consolidar
os resultados.

## Arquitetura implementada

```text
dataset.txt
        │ prepare_run.py (hash, rank e shuffle seed)
        ▼
runs/<RUN_ID>/queue/pending ── renomeação atômica ──┐
                                                    │
                         ┌──────────────────────────┴─────────────────────────┐
                         ▼                                                    ▼
                  worker Docker 1                                      worker Docker 2
                Chromium + mitmproxy                                  Chromium + mitmproxy
                         │                                                    │
                         ▼                                                    ▼
             results/shard-X/stateful.db                         results/shard-Y/stateful.db
                         └──────────────────────────┬─────────────────────────┘
                                                    ▼
                                          consolidate_run.py
                                                    ▼
                                CSVs gzip + summary.json + ZIP
```

Os contêineres não recebem blocos fixos de 10.000 sites. Eles retiram shards
pequenos da fila compartilhada até ela esvaziar. A reivindicação é feita por
uma renomeação segura no disco compartilhado, evitando que dois workers peguem
o mesmo shard. Os estados são `pending`, `running`, `done` e `failed`.

Cada shard tem seu próprio SQLite, portanto não há vários processos disputando
um banco global. O banco permanece o mesmo entre tentativas: checkpoints com
status `success` são pulados ao retomar. Uma parada normal devolve o shard à
fila; depois de uma queda abrupta, um heartbeat vencido por 180 segundos também
o libera. Shard concluído significa que o programa percorreu sua lista; falhas
de navegação continuam visíveis em `crawl_status` e não são confundidas com
falha da infraestrutura.

## 1. Preparar o servidor

Instale [Docker Engine para Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
com o [plugin Compose](https://docs.docker.com/compose/install/linux/) pelo
repositório oficial. Confirme:

```bash
docker version
docker compose version
```

Clone o projeto e entre na raiz. Os scripts de preparação, status e
consolidação usam somente a biblioteca padrão do Python; o ambiente virtual do
host é opcional, mas os exemplos abaixo o usam para manter um interpretador
explícito. Navegador e dependências de coleta ficam na imagem.

```bash
python3 -m venv .venv
source .venv/bin/activate
docker compose build worker
```

O último comando monta a imagem usada pelos workers. Esse processo pode demorar
na primeira vez porque baixa o Chromium e as bibliotecas do projeto.

Instale `requirements.txt` no ambiente do host somente se também for executar a
coleta local, os testes completos ou outras ferramentas que importem `src/`.

A imagem usa Chromium visível dentro de Xvfb, usuário não-root, limites de
recursos, seccomp padrão do Docker e `no-new-privileges`. O Chromium recebe
`--no-sandbox` somente dentro do contêiner porque o sandbox userns/setuid não é
utilizável em todos os hosts Docker; a opção não é aplicada à execução local.

### Perfil Docker preparado

O `compose.yaml` inicia quatro workers por padrão. Cada worker pode usar até
duas CPUs, 3 GB de RAM e 1 GB de memória compartilhada. Os logs do Docker são
rotacionados em três arquivos de 20 MB para evitar crescimento sem limite. Para
um diagnóstico com menos paralelismo, defina `WORKER_COUNT`, por exemplo:

```bash
WORKER_COUNT=2 RUN_ID=diagnostico docker compose up -d
```

O servidor possui dois nós NUMA, mas não é necessário fixar CPUs inicialmente:
cada worker usa pouca memória em relação à capacidade do nó e o escalonador do
Linux pode distribuir os processos. Afinidade manual só deve ser considerada
se as métricas do piloto mostrarem contenção entre os nós.

## 2. Fazer um piloto obrigatório

Antes da coleta de um milhão, processe 10.000 sites. `RUN_ID` é o
nome exclusivo da campanha e também será usado na pasta de resultados. Não
reutilize um ID de outra campanha.

```bash
export RUN_ID=piloto-tranco-10k-20260825
.venv/bin/python scripts/prepare_run.py \
  --sites-file src/data/top-1m-tranco.txt \
  --run-dir "runs/$RUN_ID" \
  --shard-size 250 \
  --limit 10000 \
  --shuffle-seed 20260825
RUN_ID="$RUN_ID" docker compose up -d
```

Esse piloto cria 40 shards e o Compose inicia quatro workers. Use a mesma seed
na campanha completa para manter o embaralhamento reproduzível.

O shuffle com seed fixa reduz o viés de medir somente os sites de maior rank no
início e preserva o rank Tranco original em cada linha. Para comparar
configurações de navegador, reutilize a mesma lista-fonte e a mesma seed, mas
use outro `RUN_ID` e outro diretório.

Monitore durante o piloto:

```bash
docker compose ps
docker compose logs -f --tail=100
docker stats
.venv/bin/python scripts/run_status.py --run-dir "runs/$RUN_ID"
df -h
docker system df
```

O status mostra shards por estado, sites por resultado, bytes atuais dos bancos
e uma projeção simples para o tamanho completo. A projeção é apenas linear;
confira-a ao longo dos 10.000 sites, pois páginas de ranks diferentes podem
produzir volumes distintos.

Ao ler o status da fila:

| Estado | Significado |
| --- | --- |
| `pending` | ainda aguarda um worker |
| `running` | está sendo processado |
| `done` | terminou e pode entrar na consolidação |
| `failed` | esgotou as tentativas e precisa ser investigado |

Critérios práticos antes de subir para a lista completa:

- nenhum worker encerrado por OOM;
- swap próxima de zero e host responsivo;
- fila `failed` vazia ou com causa conhecida;
- proporções de `success`, `navigation_error` e `timeout` plausíveis;
- projeção de dados mais imagem, sistema e margem abaixo do disco disponível;
- resultados de fingerprint revisados manualmente em uma amostra positiva e
  negativa.

## 3. Executar a lista completa

Com o piloto aprovado:

```bash
export RUN_ID=tranco1m-chrome-normal-20260825
.venv/bin/python scripts/prepare_run.py \
  --sites-file src/data/top-1m-tranco.txt \
  --run-dir "runs/$RUN_ID" \
  --shard-size 250 \
  --shuffle-seed 20260825
RUN_ID="$RUN_ID" docker compose up -d
```

Esse comando prepara cerca de 4.000 shards e inicia quatro workers em segundo
plano. Continue acompanhando a campanha com os mesmos comandos de monitoramento
usados no piloto. Não altere o paralelismo durante a campanha definitiva, pois
isso muda as condições temporais da coleta.

O arquivo `run.json` guarda hash SHA-256 da lista, seed, tamanho e quantidade de
shards. Cada manifesto concluído registra versão do Chromium, parâmetros de
tempo, Python, modelo e hashes das listas EasyPrivacy e Disconnect efetivamente
embutidas na imagem. Isso permite auditar se duas campanhas são comparáveis.

O mitmproxy fica silencioso por padrão nas campanhas para impedir que logs de
cada requisição consumam dezenas de gigabytes. Para um diagnóstico pequeno,
use `MITM_VERBOSE=1`, nunca na lista completa.

A confirmação de organizações no CSync usa cache e um orçamento máximo de
WHOIS por shard. Quando o orçamento termina ou o serviço falha, o candidato é
preservado com `owner_relation=unknown`; somente organizações efetivamente
obtidas e diferentes recebem `different`, e organizações iguais são excluídas.
Isso evita tanto bloquear indefinidamente a coleta quanto converter uma falha
WHOIS em evidência falsa de proprietários diferentes. Se necessário, ajuste
`WHOIS_LOOKUP_BUDGET` e `WHOIS_TIMEOUT_SECONDS`, mantendo os mesmos valores em
toda campanha comparativa.

## 4. Parar e retomar

Para uma parada administrativa:

```bash
docker compose stop
```

Esse comando não apaga os resultados. Ele solicita uma parada controlada para
que o trabalho em andamento possa voltar à fila.

O worker envia interrupção ao coletor, fecha navegador/proxy e devolve o shard
à fila sem consumir uma tentativa. Para retomar após manutenção ou reboot:

```bash
RUN_ID="$RUN_ID" docker compose up -d --force-recreate
```

Se houve desligamento forçado, aguarde cerca de três minutos; o próximo worker
recupera manifests órfãos. Nunca execute `prepare_run.py` outra vez sobre o
mesmo diretório: ele recusa sobrescrever `run.json`. A retomada usa a fila e os
checkpoints existentes.

## 5. Consolidar e validar

Quando `pending` e `running` estiverem zerados, confira `failed`. Depois gere
arquivos comprimidos:

```bash
.venv/bin/python scripts/consolidate_run.py --run-dir "runs/$RUN_ID"
```

Não consolide enquanto ainda houver shards em `running`: a saída considera
somente os manifests que já chegaram a `done`.

A saída detalhada fica em `runs/<RUN_ID>/consolidated/`. Somente manifests
`done` entram na consolidação. `summary.json` contém contagens por tipo;
`crawl_status.csv.gz` é a fonte para taxas de sucesso, timeout e erro de
navegação.

O mesmo comando cria, na raiz da execução, um único artefato com todos esses
resultados. Seu nome segue
`AAAA-MM-DD_HH-MM-SSUTC_navegador_nivel_fonte.zip`; a data e o horário UTC vêm
do `created_at` de `run.json`, e a fonte é o nome do arquivo de sites sem a
extensão. A consolidação exige que os shards concluídos tenham exatamente um
prefixo de navegador/nível. Exemplo:

```text
runs/tranco1m-chrome-normal/
├── consolidated/
└── 2026-08-24_15-30-45UTC_chrome_normal_top-1m-tranco.zip
```

Os resultados detalhados não são removidos ao criar o ZIP. Mantenha também os
bancos por shard até conferir hashes, contagens e backups do artefato. Não
apague nem rode `docker system prune` durante uma campanha.

## Capacidade e duração esperadas

Contêineres dão isolamento e recuperação, não aceleram além do hardware. A
estimativa básica é:

```text
tempo ≈ quantidade_de_sites × média_de_segundos_por_site ÷ workers
```

Com quatro workers e média real de 10 segundos, um milhão de sites levaria perto
de 29 dias, sem contar paradas e retries. A média deve vir do piloto, não de uma
suposição. Se o piloto mostrar CPU global folgada e taxas de erro estáveis, seis
workers podem ser avaliados em outro piloto; a campanha definitiva deve manter
o número escolhido.

No servidor de 130 GB, a projeção dos resultados brutos deve ficar
preferencialmente abaixo de 70–80 GB. É necessário reservar espaço para Ubuntu,
imagem Docker, bancos SQLite, CSVs gzip e ZIP durante a consolidação. Interrompa
a coleta antes de o disco ultrapassar 80–85% de uso. Se a projeção exceder essa
margem, monte um disco adicional e aponte `RUNS_DIR` para ele antes de preparar
a campanha.
Não defina uma estimativa fixa de bytes por site: cookies e URLs variam muito.
Use a projeção do `run_status.py` e backup externo dos consolidados.

## Cuidados metodológicos

- Uma campanha longa sofre deriva temporal: scripts, listas e sites mudam entre
  o primeiro e o último shard. Registre início/fim e use shuffle reproduzível.
- Todos os acessos saem de um único IP. Rate limiting, geolocalização, CDNs e
  desafios anti-bot podem afetar a amostra; registre essas limitações.
- Não aumente paralelismo agressivamente: além de OOM, isso muda carga, timing e
  comportamento observado, prejudicando comparações.
- Fixe imagem, seed, lista Tranco, nível, timeout, janela de observação e versão
  do classificador por campanha.
- Faça amostragem manual e, quando possível, repetições independentes. O score
  de fingerprint é evidência comportamental calibrável, não prova direta de
  reidentificação.
- Respeite termos de uso, robots/políticas institucionais, limites de acesso e
  aprovação ética aplicável. Não autentique contas pessoais na coleta.
