# Como a coleta funciona

Este documento explica o caminho percorrido pelos dados, desde a abertura de um
site até a gravação dos resultados. Comece pelo resumo abaixo; as seções
seguintes servem como referência para quem precisa auditar ou modificar o
código.

## Resumo em linguagem simples

Para cada domínio da lista, o projeto abre uma página em um navegador
automatizado. O tráfego passa pelo mitmproxy, que funciona como um observador
entre o navegador e o site. Esse observador procura padrões de interesse e grava
somente os resultados da análise em um banco SQLite.

```text
lista de sites → navegador → observador de tráfego → banco de resultados
```

O projeto não bloqueia anúncios, não modifica cookies e não salva páginas
inteiras. Ele registra candidatos e evidências que ainda precisam ser
interpretados no contexto do experimento.

### Termos usados neste documento

| Termo | Significado simples |
| --- | --- |
| visita | período entre a abertura e o encerramento de um site |
| proxy/mitmproxy | intermediário que observa requisições e respostas |
| SQLite | banco de dados contido em um arquivo local |
| fingerprint | combinação de características que pode distinguir um navegador |
| snapshot | resumo de evidências observado em um momento da visita |
| checkpoint | registro que permite saber se um site terminou ou precisa ser repetido |
| shard | pequeno grupo de sites processado como uma unidade |

## Visão técnica

O Selenium controla o navegador e encaminha seu tráfego ao `mitmdump`. O
complemento `pega_mensagens.py` observa requisições e respostas HTTP(S),
classifica os sinais e grava os achados em SQLite.

```text
main.py
  ├─ inicia mitmdump -s pega_mensagens.py (porta 8080)
  ├─ inicia Browser/Selenium com proxy 127.0.0.1:8080
  └─ para cada domínio do arquivo recebido em --sites-file
       ├─ cria visit_id e envia controle interno de início
       ├─ abre https://<domínio> e observa pelo tempo configurado
       └─ envia controle de fim e salva checkpoint

pega_mensagens.py no mitmproxy
  ├─ request(): detecta conteúdo potencialmente rastreador
  └─ response(): extrai candidatos a cookies e indícios de CSync
                         │
                         ▼
                 SQLite escolhido em --output-db
                 <navegador>_<nivel>_{cookies,csync,trackers,
                   fingerprints,fingerprint_timeline,
                   fingerprint_assessments,crawl_status}
```

## Inicialização e navegação

`main.py` recebe navegador, nível, arquivo de sites, banco de saída, tempos,
identificadores de execução/shard, perfil, binário e WebDriver. Ele inicia
`mitmdump` com `pega_mensagens.py` e passa navegador, nível, banco e modelo como
opções. O nível não muda a lógica de detecção: só compõe o nome das tabelas. Por
exemplo, Firefox no nível rigoroso usa o prefixo `firefox_rigoroso`.

`browser.py` configura Chrome, Edge, Firefox, Opera e Brave para o proxy local
na porta 8080. Antes de cada URL, `Browser.get()` envia ao proxy um POST de
controle com `visit_id`, site, rank, execução e shard. O proxy intercepta esse
endpoint, responde `204` e associa os eventos posteriores à visita explícita.
Em seguida, o navegador abre `https://<site>`. Ao finalizar, navega para
`about:blank`, aguarda o flush dos eventos e envia o controle de encerramento.

Cada site recebe um checkpoint em `crawl_status`, incluindo rank, `visit_id`,
tentativas, duração, status e erro. Apenas `success` é pulado numa retomada;
timeout e erro de navegação podem ser tentados novamente se o processo do shard
for reiniciado. Ao encerrar, `main.py` informa sites do shard e avaliações de
fingerprint com evidência suficiente.

## Listas usadas para classificar trackers

Na criação de `PegaMensagens`, `utils.py` carrega duas fontes:

- `easyprivacy.txt`: se não existir, baixa EasyPrivacy e salva o cache em `.cache/`. As regras são compiladas pelo `adblockparser` para script, imagem, XMLHttpRequest, terceiros e iframes.
- `disconnect-services.json`: se não existir, baixa `services.json` de uma
  revisão fixa da Disconnect e salva o cache em `.cache/`. O código extrai os
  hosts do formato oficial para um conjunto e também reconhece subdomínios.

Esses dois arquivos são listas auxiliares, não resultados da coleta.

## O que é efetivamente coletado

> **Como interpretar:** “candidato”, “indício” e “possível” são termos
> intencionais. Uma linha no banco mostra que uma regra do coletor foi
> satisfeita; não comprova, sozinha, a finalidade do site.

### 1. Candidatos a cookies persistentes de rastreamento

Em cada resposta, o coletor lê cookies de `Set-Cookie` via `flow.response.cookies`. Também inspeciona respostas que aparentam ser JavaScript (`Content-Type` contendo `script` ou URL terminada em `.js`) e busca atribuições textuais a `document.cookie`.

Um cookie só é gravado quando cumpre todos estes filtros:

1. possui `Max-Age` positivo ou `Expires` futuro em um dos formatos previstos;
2. o valor possui mais de 8 caracteres;
3. o valor inteiro é alfanumérico/`_=-`, ou contém pares simples `chave:valor` ou `chave=valor` aceitos pelas expressões regulares.

Assim, a tabela não contém todos os cookies observados: contém **possíveis identificadores persistentes**. O valor é decodificado por URL antes de ser salvo. Sem `Domain`, salva-se o host da resposta; com `Domain=.exemplo.com`, o ponto inicial é removido. `third_party` recebe 1 se esse domínio for literalmente diferente do site atual recebido por `--sites-file`; caso contrário recebe 0. A comparação não normaliza caminhos nem calcula eTLD+1.

### 2. Possíveis instâncias de cookie syncing (CSync)

Cada valor de cookie que passou pelos filtros também fica em memória como `[nome, valor]`. Em cada resposta, o código examina parâmetros da query string da URL requisitada e do cabeçalho `Referer`. Um valor com mais de 8 caracteres e formato restrito, visto em dois domínios, é candidato a CSync. Para ser gravado, ele também precisa ser igual ao valor de algum cookie já aceito.

O código consulta `python-whois` com cache, timeout e orçamento por shard. Se as
duas organizações (`org`) forem iguais, descarta o candidato; se forem obtidas e
diferentes, grava `owner_relation='different'`; se WHOIS falhar ou o orçamento
terminar, preserva o candidato como `unknown`, sem afirmar que os donos são
diferentes. Isso detecta somente o padrão de um identificador de cookie exposto
em parâmetro de URL ou Referer entre domínios distintos; não confirma
sincronização no servidor. POST, cabeçalhos, corpo JSON, IDs codificados ou
transformados não são cobertos.

### 3. Requisições classificadas como conteúdo de rastreamento

Em `request()`, cada requisição que não seja um endpoint interno é comparada com
o site atual para decidir se é de terceiro. O cabeçalho `Accept` seleciona
regras para script ou imagem; os demais casos usam opções de XMLHttpRequest.
`Sec-Fetch-Dest: iframe` marca a requisição como subdocumento.

Se a URL corresponder à EasyPrivacy, ela é gravada com `lista = 'easyprivacy'`. Se não corresponder e for de terceiro cujo host aparece na Disconnect, é gravada com `lista = 'disconnect'`. O resultado é a URL requisitada e sua fonte de classificação; o corpo do recurso não é armazenado.

### 4. Possíveis fingerprints por chamadas de API

Em Chrome, Edge, Opera e Brave, `browser.py` injeta o `fingerprint_probe.js` antes dos scripts de cada documento com `Page.addScriptToEvaluateOnNewDocument`, via CDP. No Firefox, solicita a conexão WebDriver BiDi e registra a mesma função com `script.addPreloadScript`, por meio de `driver.script.pin()`. O probe envolve métodos, getters, setters e alguns construtores, preserva o retorno original e agrega os acessos nas famílias abaixo:

- `canvas` e `webgl`: desenho, texto, metadados da GPU e leitura do resultado;
- `dom`: geometria, SVG, medição de texto e testes de fontes;
- `audio`: informações do hardware, construção do grafo, renderização offline e leitura de buffers;
- `navigator`: identidade, UA/UA-CH, idiomas/Intl, hardware, dispositivos, rede, permissões e localização;
- `screen`: resolução, profundidade de cor, DPR, viewport, orientação e media queries;
- `storage`: cookies acessados por JavaScript, Web Storage e IndexedDB;
- `network`: padrão WebRTC que pode expor candidatos de rede;
- `consistency`: correlação entre fontes independentes de idioma, resolução e identidade.

O score comportamental por família exige combinações ou repetição de sinais para reduzir falsos positivos. Uma leitura isolada da largura da tela não é enviada, enquanto desenho seguido de readback, teste sistemático de fontes ou renderização de áudio offline seguida de leitura recebe score alto. O probe não coleta valores retornados, pixels, textos, nomes de fontes, buffers de áudio ou identificadores de dispositivos.

O classificador agrega os snapshots por `visit_id`, separa detecção de risco e atualiza uma timeline progressiva. Sinks instrumentados próximos no tempo reforçam a detecção, mas são registrados explicitamente como proxy, nunca como fluxo comprovado. A metodologia, as fórmulas, a calibração e as referências estão em [CLASSIFICACAO_FINGERPRINT.md](CLASSIFICACAO_FINGERPRINT.md).

Os atributos legados `addBehavior`, Web SQL/`openDatabase`, `navigator.cpuClass` e enumeração clássica de plugins não são instrumentados. IndexedDB, `hardwareConcurrency`, UA/UA-CH e `pdfViewerEnabled` cobrem as superfícies atuais correspondentes. Prefixos antigos de Web Audio e `ScriptProcessorNode` também foram excluídos.

O proxy intercepta o endpoint interno `POST /__tracking_fingerprint_event__`, responde `204` e salva o resumo. Safari ainda não tem essa instrumentação nem configuração de proxy.

### 5. WebAssembly associado a fingerprinting

O detector separa três fatos que não são equivalentes: um artefato Wasm foi
baixado, um módulo foi compilado/instanciado e a atividade do módulo foi
associada a fingerprinting. O proxy reconhece candidatos pela assinatura
binária `00 61 73 6d`, pelo MIME `application/wasm` ou pela extensão `.wasm` e
salva SHA-256, tamanho, URL, versão e origem. O binário completo não é salvo.

No documento, o probe envolve `compile`, `compileStreaming`, `instantiate`,
`instantiateStreaming`, os construtores `Module`, `Instance` e `Memory`, além
de `Memory.grow`. Imports JavaScript são envolvidos para identificar a cadeia
causal `Wasm → import JS → API sensível`. Também são agregadas chamadas a
temporizadores, `Atomics`, `SharedArrayBuffer` e a criação de `Worker` e
`SharedWorker`; nenhuma dessas operações isoladamente é classificada como
fingerprinting.

Eventos do runtime são enviados para `POST /__tracking_wasm_event__`. O
classificador Wasm é separado dos priors de superfície e usa os estados:

| Estado | Interpretação |
| --- | --- |
| `W0_PRESENT` | Wasm observado, sem indicação suficiente de fingerprinting |
| `W1_MEASUREMENT` | padrão suspeito de timing, memória ou concorrência |
| `W2_FP_ASSOCIATED` | API sensível causal ou temporalmente associada ao Wasm |
| `W3_AGGREGATION` | várias famílias de sinais associadas |
| `W4_EXFILTRATION` | sink próximo de associação forte ou medição suspeita |

Proximidade temporal continua sendo proxy, não prova de fluxo. O relógio local
do documento e um timestamp epoch comum são preservados para que eventos de
fontes diferentes possam ser correlacionados sem comparar diretamente dois
`performance.now()` de contextos distintos.

## Supercookies: o que o projeto não coleta

Não há implementação de confirmação de supercookies/evercookies. O probe agora observa chamadas a `localStorage`, `sessionStorage`, IndexedDB e `document.cookie`, mas não lê seus valores nem testa restauração de identificadores. Cache API, Service Workers, ETags/cache, HSTS e mecanismos antigos como Flash/LSO continuam fora do escopo.

Portanto, o banco não permite concluir que um supercookie foi encontrado, preservado após limpar cookies ou restaurado por múltiplos armazenamentos. Ele contém candidatos a cookies persistentes, indícios de CSync e URLs classificadas como trackers.

## Onde e como os resultados ficam armazenados

O resultado é salvo no caminho de `--output-db`. Em execução manual o padrão é
`stateful.db`; no modo Docker existe um SQLite exclusivo e persistente por
shard. O proxy cria as tabelas de evidência e `main.py` mantém `crawl_status`.

| Tabela | Colunas gravadas | Origem |
| --- | --- | --- |
| `<prefixo>_cookies` | `domain`, `name`, `value`, `third_party`, `expires` | cookies que passaram pelos filtros |
| `<prefixo>_csync` | `domain_1`, `domain_2`, `name`, `value`, relação e organizações WHOIS | ID de cookie em URL/Referer de domínios distintos |
| `<prefixo>_trackers` | `domain`, `tracker`, `lista` | URL classificada por EasyPrivacy ou Disconnect |
| `<prefixo>_fingerprints` | `site`, URLs, `visit_id`, `document_id`, `api`, evidência, score comportamental, origens, sinks e tempo | snapshots por família de API |
| `<prefixo>_fingerprint_timeline` | `visit_id`, passo, API, `D(t)`, `R(t)`, classe, `I(t)`, `ΔI(t)`, superfícies | evolução da exposição durante a visita |
| `<prefixo>_fingerprint_assessments` | `visit_id`, `D`, `R`, classe, dimensões, fluxo, motivos, limitações, versão | avaliação cumulativa final da visita |
| `<prefixo>_wasm_modules` | módulo, URL, fonte, SHA-256, tamanho, MIME, versão, imports e exports | inventário Wasm de rede e runtime |
| `<prefixo>_wasm_events` | módulo, evento, sequência, dois relógios e evidência agregada | atividade Wasm por visita/documento |
| `<prefixo>_wasm_assessments` | estado `W0–W4`, scores, motivos e limitações | avaliação cumulativa da participação de Wasm |
| `<prefixo>_crawl_status` | execução, shard, rank, site, `visit_id`, status, tentativas, tempos e erro | checkpoint e auditoria de cobertura |

Todas incluem `id INTEGER PRIMARY KEY AUTOINCREMENT`. `<prefixo>` é
`<navegador>_<nivel>`. Cada inserção abre conexão SQLite, insere e executa
`commit`. Avaliações são atualizadas por `visit_id` e checkpoints têm chave
única por execução/shard/rank/site; cookies, CSync, trackers, fingerprints e
timeline podem acumular linhas em uma repetição da visita.

Consulta exemplo:

```bash
sqlite3 stateful.db \
  'SELECT domain, name, value, third_party, expires FROM firefox_normal_cookies;'
```

## Limitações importantes de interpretação

- Primeira/terceira parte é decidida por igualdade literal, sem domínio registrável (eTLD+1). Subdomínios de uma organização podem parecer terceiros.
- Cookies de sessão, IDs curtos, UUIDs com outros caracteres, valores codificados e construções JavaScript dinâmicas podem não ser encontrados. Scripts inline de HTML não entram na busca por `document.cookie`.
- A inferência de dono em CSync depende do WHOIS e do campo `org`, que pode
  faltar, variar, sofrer rate limiting ou falhar. Casos não confirmados são
  explicitamente `unknown`. Só a primeira ocorrência de domínio/valor é usada.
- A classificação de tracker depende das versões cacheadas das listas e de heurísticas de cabeçalho; não prova coleta de dados pessoais.
- Cabeçalhos HTTP são expostos automaticamente ao servidor; o coletor não consegue provar que o servidor os usou para fingerprinting. Browser, OS, dispositivo e localização por IP são atributos derivados, não chamadas JavaScript independentes.
- Os wrappers são heurísticos: uso legítimo de layout, áudio, armazenamento, WebRTC ou Wasm pode produzir evidência. A criação de Workers é contada, mas o código dentro de Workers e Service Workers ainda não recebe o probe.
- Wrapping de imports atribui a direção `Wasm → JavaScript`; o caminho inverso permanece correlação temporal, sem taint tracking.
- Safari é criado sem proxy em `browser.py`; portanto seu tráfego não alcança o `mitmdump` e a coleta não funciona como nos demais navegadores.
- Para HTTPS, o navegador deve confiar na CA do mitmproxy, ou o conteúdo HTTPS não poderá ser observado adequadamente.
