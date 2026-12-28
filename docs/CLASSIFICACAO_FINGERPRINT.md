# Classificação de exposição a browser fingerprinting

Este documento descreve como o projeto transforma chamadas de APIs em uma
avaliação por visita. A primeira seção oferece uma leitura prática; as fórmulas
e decisões metodológicas aparecem depois para permitir auditoria científica.

## Resumo em linguagem simples

O uso de uma API isolada, como ler o tamanho da tela, não basta para afirmar que
houve fingerprinting. O classificador procura combinações e repetições de
comportamentos, como desenhar em um canvas e depois ler o resultado.

Ele responde a duas perguntas diferentes:

| Indicador | Pergunta respondida |
| --- | --- |
| detecção `D` | o comportamento se parece com uma coleta para fingerprinting? |
| risco `R` | se houver evidência suficiente, qual é a exposição potencial das superfícies observadas? |

O resultado final usa classes de `L0` a `L3`. `L0` significa que a evidência
ficou abaixo do limiar; não significa que o site seja comprovadamente livre de
fingerprinting. Da mesma forma, `L3` representa alta exposição heurística, não
prova reidentificação de uma pessoa.

### Leitura rápida das classes

| Classe | Leitura recomendada |
| --- | --- |
| `L0` | não houve evidência suficiente para classificar a visita |
| `L1` | evidência suficiente, com baixa exposição estimada |
| `L2` | exposição estimada moderada |
| `L3` | exposição estimada alta |
| `L4` | reservado para uma futura análise longitudinal |

Para a maioria das análises, comece pela tabela
`_fingerprint_assessments`: ela contém uma linha final por visita, acompanhada
de motivos e limitações. Use `_fingerprint_timeline` para ver como o resultado
evoluiu e `_fingerprints` para inspecionar as evidências mais detalhadas.

WebAssembly possui uma avaliação paralela em `_wasm_assessments`. Wasm não é
somado como uma superfície de entropia: ele registra proveniência e
processamento. `W0_PRESENT` significa somente presença; `W1_MEASUREMENT`
representa medições suspeitas; `W2_FP_ASSOCIATED` e `W3_AGGREGATION` indicam
associação crescente com APIs sensíveis; `W4_EXFILTRATION` acrescenta um sink
temporalmente próximo. Mesmo `W4` permanece evidência heurística, não prova de
que um valor específico foi transmitido.

### Termos usados neste documento

| Termo | Significado simples |
| --- | --- |
| API | recurso oferecido pelo navegador a códigos JavaScript |
| superfície | grupo de informações, como tela, áudio, canvas ou navegador |
| sink | chamada de rede que pode enviar dados para outro destino |
| heurística | regra prática que produz uma estimativa, não uma certeza |
| prior | peso inicial atribuído antes de uma calibração populacional |
| longitudinal | observado repetidamente ao longo do tempo |

## Objetivo e unidade de análise

O classificador não afirma que uma API, isoladamente, comprova fingerprinting. A unidade analisada é uma **visita** (`visit_id`), formada pelos snapshots comportamentais observados em todos os documentos (`document_id`) e frames carregados entre as mensagens internas de início e fim da visita.

Há duas fases independentes:

1. **Detecção `D(t)`**: quão consistente o comportamento é com coleta para fingerprinting;
2. **Risco `R(t)`**: qual é a exposição potencial do conjunto de superfícies, condicionado a `D(t)` ultrapassar o limiar.

Essa separação evita que presença de API e severidade sejam tratadas como sinônimos.

## O que o probe observa

O JavaScript registra somente contagens, métodos, famílias, origens presentes na pilha e tempo relativo. Valores retornados pelas APIs, pixels, áudio, identificadores e corpos de requisições não são coletados.

O probe também observa `fetch`, `XMLHttpRequest`, `sendBeacon` e `WebSocket`. Uma chamada até cinco segundos após um acesso sensível é registrada como **proximidade temporal com sink**. Isso é evidência circunstancial e **não prova fluxo de informação**. Demonstrar `source → transformação → sink` exigiria taint tracking como no EssentialFP.

Snapshots são reenviados quando aparece uma nova superfície, muda o estágio comportamental ou aparece uma nova categoria de sink. Assim, a timeline preserva o crescimento da exposição em vez de congelar o primeiro alerta.

## Detecção operacional

A linha de base calcula três características normalizadas:

- `B`: força do padrão comportamental mais forte (readback após renderização, enumeração ampla, consistência etc.);
- `G`: abrangência, limitada após quatro famílias de sinais;
- `F`: proxy de fluxo, derivado da presença e proximidade temporal de sinks.

Na versão `behavioral-risk-baseline-1.0`:

```text
D = 0,55 B + 0,25 G + 0,20 F
```

`D < 0,50` produz `L0 — sem evidência suficiente`. Esses coeficientes são uma linha de base auditável, não parâmetros aprendidos nem uma probabilidade.

## Dimensões de risco

Após o gate de detecção, o resultado contém:

- `information_score`: potencial discriminativo do conjunto observado;
- `persistence_score`: prior de estabilidade das superfícies;
- `scope_score`: prior de correlação entre contextos, acrescido de evidência de script de terceiro;
- `availability_score`: facilidade de coleta sem permissão/interação.

Todos são marcados com `dimension_basis = surface_prior`. Não são medições empíricas do usuário visitado.

Para não somar superfícies correlacionadas como independentes, a informação usa o maior prior e somente ganhos marginais limitados das demais superfícies:

```text
I_proxy = max(i) + 0,15 × soma(demais i), limitado a [0, 1]
ΔI(t) = I_proxy(t) - I_proxy(t-1)
```

O índice provisório usa a forma logística preparada para receber coeficientes aprendidos:

```text
R = sigmoid(β0 + βI I + βP P + βS S + βA A)
```

As classes operacionais são:

| Classe | Interpretação |
| --- | --- |
| `L0` | sem evidência suficiente (`D` abaixo do gate) |
| `L1` | baixa exposição |
| `L2` | exposição moderada |
| `L3` | alta exposição |
| `L4` | exposição persistente, reservada para pós-processamento longitudinal |

`L4` não é emitida automaticamente em uma visita: priors altos não demonstram estabilidade temporal nem reidentificação entre origens.

## Entropia de Tsallis

O código oferece `tsallis_q2(values)`, que estima:

```text
T2(X) = 1 - Σ p(x)²
```

Na coleta normal, o campo `tsallis_q2` fica nulo e `entropy_method` explica que a métrica não é estimável em uma única visita sem valores populacionais conjuntos. Inventar uma entropia a partir de nomes de APIs produziria precisão aparente e resultado cientificamente inválido.

Para obter `I = T2(X_C)` é necessário um estudo separado, consentido e minimizado, com múltiplos clientes e a distribuição conjunta do conjunto `C`; calcular e somar a entropia de cada API superestima o risco quando há correlações.

## Persistência e calibração

Um experimento de calibração deve:

1. definir uma população, janela temporal e protocolo de consentimento/minimização;
2. repetir coletas por cliente para medir estabilidade sem confundir usuários diferentes;
3. repetir contextos/origens controlados para medir escopo;
4. calcular `T2` sobre distribuições conjuntas, com intervalos de confiança;
5. rotular casos legítimos, antifraude e tracking para avaliar falsos positivos;
6. ajustar `β`, gate e limiares em treino/validação e confirmar em teste independente;
7. versionar dataset, features, navegador e modelo.

Parâmetros calibrados podem ser fornecidos por:

```bash
python3 src/main.py \
  --navegador=firefox \
  --nivel=normal \
  --modelo-fingerprint=config/modelo-calibrado.json
```

O formato está em `config/fingerprint_model.example.json`. Somente marque `calibrated: true` depois da validação empírica.

## Persistência no SQLite

Seis tabelas se complementam:

| Sufixo | Papel |
| --- | --- |
| `_fingerprints` | eventos/snapshots brutos e evidências por família |
| `_fingerprint_timeline` | sequência `D(t)`, `I(t)`, `ΔI(t)`, `R(t)` e classe |
| `_fingerprint_assessments` | estado final conhecido de cada `visit_id` |
| `_wasm_modules` | inventário de artefatos e módulos observados |
| `_wasm_events` | atividade de runtime, timing, imports, memória e correlação |
| `_wasm_assessments` | estado final `W0–W4` de cada `visit_id` |

O resultado final inclui motivos, limitações, base das dimensões, sinal de terceiro, interpretação do sink, versão e indicador de calibração. As três tabelas são exportadas por `exporta_csv.py`.

## Fundamentação

- Saraiva, Oliveira e Feitosa, *Determinando o Risco de Fingerprinting em Páginas Web*, SBSeg 2016: catálogo semântico e classificação histórica de superfícies. [Artigo na SBC](https://sol.sbc.org.br/index.php/sbseg/article/download/19313/19142/).
- Iqbal, Englehardt e Shafiq, *Fingerprinting the Fingerprinters*, IEEE S&P 2021: detecção por características sintáticas e semânticas estáticas/dinâmicas. [Artigo](https://senglehardt.com/papers/sp21_fp_inspector.pdf).
- Sjösten, Hedin e Sabelfeld, *EssentialFP*, EuroS&P Workshops 2021: importância do fluxo de fontes para sinks. [Registro e DOI](https://repositum.tuwien.at/handle/20.500.12708/58472).
- Andriamilanto et al., *A Large-scale Empirical Analysis of Browser Fingerprints Properties for Web Authentication*, ACM TWEB 2022: distintividade, estabilidade, custo e correlações em dados longitudinais. [Preprint](https://arxiv.org/abs/2006.09511).
- Bacis et al., *Assessing Web Fingerprinting Risk*, WWW 2024: risco informacional com dependências entre APIs e distribuição conjunta. [Publicação](https://research.google/pubs/assessing-web-fingerprinting-risk/).
- W3C, *Mitigating Browser Fingerprinting in Web Specifications*, 2025: entropia, detectabilidade, persistência, disponibilidade e escopo. [W3C Note](https://www.w3.org/TR/fingerprinting-guidance/).
- Berke, Bacis e Syed, *An Improved Entropy Measure for Web Browser Fingerprinting Risk*, PoPETs 2026: limitações da entropia normalizada e proposta da entropia de Tsallis. [Publicação](https://research.google/pubs/an-improved-entropy-measure-for-web-browser-fingerprinting-risk/).

## Limitações ainda abertas

- a criação de workers é observada, mas workers e service workers não recebem a instrumentação interna atual;
- binários Wasm dinâmicos acima de 8 MiB não recebem hash no browser; recursos de rede continuam sendo hasheados no proxy;
- wrapping de imports não acompanha o fluxo inverso JavaScript → Wasm nem continua por callbacks assíncronos;
- proximidade temporal pode coincidir com tráfego funcional da página;
- atribuição por stack trace pode perder scripts ofuscados, eval e callbacks nativos;
- igualdade de domínio ainda não usa eTLD+1;
- a linha de base não substitui validação contra ground truth;
- autenticação/antifraude pode usar as mesmas superfícies sem finalidade de tracking.
