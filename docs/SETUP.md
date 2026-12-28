# Guia de instalação e execução

Este guia mostra como preparar o computador, executar uma coleta pequena e
exportar o resultado. Se esta é sua primeira vez no projeto, use Chrome ou
Firefox e siga somente a seção correspondente ao seu sistema operacional.

> **Antes de continuar:** use o projeto somente em sites e ambientes para os
> quais você tem autorização. O mitmproxy inspeciona o tráfego HTTPS do
> navegador automatizado.

## Roteiro rápido

1. Instale Python 3.12 ou superior.
2. Crie e ative um ambiente virtual.
3. Instale as dependências de `requirements.txt`.
4. Instale e confie no certificado local do mitmproxy.
5. Execute a lista de teste.
6. Exporte o banco para CSV.

Escolha as instruções do seu sistema:

- [Windows 10/11](#windows-1011)
- [Linux Ubuntu/Debian](#linux-ubuntudebian)
- [macOS](#macos)
- [Windows com WSL 2](#windows-com-wsl-2)

Para campanhas grandes em um servidor, vá diretamente ao
[guia de execução com Docker](EXECUCAO_DOCKER.md).

## Termos usados neste guia

| Termo | Significado simples |
| --- | --- |
| ambiente virtual | pasta isolada que guarda o Python e as bibliotecas deste projeto |
| proxy | programa intermediário que permite observar o tráfego do navegador |
| CA/certificado | certificado local que permite ao navegador confiar no proxy HTTPS |
| WebDriver | componente usado pelo Selenium para controlar o navegador |
| SQLite | banco de dados armazenado em um único arquivo local |

## Requisitos comuns

- Python 3.12 ou superior, com suporte a `venv`;
- acesso à internet durante a instalação e a primeira execução;
- Chrome ou Firefox para o caminho mais simples;
- espaço para o banco e os CSVs gerados;
- permissão para instalar um certificado criado localmente pelo mitmproxy.

O Selenium Manager tenta localizar ou baixar automaticamente um WebDriver
compatível quando necessário. Por isso, a primeira abertura do navegador pode
demorar um pouco mais. Veja a
[documentação do Selenium Manager](https://www.selenium.dev/pt-br/documentation/selenium_manager/).

Todos os comandos devem ser executados na pasta principal do projeto. Python,
mitmproxy, WebDriver e navegador precisam rodar no mesmo sistema operacional.

### Por que instalar um certificado?

Páginas HTTPS são criptografadas. Para observá-las, o mitmproxy cria uma
autoridade certificadora local na primeira execução. Confie somente no
certificado criado no seu próprio computador e nunca compartilhe o arquivo
`mitmproxy-ca.pem`, pois ele também contém a chave privada da autoridade.

## Windows 10/11

### Instalação

1. Instale Python 3.12+ pelo instalador oficial e marque a opção de adicionar Python ao `PATH`.
2. Abra o PowerShell na pasta do projeto e confirme a versão:

```powershell
py --version
```

3. Crie o ambiente e instale dependências:

```powershell
py -m venv .venv
Set-ExecutionPolicy -Scope Process Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

4. Instale Chrome ou Firefox. Edge também é compatível. Brave e Opera exigem
   configuração adicional, descrita nos exemplos abaixo.

Quando o ambiente estiver ativo, o início da linha do PowerShell normalmente
mostrará `(.venv)`. Se abrir um novo terminal, ative o ambiente novamente antes
de executar o projeto.

Para Brave, o executável costuma estar em
`C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`. Opera
também exige um OperaChromiumDriver compatível. Esse suporte é experimental: a
[documentação do Selenium](https://www.selenium.dev/documentation/webdriver/troubleshooting/errors/driver_location/)
considera o OperaDriver oficialmente não suportado pelas funcionalidades
recentes.

### Certificado HTTPS

Com o ambiente ativo, gere a CA uma vez:

```powershell
mitmdump
```

Pare com `Ctrl+C` e instale a CA na loja de certificados do usuário:

```powershell
certutil -user -addstore Root "$env:USERPROFILE\.mitmproxy\mitmproxy-ca-cert.cer"
```

Aceite esse certificado somente se foi gerado localmente por você. Alternativamente, com `mitmdump` em execução e navegador configurado para proxy `127.0.0.1:8080`, abra `http://mitm.it` e siga o instalador. A [documentação do mitmproxy](https://docs.mitmproxy.org/stable/concepts/certificates/) detalha a CA e seus formatos.

### Execução

Chrome:

```powershell
python .\src\main.py --navegador=chrome --nivel=normal
```

Para Edge, use o mesmo comando trocando `chrome` por `edge`.

Brave:

```powershell
python .\src\main.py --navegador=brave --nivel=rigoroso `
  --path-navegador="C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"
```

Opera:

```powershell
python .\src\main.py --navegador=opera --nivel=normal `
  --path-navegador="C:\caminho\para\opera.exe" `
  --path-webdriver="C:\caminho\para\operadriver.exe"
```

## Linux: Ubuntu/Debian

### Instalação

Em Ubuntu 24.04+ `python3` normalmente já é 3.12+. Em versões mais antigas de Ubuntu/Debian, instale Python 3.12+ por um método suportado pela sua distribuição antes de criar o ambiente.

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip ca-certificates libnss3-tools
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Instale Chrome/Chromium ou Firefox. Os nomes variam por distribuição; confirme pelo menos um deles:

```bash
google-chrome --version || chromium --version || chromium-browser --version || firefox --version
```

Para Brave ou Opera, instale o pacote oficial e passe o binário com `--path-navegador`. Opera exige também `--path-webdriver` e deve ser tratado como experimental pela limitação de suporte do Selenium descrita na seção Windows.

### Certificado HTTPS

Gere a CA e pare o proxy:

```bash
mitmdump
```

Instale-a na loja do sistema:

```bash
sudo cp ~/.mitmproxy/mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy-ca-cert.crt
sudo update-ca-certificates
```

Se Chrome/Chromium ainda acusar certificado inválido, importe também na base NSS do perfil:

```bash
mkdir -p ~/.pki/nssdb
certutil -d sql:$HOME/.pki/nssdb -N --empty-password 2>/dev/null || true
certutil -d sql:$HOME/.pki/nssdb -A -t 'C,,' -n mitmproxy -i ~/.mitmproxy/mitmproxy-ca-cert.pem
```

Execute a última linha apenas uma vez para evitar uma entrada duplicada.

### Execução

```bash
source .venv/bin/activate
python3 src/main.py --navegador=chrome --nivel=normal
```

Opcionalmente, use um perfil de experimento separado:

```bash
python3 src/main.py --navegador=chrome --nivel=normal --path-perfil="$HOME/tracking-profile/Default"
```

Em Linux sem interface gráfica, prepare uma sessão gráfica, WSLg ou Xvfb. O código não adiciona `--headless` automaticamente.

Se estiver usando apenas um terminal remoto, o caminho com Docker costuma ser
mais simples porque já inclui uma tela virtual.

## macOS

### Instalação

Instale as ferramentas de linha de comando da Apple, Homebrew e Python:

```bash
xcode-select --install
brew install python
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Instale preferencialmente Chrome ou Firefox. Edge e Brave também podem ser
usados; um caminho comum do Brave é
`/Applications/Brave Browser.app/Contents/MacOS/Brave Browser`. Opera exige
configuração manual e deve ser considerado experimental.

### Certificado HTTPS

Gere a CA:

```bash
mitmdump
```

Pare com `Ctrl+C` e confie nela no chaveiro do sistema:

```bash
sudo security add-trusted-cert -d -p ssl -p basic -k /Library/Keychains/System.keychain ~/.mitmproxy/mitmproxy-ca-cert.pem
```

O comando é indicado pela [documentação oficial do mitmproxy](https://docs.mitmproxy.org/stable/concepts/certificates/).

### Execução

```bash
source .venv/bin/activate
python3 src/main.py --navegador=chrome --nivel=normal
```

Para Brave:

```bash
python3 src/main.py --navegador=brave --nivel=normal --path-navegador="/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
```

### Safari: limitação atual

Safari exige recursos de desenvolvedor e **Allow Remote Automation** para o WebDriver; a Apple documenta isso nas [configurações de desenvolvedor](https://developer.apple.com/documentation/safari-developer-tools/developer-settings). Porém, `browser.py` não define proxy para Safari. Portanto, `--navegador=safari` pode navegar, mas não gera coleta confiável pelo mitmproxy nem detecção de chamadas de fingerprint. Use Firefox ou um navegador Chromium até essa limitação ser resolvida.

## Windows com WSL 2

Há duas opções válidas:

1. **Recomendada:** executar tudo no Windows nativo, usando a seção Windows. É a opção mais simples para Chrome/Edge Windows.
2. **WSL completo:** instalar Python, dependências, navegador Linux e driver Linux dentro da distribuição, usando a seção Linux e WSLg/Outro display gráfico.

Não use Python e mitmproxy do WSL com ChromeDriver e navegador `.exe` do Windows. Mesmo quando `localhost` é encaminhado, driver e navegador dependem do sistema operacional e o proxy pode falhar ou produzir coleta inconsistente.

## Fazer a primeira coleta

Antes de executar, confirme que:

- o ambiente virtual está ativo;
- o navegador escolhido está fechado;
- a porta 8080 não está sendo usada por outro programa;
- o arquivo de sites contém domínios sem `https://`.

O arquivo de entrada aceita um domínio por linha ou `rank<TAB>domínio`.
Comentários iniciados por `#` e linhas vazias são ignorados.

Exemplo genérico:

```bash
python3 src/main.py --navegador=chrome --nivel=normal \
  --sites-file=src/data/top-1m-test.txt \
  --path-perfil=/caminho/para/perfil/Default
```

Na primeira execução, o projeto baixa as listas EasyPrivacy e Disconnect e as
guarda em `.cache/`. Em seguida, abre cada site, observa a página por 5 segundos
após o carregamento e registra o resultado. Uma página pode aguardar até 60
segundos para carregar.

O terminal exibirá uma linha por site. Os estados mais comuns são:

| Estado | Significado |
| --- | --- |
| `success` | a visita terminou normalmente |
| `timeout` | a página excedeu o tempo de carregamento |
| `navigation_error` | o navegador não conseguiu concluir a navegação |
| `browser_error` | ocorreu uma falha no navegador ou no WebDriver |

`Ctrl+C` encerra o programa de forma controlada.

Para coleta em lote no Ubuntu Server, use o fluxo Docker recuperável em
[EXECUCAO_DOCKER.md](EXECUCAO_DOCKER.md).

Nos navegadores Chromium, a mensagem `Detector de chamadas de fingerprint instalado via CDP.` confirma a injeção; no Firefox, a mensagem termina em `via WebDriver BiDi.`. As duas estratégias instalam o probe antes dos scripts da página. Ele observa Canvas/WebGL, DOM e fontes, Web Audio, Navigator/Intl, Screen/Window, armazenamento, WebRTC, WebAssembly e combinações de consistência. Para Wasm são registrados compilação/instanciação, imports/exports, memória e contadores de timing/concorrência; o binário completo não é enviado pelo probe. O detector salva apenas contadores, nomes de métodos, metadados e origens; nunca pixels, buffers de áudio, textos, fontes consultadas, identificadores de dispositivos, data URLs ou valores retornados. Uma CSP muito restritiva pode bloquear os POSTs internos do probe e impedir o registro comportamental.

## Resultados e CSV

O banco `stateful.db` é criado na pasta em que o comando foi executado. Ele
contém tabelas separadas por navegador e nível, como `chrome_normal_cookies`.

| Sufixo da tabela | O que você encontrará |
| --- | --- |
| `_cookies` | possíveis identificadores persistentes |
| `_csync` | possíveis IDs compartilhados entre domínios |
| `_trackers` | URLs reconhecidas pelas listas de trackers |
| `_fingerprints` | padrões de chamadas de APIs por família |
| `_fingerprint_timeline` | evolução da avaliação durante a visita |
| `_fingerprint_assessments` | avaliação final de cada visita |
| `_wasm_modules` | inventário de módulos WebAssembly |
| `_wasm_events` | eventos e resumos comportamentais WebAssembly |
| `_wasm_assessments` | classificação `W0–W4` da participação de Wasm |
| `_crawl_status` | status, tentativas, duração e erros de cada site |

Exporte para planilhas:

```bash
python3 src/exporta_csv.py --db stateful.db --saida csv
```

O comando gera um CSV para cada tabela encontrada, como `chrome_normal_cookies.csv`, `chrome_normal_fingerprints.csv` e `chrome_normal_crawl_status.csv`, além de `resumo.csv`. Os CSVs usam UTF-8 com BOM para abrir adequadamente em Excel. Para exportar somente um prefixo de navegador e nível:

```bash
python3 src/exporta_csv.py --db stateful.db --saida csv-firefox --prefixo firefox_rigoroso
```

As tabelas de evidência podem acumular linhas entre execuções. Entretanto, com
o mesmo `--run-id`, `--shard-id`, rank e site, checkpoints com status `success`
são pulados. Para iniciar um experimento independente, use outro
`--output-db` (recomendado) ou identificadores de execução diferentes; apenas
copiar um banco que já contém checkpoints bem-sucedidos não reinicia a coleta.

## Diagnóstico rápido

| Sintoma | Correção |
| --- | --- |
| `mitmdump` não encontrado | Ative o ambiente virtual correto antes de executar `src/main.py`. |
| Erro TLS em HTTPS | Gere e confie na CA do mitmproxy no mesmo SO/perfil do navegador. |
| Navegador não abre | Verifique navegador, driver, display gráfico e acesso à rede para o Selenium Manager. |
| Porta 8080 ocupada | Encerre o processo que já utiliza a porta. |
| Nenhum fingerprint salvo | Use Firefox ou Chrome/Edge/Brave/Opera, confirme a mensagem do detector e verifique se as chamadas observadas alcançam o score mínimo. |
| Firefox sem fingerprint | Confirme Selenium 4.42+, Firefox/GeckoDriver compatíveis e a mensagem `via WebDriver BiDi`; depois verifique CSP e score mínimo. |
| Safari sem coleta | Esperado: o código ainda não configura proxy para Safari. |
| Resultados repetidos | O banco não é limpo automaticamente; use um banco separado por experimento. |

Para validar especificamente o preload no Firefox sem iniciar uma coleta completa:

```bash
MOZ_HEADLESS=1 .venv/bin/python tests/test_firefox_bidi.py
```

Para validar manualmente o proxy, inicie `mitmdump`, configure o navegador para `localhost:8080` e abra `http://mitm.it`. A [introdução do mitmproxy](https://docs.mitmproxy.org/stable/overview/getting-started/) usa esse mesmo teste.
