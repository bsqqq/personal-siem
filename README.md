# SIEM Caseiro: Monitor de IPs com VirusTotal

Script em Node.js que monitora as conexões de rede do seu computador (Windows), consulta cada IP externo no [VirusTotal](https://www.virustotal.com/) e, quando encontra um IP marcado como **suspeito** ou **malicioso**, mostra o **PID** e o **nome do processo** que estabeleceu a conexão.

> Projeto de estudo. Use apenas em máquinas que você administra.

## O que ele faz

- Lê as conexões ativas com `netstat -ano` a cada 5 segundos.
- Ignora IPs locais e privados (`127.0.0.1`, `192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`, IPv6 local etc.).
- Descobre o nome do processo de cada PID com `tasklist`.
- Envia cada IP novo para a API do VirusTotal, respeitando o limite do plano gratuito.
- Guarda os resultados em cache para não gastar cota com IPs já verificados.
- Gera alertas no terminal e um relatório em arquivo, apenas para IPs que atingem o limiar de motores configurado (padrão: 3 ou mais).
- Opcionalmente, encerra o processo responsável pela conexão, **sempre com confirmação sua** (modo `--encerrar`).

## Como funciona

Dois laços rodam ao mesmo tempo, ligados por uma fila:

```mermaid
flowchart LR
    A[netstat -ano<br/>a cada 5s] --> B{IP novo ou<br/>cache vencido?}
    B -- sim --> C[Fila de IPs]
    B -- não --> D{IP ruim com<br/>PID novo?}
    D -- sim --> F
    C --> E[VirusTotal<br/>1 IP a cada 16s]
    E --> G[(cache-vt.json)]
    E --> H{3 ou mais motores<br/>malicioso + suspeito?}
    H -- sim --> F[🚨 Alerta com PID<br/>e nome do processo]
    F --> I[(relatorio.jsonl)]
```

1. **Monitor**: lê o `netstat`, monta o mapa `IP → PIDs`, guarda o nome do processo no momento em que a conexão aparece e coloca os IPs novos na fila (registrando-os em `ips-externos.txt`).
2. **Analisador**: pega um IP da fila, consulta `GET /api/v3/ip_addresses/{ip}`, lê o `last_analysis_stats` e dispara o alerta se a soma de `malicious` + `suspicious` for **3 ou mais** (veja [Limiar de alerta](#limiar-de-alerta)).

## Requisitos

- Windows (usa `netstat -ano` e `tasklist`)
- [Node.js](https://nodejs.org/) 18 ou superior (usa o `fetch` nativo)
- Uma chave de API gratuita do VirusTotal ([crie uma conta](https://www.virustotal.com/gui/join-us) e copie a chave em *API Key*)

Não há dependências para instalar (sem `npm install`).

## Instalação

```bash
git clone https://github.com/bsqqq/personal-siem.git
cd personal-siem
```

Crie um arquivo `package.json` na pasta (necessário porque o script usa `import`):

```json
{ "type": "module" }
```

## Configuração

Defina a chave da API como variável de ambiente.

**CMD:**
```cmd
set VT_API_KEY=sua_chave_aqui
```

**PowerShell:**
```powershell
$env:VT_API_KEY="sua_chave_aqui"
```

> Nunca coloque sua chave diretamente no código nem a envie para o GitHub. Sem a variável `VT_API_KEY`, as consultas falham com `HTTP 401`.

Parâmetros ajustáveis no topo do arquivo `virustotal3.js`:

| Constante           | Padrão     | Descrição                                           |
|---------------------|------------|-----------------------------------------------------|
| `INTERVALO_NETSTAT` | `5000`     | Intervalo (ms) entre leituras das conexões          |
| `INTERVALO_VT`      | `16000`    | Intervalo (ms) entre consultas à API (4 req/min)    |
| `VALIDADE_CACHE`    | 7 dias     | Tempo até um IP ser verificado novamente            |

### Limiar de alerta

O alerta é disparado quando a **soma** de motores que classificaram o IP como malicioso ou suspeito é **3 ou mais**. Essa regra fica na função `ehMau`:

```js
const ehMau = (stats) => stats.malicious + stats.suspicious >= 3;
```

- Para exigir mais evidências (menos falsos positivos), aumente o número. Para ser mais sensível, diminua.
- Para exigir estritamente *mais que* 3 motores, troque `>=` por `>`.
- A mesma função é usada para decidir os alertas do terminal, as linhas do `relatorio.jsonl` e os IPs que já estão no cache.
- O cache guarda as contagens do VirusTotal (e não a decisão), então mudar o limiar vale imediatamente, sem precisar reconsultar a API.

## Uso

Abra o terminal **como administrador** (necessário para enxergar o PID de alguns processos do sistema) e execute:

```bash
node siem.js
```

Para parar, pressione `Ctrl+C`.

Exemplo de saída:

```
Monitorando conexões externas... (Ctrl+C para parar)
Novo IP na fila: 203.0.113.9
[VT] 203.0.113.9 -> malicioso: 5 | suspeito: 2 | inofensivo: 60

🚨 ALERTA: 203.0.113.9 (malicioso: 5, suspeito: 2)
   -> PID 4321 (chrome.exe)
```

### Encerrar processos (opcional)

Por padrão o script **só alerta**. Para ele também oferecer o encerramento do processo responsável pela conexão, rode com a flag `--encerrar`:

```bash
node virustotal3.js --encerrar
```

Quando um alerta é disparado, o terminal pergunta:

```
❓ Encerrar "chrome.exe" (PID 4321), conectado a 203.0.113.9? Verifique antes se não é um falso positivo. [s/N]
```

Só `s` ou `sim` encerram o processo (via `taskkill /PID <pid> /F`). Qualquer outra resposta, ou apenas Enter, mantém o processo rodando.

Salvaguardas:

- **Confirmação obrigatória**: nada é encerrado sem você responder `s`.
- **Confere o PID antes de agir**: o Windows reutiliza PIDs. Se o processo já terminou, ou se o PID agora pertence a outro programa, o script ignora e avisa.
- **Processos críticos são protegidos**: `System`, `Registry`, `smss.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`, `svchost.exe` e `explorer.exe` nunca são oferecidos para encerramento (o próprio script também não). Para esses, investigue manualmente.
- **Exige terminal interativo**: a flag não funciona em execuções sem terminal (por exemplo, agendadas), porque não haveria como pedir a confirmação.
- **Precisa de administrador** para encerrar alguns processos. Sem isso o `taskkill` retorna acesso negado e o script registra a falha.

> Cuidado com falsos positivos: um IP de CDN marcado por 3 motores pode estar ligado a um navegador ou a um aplicativo legítimo. Encerrar o processo errado pode causar perda de dados não salvos. Na dúvida, responda `N` e investigue antes.

## Arquivos gerados

| Arquivo             | Conteúdo                                                        |
|---------------------|-----------------------------------------------------------------|
| `ips-externos.txt`  | Todos os IPs externos vistos, um por linha                      |
| `cache-vt.json`     | Resultado do VirusTotal para cada IP, com data da verificação   |
| `relatorio.jsonl`   | Um registro JSON por alerta (`evento: "alerta"`, só IPs acima do limiar) e, com `--encerrar`, um por decisão (`evento: "encerramento"`, com `acao`: `encerrado`, `recusado`, `protegido`, `ja_encerrado`, `pid_reutilizado` ou `falhou`)|

Sugestão de `.gitignore`:

```
cache-vt.json
ips-externos.txt
relatorio.jsonl
node_modules/
```

## Limitações

- **Polling pode perder conexões muito curtas.** Uma conexão que abre e fecha em menos de 5 segundos pode não aparecer no `netstat`. Para cobertura completa, considere o [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) (Event ID 3).
- **Cota da API gratuita**: 4 requisições por minuto e 500 por dia. O cache reduz o consumo, mas máquinas com muito tráfego podem acumular fila.
- **Falsos positivos**: IPs de CDN (Cloudflare, Google, Azure) às vezes recebem 1 ou 2 marcações. Por isso o limiar padrão é 3 motores; se ainda houver ruído, aumente o valor na função `ehMau`.
- **Alertas repetem após reiniciar**: a lista de alertas já emitidos fica só na memória. Se você reiniciar o script, um IP ruim ainda conectado gera um novo alerta e uma nova linha no `relatorio.jsonl`.
- **Base de dados, não escaneamento em tempo real**: o resultado reflete o que o VirusTotal já catalogou. Um IP malicioso novo pode aparecer como limpo.
- **PID pode ser reutilizado** pelo Windows depois que o processo encerra, por isso o nome do executável também é registrado.

## Ideias futuras

- Ler eventos de rede do Sysmon para não perder conexões rápidas
- Enviar alertas por e-mail ou Telegram
- Suporte a Linux (`ss -tunp`)

## Licença

Defina a licença do projeto (por exemplo, [MIT](https://choosealicense.com/licenses/mit/)).