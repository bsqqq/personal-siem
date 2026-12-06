import { exec, execFile } from "child_process";
import { promisify } from "util";
import readline from "readline/promises";
import fs from "fs";

const execAsync = promisify(exec);
const execFileAsync = promisify(execFile);
const apikey = process.env.VT_API_KEY || "a42fc18a93cc75165732689db9d2cea6be73f1556970b23b0fd1093f55a1b785";

if (!apikey) {
  console.error("Defina a variável de ambiente VT_API_KEY antes de rodar.");
  process.exit(1);
}

const ARQUIVO_CACHE = "cache-vt.json";
const INTERVALO_NETSTAT = 5000;
const INTERVALO_VT = 16000;
const VALIDADE_CACHE = 7 * 24 * 60 * 60 * 1000;

// Encerramento de processos: desligado por padrão, ative com: node virustotal3.js --encerrar
const encerrarAtivo = process.argv.includes("--encerrar");

// Processos críticos do Windows: o script nunca oferece encerrar estes
const PROTEGIDOS = new Set([
  "system",
  "registry",
  "smss.exe",
  "csrss.exe",
  "wininit.exe",
  "winlogon.exe",
  "services.exe",
  "lsass.exe",
  "svchost.exe",
  "explorer.exe",
]);

const aguardar = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let rl = null;
if (encerrarAtivo) {
  if (!process.stdin.isTTY) {
    console.error("--encerrar precisa de um terminal interativo para pedir confirmação.");
    process.exit(1);
  }
  rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  rl.on("SIGINT", () => process.exit(0)); // sem isso, Ctrl+C não encerra com o readline ativo
}

function extrairIp(endereco) {
  const i = endereco.lastIndexOf(":");
  return endereco.slice(0, i).replace(/^\[|\]$/g, "");
}

function ehIpLocal(ip) {
  return (
    ip === "127.0.0.1" ||
    ip === "::1" ||
    ip === "0.0.0.0" ||
    ip === "::" ||
    ip === "*" ||
    ip.startsWith("10.") ||
    ip.startsWith("192.168.") ||
    ip.startsWith("169.254.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
    /^fe80/i.test(ip) ||
    /^f[cd]/i.test(ip)
  );
}

async function lerConexoes() {
  const { stdout } = await execAsync("netstat -ano", {
    maxBuffer: 1024 * 1024 * 10,
  });

  const mapa = new Map();

  for (const linha of stdout.split("\n")) {
    const col = linha.trim().split(/\s+/);
    if (col[0] !== "TCP" && col[0] !== "UDP") continue;

    const remoto = col[2];
    const pid = col[col.length - 1];

    if (!remoto || remoto === "*:*") continue;
    if (!/^\d+$/.test(pid) || pid === "0") continue;

    const ip = extrairIp(remoto);
    if (ehIpLocal(ip)) continue;

    if (!mapa.has(ip)) mapa.set(ip, new Set());
    mapa.get(ip).add(pid);
  }

  return mapa;
}

async function nomeDoProcesso(pid) {
  try {
    const { stdout } = await execAsync(
      `tasklist /FI "PID eq ${pid}" /FO CSV /NH`,
    );
    const m = stdout.match(/^"([^"]+)"/);
    return m ? m[1] : "desconhecido (processo já encerrado?)";
  } catch {
    return "desconhecido";
  }
}

async function consultarVirusTotal(ip) {
  const res = await fetch(
    `https://www.virustotal.com/api/v3/ip_addresses/${ip}`,
    {
      headers: { "x-apikey": apikey, accept: "application/json" },
    },
  );
  if (!res.ok) throw new Error(`HTTP ${res.status}`);

  const json = await res.json();
  return json.data.attributes.last_analysis_stats;
}

const cache = new Map(
  fs.existsSync(ARQUIVO_CACHE)
    ? Object.entries(JSON.parse(fs.readFileSync(ARQUIVO_CACHE, "utf8")))
    : [],
);
const salvarCache = () =>
  fs.writeFileSync(ARQUIVO_CACHE, JSON.stringify(Object.fromEntries(cache), null, 2));

const registrar = (obj) =>
  fs.appendFileSync(
    "relatorio.jsonl",
    JSON.stringify({ data: new Date().toISOString(), ...obj }) + "\n",
  );

const fila = [];
const pendentes = new Set();
const origem = new Map();
const alertados = new Set();
const filaEncerramento = [];

const ehMau = (stats) => stats.malicious + stats.suspicious >= 3;

function alertar(ip) {
  const { stats } = cache.get(ip);
  for (const [pid, nome] of origem.get(ip) ?? []) {
    const chave = `${ip}|${pid}`;
    if (alertados.has(chave)) continue;
    alertados.add(chave);
    registrar({
      evento: "alerta",
      ip,
      pid,
      processo: nome,
      malicioso: stats.malicious,
      suspeito: stats.suspicious,
    });
    console.log(
      `\n🚨 ALERTA: ${ip} (malicioso: ${stats.malicious}, suspeito: ${stats.suspicious})\n` +
        `   -> PID ${pid} (${nome})\n`,
    );
    if (encerrarAtivo) filaEncerramento.push({ ip, pid, nome });
  }
}

const ehProtegido = (pid, nome) =>
  Number(pid) <= 4 || Number(pid) === process.pid || PROTEGIDOS.has(nome.toLowerCase());

async function tratarEncerramento({ ip, pid, nome }) {
  const base = { evento: "encerramento", ip, pid, processo: nome };

  // Confere se o PID ainda é o mesmo programa (o Windows pode reutilizar PIDs)
  const atual = await nomeDoProcesso(pid);
  if (atual.startsWith("desconhecido")) {
    console.log(`ℹ️  PID ${pid} (${nome}) já não está mais em execução.`);
    registrar({ ...base, acao: "ja_encerrado" });
    return;
  }
  if (atual.toLowerCase() !== nome.toLowerCase()) {
    console.log(`ℹ️  PID ${pid} agora pertence a "${atual}", não a "${nome}". Ignorando.`);
    registrar({ ...base, acao: "pid_reutilizado", processoAtual: atual });
    return;
  }
  if (ehProtegido(pid, atual)) {
    console.log(
      `⚠️  PID ${pid} (${atual}) é um processo crítico do sistema e não será encerrado automaticamente. Investigue manualmente.`,
    );
    registrar({ ...base, acao: "protegido" });
    return;
  }

  const resp = (
    await rl.question(
      `❓ Encerrar "${atual}" (PID ${pid}), conectado a ${ip}? Verifique antes se não é um falso positivo. [s/N] `,
    )
  )
    .trim()
    .toLowerCase();

  if (resp !== "s" && resp !== "sim") {
    console.log("   Mantido em execução.");
    registrar({ ...base, acao: "recusado" });
    return;
  }

  try {
    await execFileAsync("taskkill", ["/PID", pid, "/F"]);
    console.log(`✅ Processo ${atual} (PID ${pid}) encerrado.`);
    registrar({ ...base, acao: "encerrado" });
  } catch (err) {
    console.error(`❌ Não foi possível encerrar o PID ${pid}: ${err.message.trim()}`);
    console.error("   Se for erro de acesso negado, execute o terminal como administrador.");
    registrar({ ...base, acao: "falhou", erro: err.message.trim() });
  }
}

async function processarEncerramentos() {
  while (true) {
    const item = filaEncerramento.shift();
    if (!item) {
      await aguardar(1000);
      continue;
    }
    try {
      await tratarEncerramento(item);
    } catch (err) {
      console.error("Erro ao tratar encerramento:", err.message);
    }
  }
}

async function monitorar() {
  while (true) {
    try {
      const conexoes = await lerConexoes();

      for (const [ip, pids] of conexoes) {
        if (!origem.has(ip)) origem.set(ip, new Map());
        const mapaPids = origem.get(ip);

        let pidNovo = false;
        for (const pid of pids) {
          if (!mapaPids.has(pid)) {
            mapaPids.set(pid, await nomeDoProcesso(pid));
            pidNovo = true;
          }
        }

        const emCache = cache.get(ip);
        const valido = emCache && Date.now() - emCache.verificadoEm < VALIDADE_CACHE;

        if (!valido) {
          if (!pendentes.has(ip)) {
            pendentes.add(ip);
            fila.push(ip);
            fs.appendFileSync("ips-externos.txt", ip + "\n");
            console.log(`Novo IP na fila: ${ip}`);
          }
        } else if (ehMau(emCache.stats) && pidNovo) {
          alertar(ip);
        }
      }
    } catch (err) {
      console.error("Erro no monitor:", err.message);
    }
    await aguardar(INTERVALO_NETSTAT);
  }
}

async function analisar() {
  while (true) {
    const ip = fila.shift();
    if (!ip) {
      await aguardar(1000);
      continue;
    }

    try {
      const stats = await consultarVirusTotal(ip);
      cache.set(ip, { stats, verificadoEm: Date.now() });
      salvarCache();

      console.log(
        `[VT] ${ip} -> malicioso: ${stats.malicious} | suspeito: ${stats.suspicious} | inofensivo: ${stats.harmless}`,
      );
      if (ehMau(stats)) alertar(ip);
    } catch (err) {
      console.error(`Erro ao analisar ${ip}: ${err.message}`);
      if (err.message.includes("429")) await aguardar(60000);
    } finally {
      pendentes.delete(ip);
    }

    await aguardar(INTERVALO_VT);
  }
}

console.log(
  `Monitorando conexões externas... (Ctrl+C para parar)${
    encerrarAtivo ? "\nModo --encerrar ATIVO: será pedida confirmação antes de encerrar qualquer processo." : ""
  }`,
);
monitorar();
analisar();
if (encerrarAtivo) processarEncerramentos();