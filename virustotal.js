import fs from "fs";

const arquivo = fs.readFileSync("ips.txt", "utf8");
const apikey =
  "a42fc18a93cc75165732689db9d2cea6be73f1556970b23b0fd1093f55a1b785";

const ips = arquivo
  .split("\n")
  .map((linha) => linha.trim())
  .filter(Boolean);

function virustotal(url) {
  let resposta;
  fetch("https://www.virustotal.com/api/v3/urls", {
    method: "POST",
    headers: {
      accept: "application/json",
      "content-type": "application/x-www-form-urlencoded",
      "x-apikey": apikey,
    },
    body: `url=${encodeURIComponent(url)}`,
  })
    .then((res) => res.json())
    .then((res) => {
      resposta = res;
      fetch(resposta.data.links.self, {
        method: "GET",
        headers: {
          accept: "application/json",
          "content-type": "application/x-www-form-urlencoded",
          "x-apikey": apikey,
        },
      })
        .then((res) => res.json())
        .then((res) =>
          console.log(
            `quantos acharam ${url}`,
            "suspeito:",
            res.data.attributes.stats.suspicious,
            "malicioso:",
            res.data.attributes.stats.malicious,
          ),
        );
    })
    .catch((err) => console.error(`Erro ao analisar ${url}:`, err));
}

const aguardar = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function processarIps() {
  const cache = [];
  let contadorRequisicoes = 0;

  let ipsFiltrados = ips.filter(ip => ip !== "127.0.0.1");
  ipsFiltrados = ipsFiltrados.filter(ip => ip !== "[::1]");

  for (const ip of ipsFiltrados) {
    if (cache.includes(ip)) {
      continue;
    }

    cache.push(ip);
    console.log(`Enviando para análise: ${ip}`);
    virustotal(ip);

    contadorRequisicoes++;
    if (contadorRequisicoes === 4) {
      console.log(
        "Limite de 4 requisições atingido. Aguardando 1 minuto para evitar bloqueio...",
      );
      console.log("-----------------------------------------------------");
      await aguardar(65000);
      contadorRequisicoes = 0;
    }
  }
}

processarIps();
