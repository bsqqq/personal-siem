// const { exec } = require('child_process');
import { exec } from "child_process";

// Executa o comando netstat no sistema operacional
exec(
  "netstat -ano",
  { maxBuffer: 1024 * 1024 * 10 },
  (error, stdout, stderr) => {
    if (error) {
      console.error(`Erro ao executar o comando: ${error.message}`);
      return;
    }
    if (stderr) {
      console.error(`Erro no terminal: ${stderr}`);
      return;
    }

    // Divide a saída em linhas de texto
    const linhas = stdout.split("\n");
    const enderecosExternos = new Set(); // Set evita IPs duplicados

    linhas.forEach((linha) => {
      // Limpa espaços extras no início e fim e divide por múltiplos espaços
      const colunas = linha.trim().split(/\s+/);

      // Uma linha válida do netstat geralmente tem entre 4 e 5 colunas preenchidas
      if (colunas.length >= 4) {
        const proto = colunas[0].toUpperCase();

        // Garante que estamos lendo uma linha de rede (TCP ou UDP)
        if (proto === "TCP" || proto === "UDP") {
          // A coluna do Endereço Externo é a terceira (índice 2)
          let enderecoExterno = colunas[2];

          // Ignora endereços vazios, curingas (*:*) ou locais (*, 0.0.0.0, [::])
          if (
            enderecoExterno &&
            enderecoExterno !== "*:*" &&
            enderecoExterno !== "0.0.0.0:0" &&
            !enderecoExterno.startsWith("[::]")
          ) {
            // Remove a porta do final do endereço (ex: 192.168.1.1:443 -> 192.168.1.1)
            // Funciona para IPv4 (separado por :) e IPv6 (último :)
            const ultimoDoisPontos = enderecoExterno.lastIndexOf(":");
            if (ultimoDoisPontos !== -1) {
              enderecoExterno = enderecoExterno.substring(0, ultimoDoisPontos);
            }

            // Adiciona ao Set se não estiver vazio
            if (enderecoExterno) {
              enderecosExternos.add(enderecoExterno);
            }
          }
        }
      }
    });

    // Exibe o resultado formatado
    // console.log("--- Endereços Externos Encontrados ---");
    enderecosExternos.forEach((ip) => console.log(ip));
  },
);
