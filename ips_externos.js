import { exec } from "child_process";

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

    const linhas = stdout.split("\n");
    const enderecosExternos = new Set(); 

    linhas.forEach((linha) => {
      const colunas = linha.trim().split(/\s+/);
      if (colunas.length >= 4) {
        const proto = colunas[0].toUpperCase();
        if (proto === "TCP" || proto === "UDP") {
          let enderecoExterno = colunas[2];
          if (
            enderecoExterno &&
            enderecoExterno !== "*:*" &&
            enderecoExterno !== "0.0.0.0:0" &&
            !enderecoExterno.startsWith("[::]")
          ) {
            const ultimoDoisPontos = enderecoExterno.lastIndexOf(":");
            if (ultimoDoisPontos !== -1) {
              enderecoExterno = enderecoExterno.substring(0, ultimoDoisPontos);
            }
            if (enderecoExterno) {
              enderecosExternos.add(enderecoExterno);
            }
          }
        }
      }
    });
    enderecosExternos.forEach((ip) => console.log(ip));
  },
);
