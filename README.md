# Procedimento de Execução

## 1. Gerar a lista de IPs externos

Execute o script `ips_externos.js` e redirecione a saída para um arquivo chamado `ips.txt`.

```bash
node ips_externos.js > ips.txt
```

## 2. Executar a consulta no VirusTotal

Após gerar o arquivo `ips.txt`, execute o script `virustotal.js`.

```bash
node virustotal.js
```

## Troubleshooting

Caso ocorra o erro abaixo:

```bash
$ stdout is not a tty
```

Execute o script normalmente, sem redirecionar a saída:

```bash
node ips_externos.js
```

Em seguida, copie manualmente a saída exibida no terminal e salve o conteúdo em um arquivo chamado `ips.txt`.
