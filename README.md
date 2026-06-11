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

- Caso ocorra o erro abaixo:

```bash
$ stdout is not a tty
```

Execute o script normalmente, sem redirecionar a saída:

```bash
node ips_externos.js
```

Em seguida, copie manualmente a saída exibida no terminal e salve o conteúdo em um arquivo chamado `ips.txt`.

- Não se esqueça de conferir o script ```virustotal.js``` na variavel global ```apikey``` e inserir sua própria chave lá.
```javascript
const apikey = "SUA_CHAVE_DE_API_DO_VIRUSTOTAL_AQUI";
```

- Se for colocar outro nome de arquivo que não seja ```ips.txt``` tenha em mente que terá que atualizar esta informação na variável ```arquivo```
```javascript
const arquivo = fs.readFileSync("ips.txt", "utf8");
```
- Caso dê algum erro relacionado a importação/require, crie um ```package.json``` com 
```bash
npm init -y
```
e verifique o ```package.json``` se existe o seguinte par de chave-valor: 

```json 
type: module
```
Se não existir, adicione-o

- Caso queira ver outras informações de analises além de suspeito ou malicioso, dentro da função ```virustotal()``` no arquivo ```virustotal.js```, considere colocar mais uma linha no bloco:
  ```javascript
        .then(
          (res) =>
            console.log(
              `quantos acharam ${url}`,
              "suspeito:",
              res.data.attributes.stats.suspicious,
              "malicioso:",
              res.data.attributes.stats.malicious,
  ---------> "resto:",
              res.data.attributes.stats
              // isso vai retornar todos os status da analise dos outros motores de antivírus.
            ),
        );
  ```
