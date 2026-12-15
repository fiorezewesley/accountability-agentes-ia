// Recompila os contratos (opcional: os artefatos ja compilados vem no repositorio).
// Uso: npm install solc@0.8.38 && node blockchain/contratos/compilar.js [Nome ...]
// Sem argumentos, compila RegistroRastreabilidade e RegistroAccountability.
// evmVersion "london" casa com o genesis (londonBlock: 0) do no Besu.
const fs = require("fs");
const path = require("path");
const solc = require("solc");

const nomes = process.argv.slice(2).length ? process.argv.slice(2) : ["RegistroRastreabilidade", "RegistroAccountability"];
for (const nome of nomes) {
  const arquivo = path.join(__dirname, nome + ".sol");
  const entrada = {
    language: "Solidity",
    sources: { [nome + ".sol"]: { content: fs.readFileSync(arquivo, "utf8") } },
    settings: {
      evmVersion: "london",
      optimizer: { enabled: true, runs: 200 },
      outputSelection: { "*": { "*": ["abi", "evm.bytecode.object", "metadata"] } },
    },
  };
  const saida = JSON.parse(solc.compile(JSON.stringify(entrada)));
  const erros = (saida.errors || []).filter((e) => e.severity === "error");
  if (erros.length) {
    console.error(erros.map((e) => e.formattedMessage).join("\n"));
    process.exit(1);
  }
  const c = saida.contracts[nome + ".sol"][nome];
  const artefato = {
    contrato: nome,
    compilador: "solc " + solc.version(),
    evmVersion: "london",
    abi: c.abi,
    bytecode: "0x" + c.evm.bytecode.object,
  };
  fs.writeFileSync(path.join(__dirname, nome + ".json"), JSON.stringify(artefato, null, 2));
  console.log("ok:", nome, artefato.compilador, "bytecode", c.evm.bytecode.object.length / 2, "bytes");
}
