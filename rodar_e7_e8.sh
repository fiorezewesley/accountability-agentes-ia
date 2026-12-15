#!/bin/bash
# Roda E7 (no unico) e E8 (consorcio com 4 e com 7 validadores), um de cada vez, na ordem certa.
# Uso, na raiz do projeto e com o ambiente virtual ativo:
#     bash rodar_e7_e8.sh            # tudo (cerca de 25 a 40 min)
#     bash rodar_e7_e8.sh e7         # so o E7
#     bash rodar_e7_e8.sh n4 n7      # so o E8
# Saida completa em evidencias/_execucao_e7_e8.log
set -euo pipefail
cd "$(dirname "$0")"
export LAB_UID=$(id -u) LAB_GID=$(id -g)
PY="${PYTHON:-python}"
ETAPAS=("${@:-e7 n4 n7}")
ETAPAS=(${ETAPAS[@]})
LOG=evidencias/_execucao_e7_e8.log
mkdir -p evidencias
: > "$LOG"

consorcio_down() {
  LAB_N_VALIDADORES=7 docker compose -f docker-compose.besu-consorcio.yml --profile n7 down >>"$LOG" 2>&1 || true
}

registrar_ambiente() {
  {
    echo "== ambiente $(date '+%F %T %z')"
    LC_ALL=C lscpu | grep -E 'Model name|^CPU\(s\)' || true
    free -h | head -2 || true
    docker --version; docker compose version
    "$PY" --version
  } >>"$LOG" 2>&1
}

registrar_ambiente
for etapa in "${ETAPAS[@]}"; do
  case "$etapa" in
    e7)
      echo "[e7] no unico (QBFT, 1 validador)"
      consorcio_down
      "$PY" executar_lab.py e7 2>&1 | tee -a "$LOG"
      ;;
    n4|n7)
      n="${etapa#n}"
      echo "[e8] consorcio com $n validadores"
      docker compose -f docker-compose.besu.yml down >>"$LOG" 2>&1 || true
      consorcio_down
      mkdir -p "blockchain/besu/consorcio-n$n"
      LAB_N_VALIDADORES="$n" "$PY" executar_lab.py e8 2>&1 | tee -a "$LOG"
      consorcio_down
      ;;
    *) echo "etapa desconhecida: $etapa (use e7, n4 ou n7)"; exit 1 ;;
  esac
done
echo
echo "Pronto. Evidencias em evidencias/: e7_accountability*.json, e7_gas_profundidade*.csv, e8_consorcio_n*.json"
echo "Log completo: $LOG"
