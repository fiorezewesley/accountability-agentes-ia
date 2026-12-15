#!/bin/bash
# E9 (Q3): proposta (consorcio QBFT com 4 validadores) contra as linhas de base B1 e B2, mesma carga.
# Uso, na raiz do projeto e com o ambiente virtual ativo:
#     bash rodar_e9.sh            # cerca de 15 a 25 min
# Saida completa em evidencias/_execucao_e9.log; dados em evidencias/e9_linhas_de_base.json
set -euo pipefail
cd "$(dirname "$0")"
export LAB_UID=$(id -u) LAB_GID=$(id -g)
PY="${PYTHON:-python}"
LOG=evidencias/_execucao_e9.log
mkdir -p evidencias blockchain/besu/consorcio-n4
: > "$LOG"

{
  echo "== ambiente $(date '+%F %T %z')"
  LC_ALL=C lscpu | grep -E 'Model name|^CPU\(s\)' || true
  free -h | head -2 || true
} >>"$LOG" 2>&1

echo "[e9] parando redes anteriores"
docker compose -f docker-compose.besu.yml down >>"$LOG" 2>&1 || true
LAB_N_VALIDADORES=7 docker compose -f docker-compose.besu-consorcio.yml --profile n7 down >>"$LOG" 2>&1 || true

echo "[e9] subindo o consorcio com 4 validadores"
LAB_N_VALIDADORES=4 "$PY" -c "from experimentos import e8_consorcio as e; print(e._subir())" 2>&1 | tee -a "$LOG"

echo "[e9] executando P, B1 e B2"
LAB_N_VALIDADORES=4 LAB_BESU_URL=http://127.0.0.1:18545 \
LAB_URLS_VALIDADORES=http://127.0.0.1:18545,http://127.0.0.1:18546,http://127.0.0.1:18547,http://127.0.0.1:18548 \
  "$PY" executar_lab.py e9 2>&1 | tee -a "$LOG"

echo "[e9] parando o consorcio"
LAB_N_VALIDADORES=4 docker compose -f docker-compose.besu-consorcio.yml down >>"$LOG" 2>&1 || true
echo
echo "Pronto. Dados: evidencias/e9_linhas_de_base.json  Log: $LOG"
