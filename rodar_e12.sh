#!/bin/bash
# E12: carga (1 a 50 acoes/s) em P, B1 e B2, e atraso entre validadores (RTT 0, 50 e 200 ms) em P.
# Uso, na raiz do projeto e com o ambiente virtual ativo:
#     bash rodar_e12.sh            # cerca de 15 a 20 min
# Na primeira vez, baixa a imagem alpine e instala o iproute2 numa imagem auxiliar (lab-netem), usada so
# para aplicar o tc netem dentro da rede de cada validador. Nao precisa de sudo.
set -euo pipefail
cd "$(dirname "$0")"
export LAB_UID=$(id -u) LAB_GID=$(id -g)
PY="${PYTHON:-python}"
LOG=evidencias/_execucao_e12.log
mkdir -p evidencias blockchain/besu/consorcio-n4
: > "$LOG"
{
  echo "== ambiente $(date '+%F %T %z')"
  LC_ALL=C lscpu | grep -E 'Model name|^CPU\(s\)' || true
  free -h | head -2 || true
} >>"$LOG" 2>&1

echo "[e12] imagem auxiliar do netem"
if ! docker image inspect lab-netem >/dev/null 2>&1; then
  printf 'FROM alpine:3.20\nRUN apk add --no-cache iproute2\n' | docker build -t lab-netem - >>"$LOG" 2>&1
fi
docker run --rm lab-netem tc -V | tee -a "$LOG"

echo "[e12] parando redes anteriores"
docker compose -f docker-compose.besu.yml down >>"$LOG" 2>&1 || true
LAB_N_VALIDADORES=7 docker compose -f docker-compose.besu-consorcio.yml --profile n7 down >>"$LOG" 2>&1 || true

echo "[e12] subindo o consorcio com 4 validadores"
LAB_N_VALIDADORES=4 "$PY" -c "from experimentos import e8_consorcio as e; print(e._subir())" 2>&1 | tee -a "$LOG"

echo "[e12] executando a carga"
LAB_N_VALIDADORES=4 LAB_CONSORCIO=1 LAB_BESU_URL=http://127.0.0.1:18545 \
  "$PY" executar_lab.py e12 2>&1 | tee -a "$LOG"

echo "[e12] parando o consorcio"
LAB_N_VALIDADORES=4 docker compose -f docker-compose.besu-consorcio.yml down >>"$LOG" 2>&1 || true
echo
echo "Pronto. Dados: evidencias/e12_carga.json  Log: $LOG"
