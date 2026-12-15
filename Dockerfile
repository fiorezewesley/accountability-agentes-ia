# Uma imagem, dois servicos (MCP e A2A). O comando e definido no docker-compose.yml.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY core/ core/
COPY mcp_server/ mcp_server/
COPY a2a_agent/ a2a_agent/
COPY blockchain/contratos/ blockchain/contratos/

# Usuario sem privilegios
RUN useradd --create-home --uid 10001 lab && mkdir -p /app/.chaves && chown -R lab /app
USER lab

EXPOSE 18001 18002
