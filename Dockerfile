FROM python:3.11-slim

WORKDIR /app

COPY lan_server.py ember_dungeon_coop.html ./

ENV HOST=0.0.0.0 \
    PORT=8765 \
    PYTHONUNBUFFERED=1

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8765\")}/health', timeout=3)" || exit 1

CMD ["python", "-u", "lan_server.py"]
