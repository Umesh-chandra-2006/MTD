FROM python:3.12-slim
RUN pip install --no-cache-dir aiohttp==3.14.5
WORKDIR /srv
COPY src src
COPY app app
COPY traffic traffic
COPY sim sim
COPY deploy deploy
COPY experiments/configs experiments/configs
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001
