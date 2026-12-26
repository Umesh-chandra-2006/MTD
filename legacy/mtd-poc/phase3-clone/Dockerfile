FROM python:3.11-slim
WORKDIR /app
RUN pip install aiohttp --no-cache-dir
COPY scorer.py clone.py ./
CMD ["python", "clone.py"]
