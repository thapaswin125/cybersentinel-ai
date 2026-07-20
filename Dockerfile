# CyberSentinel AI
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cybersentinel/ cybersentinel/
COPY dashboard/ dashboard/
COPY main.py .

RUN mkdir -p /app/data /app/reports

ENV CYBERSENTINEL_DB=/app/data/cybersentinel.db

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"

# Serve the API + dashboard
CMD ["uvicorn", "cybersentinel.api:app", "--host", "0.0.0.0", "--port", "8000"]
