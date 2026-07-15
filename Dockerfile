# CyberSentinel AI
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cybersentinel/ cybersentinel/
COPY main.py .

RUN mkdir -p /app/reports

# Run the full security operations pipeline
CMD ["python", "main.py", "demo"]
