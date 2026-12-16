FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TRACE_DB=/app/data/trace.db
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY trace_easm ./trace_easm
COPY intel ./intel
COPY lab ./lab
COPY benchmark ./benchmark
RUN python -m benchmark.run > /dev/null
EXPOSE 8000
# Live scans stay off in the container. Enable them only on a machine you control,
# with a scope file for domains you are authorised to test: -e TRACE_ALLOW_LIVE=1
CMD ["sh", "-c", "uvicorn trace_easm.api:app --host 0.0.0.0 --port ${PORT:-8000}"]
