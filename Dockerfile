FROM python:3.13-slim-trixie AS builder

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --target /app/deps -r requirements.txt

FROM gcr.io/distroless/python3-debian13:nonroot

WORKDIR /app

COPY --from=builder /app/deps /app/deps
COPY app ./app

ENV PYTHONPATH=/app/deps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER nonroot

EXPOSE 8000
ENTRYPOINT ["python3", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
