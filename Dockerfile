FROM alpine:3.23
RUN apk upgrade --no-cache && apk add --no-cache python3 \
    && addgroup -g 10001 appuser \
    && adduser -D -H -u 10001 -G appuser appuser \
    && mkdir -p /app/reports && chown appuser:appuser /app/reports
WORKDIR /app
COPY src ./src
COPY logs ./logs
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=3s CMD ["python3","-c","import http.client; c=http.client.HTTPConnection('127.0.0.1',8501,timeout=2); c.request('GET','/health'); raise SystemExit(c.getresponse().status != 200)"]
CMD ["sh","-c","python3 -m src.analyzer && exec python3 -m src.dashboard --host 0.0.0.0"]
