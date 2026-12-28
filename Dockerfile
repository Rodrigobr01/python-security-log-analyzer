FROM python:3.13-slim
WORKDIR /app
RUN useradd --create-home --uid 10001 appuser && mkdir /app/reports && chown appuser:appuser /app/reports
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY logs ./logs
USER appuser
EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=3s CMD ["python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=2).close()"]
CMD ["streamlit","run","src/dashboard.py","--server.address=0.0.0.0","--server.port=8501","--server.headless=true"]
