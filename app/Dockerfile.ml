FROM python:3.12-slim
WORKDIR /app
COPY requirements-ml.txt .
RUN pip install --no-cache-dir -r requirements-ml.txt
COPY . .
CMD ["python", "ml_worker.py"]
