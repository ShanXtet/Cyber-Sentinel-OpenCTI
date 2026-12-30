FROM python:3.12-slim

WORKDIR /opt/board
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src/ ./src/

ENV PYTHONUNBUFFERED=1
EXPOSE 9094
CMD ["python", "-u", "src/server.py"]
