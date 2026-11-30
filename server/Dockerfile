FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py .
USER 1000:1000
EXPOSE 8765
CMD ["python", "-u", "server.py"]
