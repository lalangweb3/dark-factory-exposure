FROM python:3.12-slim
WORKDIR /app
COPY app.py /app/app.py
ENV PORT=8080
ENV DATA_DIR=/data
EXPOSE 8080
CMD ["python", "/app/app.py"]
