FROM python:3.12-alpine
RUN apk add --no-cache tzdata
WORKDIR /app
COPY app.py .
EXPOSE 9090
CMD ["python", "-u", "app.py"]
