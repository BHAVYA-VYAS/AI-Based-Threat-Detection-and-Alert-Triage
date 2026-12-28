FROM python:3.12-slim

# Run as a dedicated non-root user with zero backend code or secrets
RUN useradd --create-home --shell /usr/sbin/nologin sensor
WORKDIR /sensor

COPY scripts/sensor_common.py scripts/live_honeypot_sensor.py ./
RUN chown -R sensor:sensor /sensor

USER sensor
EXPOSE 8080

ENTRYPOINT ["python3", "live_honeypot_sensor.py", "--host", "0.0.0.0", "--port", "8080", "--log-file", ""]

