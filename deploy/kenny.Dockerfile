# The kenny dashboard and the daily report, for deploy/docker-compose.yml.
#
# It only needs Flask on top of Python; the servers' logs are read with the docker
# command, through the socket that compose mounts (set [logs] backend = docker).

FROM python:3-slim
RUN pip install --no-cache-dir "flask>=2.0,<4"
WORKDIR /kenny
COPY kenny/*.py ./
ENV RDWEB_CONFIG=/data/config.ini
CMD ["python3", "rdweb.py"]
