FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# ping: usato da ping_alive() in exploit.py/vuln_test.py/poc.py
RUN apt-get update \
 && apt-get install -y --no-install-recommends iputils-ping iproute2 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY . .

# Exploit entrypoint: pass the script and its args, e.g.
#   docker run --rm -it --network host --cap-add NET_RAW ps5-blu-point \
#     exploit.py --iface eth0 --target-ip 192.168.1.199 --firmware 13.20
ENTRYPOINT ["python3"]
CMD ["exploit.py", "--help"]
