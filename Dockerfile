FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY . .

# Exploit entrypoint: pass the script and its args, e.g.
#   docker run --rm -it --network host --cap-add NET_RAW ps5-blu-point \
#     exploit.py --iface eth0 --target-ip 192.168.1.199 --firmware 13.20
ENTRYPOINT ["python3"]
CMD ["exploit.py", "--help"]
