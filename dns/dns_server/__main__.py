import asyncio
import logging
import os
from logging.handlers import RotatingFileHandler

import redis.asyncio as aioredis

from .leak import ZONE, LeakService
from .proxy_protocol import ProxyPolicy
from .tcp import TcpServer
from .udp import UdpProtocol

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
LOG_FILE = os.environ.get("LOG_FILE")
DNS_PORT = int(os.environ.get("DNS_PORT", "53"))
REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")


log = logging.getLogger("dns")


async def main():
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if LOG_FILE:
        handlers[0].setLevel(logging.WARNING)
        handlers.append(
            RotatingFileHandler(LOG_FILE, maxBytes=5 * 1024**2, backupCount=3)
        )

    logging.basicConfig(
        level=LOG_LEVEL,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
    )
    redis = aioredis.from_url(REDIS_URL, decode_responses=True)
    service = LeakService(redis)
    loop = asyncio.get_running_loop()

    policy = ProxyPolicy.from_env()
    udp_transport, _ = await loop.create_datagram_endpoint(
        lambda: UdpProtocol(service, policy), local_addr=("0.0.0.0", DNS_PORT)
    )
    tcp_server = await asyncio.start_server(
        TcpServer(service, policy).handle_client,
        "0.0.0.0",
        DNS_PORT,
        reuse_address=True,
    )

    log.info(f"DNS leak server activo en:{DNS_PORT}/udp+tcp | zona {ZONE}")
    log.info(f"PROXY v2: {policy.describe()}")

    try:
        async with tcp_server:
            await tcp_server.serve_forever()
    finally:
        udp_transport.close()
        await redis.aclose()


if __name__ == "__main__":
    asyncio.run(main())
