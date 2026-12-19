import asyncio
import contextlib
import logging

from .leak import LeakService
from .proxy_protocol import (PPV2_FIXED_LEN, ProxyPolicy, ppv2_block_len,
                             ppv2_source_ip)

log = logging.getLogger("dns")

TCP_IDLE_TIMEOUT = 10
TCP_MAX_CLIENTS = 256
TCP_MAX_WIRE = 65535


class TcpServer:
    """
    Servidor para manejar las conexiones por TCP, de acuerdo a la
    normativa para servidores autoritativos.
    """

    def __init__(self, service: LeakService, policy: ProxyPolicy):
        """
        Inicializa con el LeakService, la política de proxies y los slots para los clientes TCP.
        """

        self.service = service
        self.policy = policy
        self._slots = asyncio.Semaphore(TCP_MAX_CLIENTS)

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """
        Maneja la comunicación con el cliente TCP.
        """

        if self._slots.locked():
            writer.close()
            return
        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if peer else None
        async with self._slots:
            try:
                await self._serve(reader, writer, peer_ip)
            except (asyncio.IncompleteReadError, TimeoutError, ConnectionError):
                pass  # Cierre del cliente, reset o timeout por inactividad
            except Exception:
                log.exception("Error en la conexión TCP")
            finally:
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()

    async def _read_proxy_header(
        self, reader: asyncio.StreamReader
    ) -> tuple[str | None, bytes]:
        """Devuelve tupla de ip_real y bytes ya leídos que pertenecen al cuerpo del mensaje DNS."""
        head = await reader.readexactly(PPV2_FIXED_LEN)
        block_len = ppv2_block_len(head)
        if block_len is None:
            return None, head
        block = await reader.readexactly(block_len)
        return ppv2_source_ip(head, block), b""

    async def _serve(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        peer_ip: str | None,
    ):
        """
        Lee la consulta, evalúa el PP, la pasa al LeakService para procesamiento y devuelve la respuesta de existir.
        """
        real_ip, pending = None, b""
        if self.policy.trusts(peer_ip):
            async with asyncio.timeout(TCP_IDLE_TIMEOUT):
                real_ip, pending = await self._read_proxy_header(reader)
        log.debug(f"tcp peer={peer_ip} pp={real_ip}")

        resolver_ip = real_ip or peer_ip
        while True:
            async with asyncio.timeout(TCP_IDLE_TIMEOUT):
                wire, pending = await _read_frame(reader, pending)
            reply = self.service.handle(wire, resolver_ip)
            if reply is None:
                return
            writer.write(
                reply.message.to_wire(max_size=TCP_MAX_WIRE, prepend_length=True)
            )
            await writer.drain()


async def _read_frame(
    reader: asyncio.StreamReader, pending: bytes
) -> tuple[bytes, bytes]:
    """
    Lee un mensaje DNS con prefijo de longitud de 2 bytes
    (prefijo contiene la longitud del mensaje).
    `pending` son bytes ya leídos del stream (los 16 de la sonda PP, si no
    eran una cabecera PP). Devuelve (mensaje, sobrante).
    """
    if len(pending) < 2:
        pending += await reader.readexactly(2 - len(pending))
    length = int.from_bytes(pending[:2], "big")
    body = pending[2:]
    if len(body) < length:
        body += await reader.readexactly(length - len(body))
    return body[:length], body[length:]
