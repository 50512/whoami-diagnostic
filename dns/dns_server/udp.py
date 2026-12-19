import asyncio
import logging

from .leak import LeakService
from .proxy_protocol import strip_proxy_protocol_v2

log = logging.getLogger("dns")


class UdpProtocol(asyncio.DatagramProtocol):
    """
    Clase para manejar el transporte por UDP.
    """

    def __init__(self, service: LeakService):
        """
        Inicializa con el servicio de Leak.
        """
        self.service = service
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        """
        Recibe el datagrama y lo pasa al LeakService para procesamiento.
        Si hay respuesta, la envía de regreso.
        """

        real_ip, payload = strip_proxy_protocol_v2(data)
        reply = self.service.handle(payload, real_ip or addr[0])
        if reply is None:
            return
        # Trunca si supera el tamaño aceptado por UDP. El resolver reintenta por TCP
        wire = reply.message.to_wire(max_size=reply.udp_limit, prefer_truncation=True)
        self.transport.sendto(wire, addr)
