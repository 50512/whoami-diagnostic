import asyncio
import logging

from .leak import LeakService
from .proxy_protocol import ProxyPolicy, strip_proxy_protocol_v2

log = logging.getLogger("dns")


class UdpProtocol(asyncio.DatagramProtocol):
    """
    Clase para manejar el transporte por UDP.
    """

    def __init__(self, service: LeakService, policy: ProxyPolicy):
        """
        Inicializa con el servicio de Leak y la política de proxies.
        """
        self.service = service
        self.policy = policy
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        """
        Recibe el datagrama, evalúa el PP y lo pasa al LeakService para procesamiento.
        Si hay respuesta, la envía de regreso.
        """

        peer_ip = addr[0]
        if self.policy.trusts(peer_ip):
            real_ip, payload = strip_proxy_protocol_v2(data)
        else:
            real_ip, payload = None, data
        log.debug(f"udp peer={peer_ip} pp={real_ip}")

        reply = self.service.handle(payload, real_ip or peer_ip)
        if reply is None:
            return
        # Trunca si supera el tamaño aceptado por UDP. El resolver reintenta por TCP
        wire = reply.message.to_wire(max_size=reply.udp_limit, prefer_truncation=True)
        self.transport.sendto(wire, addr)
