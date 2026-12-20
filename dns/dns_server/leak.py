import asyncio
import ipaddress
import logging
import os
import re
import time
from dataclasses import dataclass

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import redis.asyncio as aioredis

log = logging.getLogger("dns")


def get_name_from_env(zone_env: str) -> dns.name.Name:
    """
    Recibe una variable de entorno y la procesa como nombre DNS.
    Cierra el programa si la variable no existe o es inválida.
    """
    zone_text = os.environ.get(zone_env)
    if not zone_text:
        raise SystemExit(f"{zone_env} debe existir.")

    try:
        zone = dns.name.from_text(zone_text)
    except Exception:
        log.exception("Error al generar el nombre.")
        raise SystemExit(f"{zone_env} invalido: {zone_text}")

    if len(zone.labels) < 3:
        raise SystemExit(f"{zone_env} invalido: {zone_text}")
    return zone


ZONE = get_name_from_env("DNS_ZONE")
NS_HOST = get_name_from_env("NS_HOST")
HOSTMASTER_MAIL = get_name_from_env("HOSTMASTER_MAIL")

SOA = dns.rrset.from_text(
    ZONE, 60, "IN", "SOA", f"{NS_HOST} {HOSTMASTER_MAIL} 1 3600 600 86400 5"
)
NS = dns.rrset.from_text(ZONE, 3600, "IN", "NS", str(NS_HOST))

ACTIVE_WINDOW = 60  # segundos

LEAK_KEY_TTL = 60
TEST_ID_RE = re.compile(r"^[a-f0-9]{12}$")  # Formato reducido a 12 hex
OUR_UDP_PAYLOAD = 1232  # Por DNS Flag Day 2020


@dataclass(frozen=True, slots=True)
class Reply:
    """Respuesta lista para que el transporte la serialice."""

    message: dns.message.Message
    udp_limit: int  # máximo que el cliente acepta por UDP


class LeakService:
    """
    Lógica del servicio DNS Leak, agnóstico del transporte.
    Recibe los bytes de la query e IP del resolver resuelta (PP o _peer_ directo),
    devuelve la respuesta y registra el identificador de la prueba.
    """

    def __init__(self, redis: aioredis.Redis):
        """
        Inicializa con la instancia de redis donde guardar las consultas válidas.
        Crea el `set` para almacenar las tareas en curso.
        """
        self.redis = redis
        self._tasks: set[asyncio.Task] = set()

    def handle(self, wire: bytes, resolver_ip: str | None) -> Reply | None:
        """
        Maneja el ciclo de procesamiento de la consulta y devuelve su respuesta.
        """
        try:
            query = dns.message.from_wire(wire)
        except Exception:
            log.debug("Payload no es valido como query", exc_info=True)
            return None

        if not query.question:
            return None

        q = query.question[0]
        ecs = get_ecs(query)
        log.debug(f"question: {q}")

        try:
            response = build_response(query, q.name, q.rdtype, ecs)
        except dns.exception.FormError:
            log.debug("query mal formada", exc_info=True)
            return None

        self._maybe_record(q.name, q.rdtype, ecs, resolver_ip)
        return Reply(response, udp_limit(query))

    def _maybe_record(
        self,
        q_name: dns.name.Name,
        q_type: dns.rdatatype.RdataType,
        ecs: dns.edns.ECSOption | None,
        resolver_ip: str | None,
    ) -> None:
        """
        Pequeño wrap que revisa la consulta y decide si registrarla o no.
        """
        test_id = extract_test_id(q_name)
        if not test_id:
            return
        if not resolver_ip or not is_valid_ip(resolver_ip):
            # Para UDP:
            # Las peticiones que reutilizan una conexión no vuelven a enviar PP.
            # Al descartar no se pierde datos, el 1er paquete de la conexión si posee PP.
            log.debug(f"Se descarta la IP {resolver_ip}. No posee header PP")
            return
        ecs_cidr = ecs_to_cidr(ecs) if ecs else None
        task = asyncio.create_task(self._record(test_id, resolver_ip, q_type, ecs_cidr))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _record(
        self,
        test_id: str,
        resolver_ip: str,
        q_type: dns.rdatatype.RdataType,
        ecs_cidr: str | None,
    ) -> None:
        """
        Registra en Redis el Leak y el ECS de existir.
        """

        key = f"dnsleak:{test_id}"
        try:
            issued = await self.redis.get(f"dnsleak:tok:{test_id}")
            if issued is None or time.time() - int(issued) > ACTIVE_WINDOW:
                log.debug(
                    f"Se descarta {resolver_ip} por no estar registrado o superar la ventana activa"
                )
                return

            log.info(f"{resolver_ip} ({dns.rdatatype.to_text(q_type)})")

            async with self.redis.pipeline(transaction=True) as pipe:
                pipe.sadd(key, resolver_ip).expire(key, LEAK_KEY_TTL)
                if ecs_cidr:
                    pipe.sadd(f"{key}:ecs", f"{resolver_ip}|{ecs_cidr}").expire(
                        f"{key}:ecs", LEAK_KEY_TTL
                    )
                await pipe.execute()
        except Exception:
            log.exception("Error al guardar el leak")


def udp_limit(query: dns.message.Message) -> int:
    """Tamaño máximo de respuesta UDP: 512 sin EDNS; si no, min(anunciado, el nuestro)."""
    if query.edns < 0:
        return 512
    return max(512, min(query.payload, OUR_UDP_PAYLOAD))


def extract_test_id(q_name: dns.name.Name) -> str | None:
    """
    Extrae el identificador (12 caracteres alfanuméricos)
    de test/usuario de las consultas. Devuelve el identificador
    en caso existir.
    """
    if not q_name.is_subdomain(ZONE):
        return None
    rel = q_name.relativize(ZONE)
    if rel == dns.name.empty:
        return None
    test_id = rel.labels[-1].decode("ascii", "ignore").lower()
    return test_id if TEST_ID_RE.match(test_id) else None


def build_response(
    query: dns.message.Message,
    q_name: dns.name.Name,
    q_type: dns.rdatatype.RdataType,
    ecs: dns.edns.ECSOption | None,
) -> dns.message.Message:
    """
    Construye la respuesta para el cliente DNS. Solo envía respuesta
    válida si el subdominio pertenece a la zona.
    """
    response = dns.message.make_response(query, our_payload=OUR_UDP_PAYLOAD)

    if ecs is not None:
        response.use_edns(
            0,
            payload=OUR_UDP_PAYLOAD,
            options=[dns.edns.ECSOption(ecs.address, ecs.srclen, 0)],
        )

    if not q_name.is_subdomain(ZONE):
        response.set_rcode(dns.rcode.REFUSED)
        log.debug(f"Respuesta nula para {q_name}({dns.rdatatype.to_text(q_type)})")
        return response

    response.flags |= dns.flags.AA

    if q_name == ZONE and q_type == dns.rdatatype.SOA:
        response.answer.append(SOA)
    elif q_name == ZONE and q_type == dns.rdatatype.NS:
        response.answer.append(NS)
    else:
        response.authority.append(SOA)  # Respuesta NODATA para todo lo demás

    return response


def get_ecs(query: dns.message.Message) -> dns.edns.ECSOption | None:
    """
    Extrae ECS de existir, caso contrario, devuelve None
    """
    if query.edns < 0:
        return None
    for opt in query.options:
        log.debug(f"OPT: {opt}")
        if opt.otype == dns.edns.OptionType.ECS:
            log.debug(f"OPT ECS: {opt}")
            return opt
    return None


def ecs_to_cidr(opt: dns.edns.ECSOption) -> str | None:
    """
    De ser valido, transforma ECS en una network.
    """
    if opt.srclen == 0:
        return None
    try:
        net = ipaddress.ip_network(f"{opt.address}/{opt.srclen}", strict=False)
    except ValueError:
        return None
    return str(net) if is_valid_ip(str(net.network_address)) else None


def is_valid_ip(ip: str) -> bool:
    """
    Valida si una IP esta bien formada y que sea pública.
    """
    try:
        addr = ipaddress.ip_address(ip.strip())
        log.debug(f"Leyendo: {addr}")
    except ValueError:
        return False

    if not addr.is_global:
        return False

    if (
        addr.is_multicast
        or addr.is_loopback
        or addr.is_unspecified
        or addr.is_link_local
    ):
        return False

    return True
