import ipaddress
import logging
import os
from dataclasses import dataclass

log = logging.getLogger("dns")

_DEFAULT_TRUSTED = (
    "127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 ::1/128 fc00::/7"
)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


PPV2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"
PPV2_FIXED_LEN = 16


@dataclass(frozen=True, slots=True)
class ProxyPolicy:
    """
    Controla la activación y confianza del ProxyProtocol.
    PROXY_PROTOCOL=OFF -> Nunca procesa PP.
    PROXY_PROTOCOL=ON  -> Procesa solo si el peer esta en TRUSTED_PROXIES.
    """

    enabled: bool
    trusted: tuple[IPNetwork, ...]

    @classmethod
    def from_env(cls) -> ProxyPolicy:
        """
        Genera la política de proxies desde las variables de entorno.
        """

        mode = (os.environ.get("PROXY_PROTOCOL") or "OFF").strip().upper()
        if mode not in ("ON", "OFF"):
            raise SystemExit(f"PROXY_PROTOCOL invalido: {mode} (ON|OFF)")
        if mode == "OFF":
            return cls(False, ())

        nets: list[IPNetwork] = []
        for item in (os.environ.get("TRUSTED_PROXIES") or _DEFAULT_TRUSTED).split(" "):
            item = item.strip()
            if not item:
                continue
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                raise SystemExit(f"TRUSTED_PROXIES invalido: {item}")
        if not nets:
            raise SystemExit(
                "TRUSTED_PROXIES vacío. Usa PROXY_PROTOCOL=OFF o añade los proxies confiables"
            )
        return cls(True, tuple(nets))

    def trusts(self, peer_ip: str | None) -> bool:
        """
        Devuelve si una IP es confiable o no.
        """

        if not self.enabled or not peer_ip:
            return False
        try:
            addr = ipaddress.ip_address(peer_ip)
        except ValueError:
            return False
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return any(addr in net for net in self.trusted)

    def describe(self) -> str:
        """Devuelve una string con la política actual"""
        if not self.enabled:
            return "OFF"
        return "ON, confiando en " + ", ".join(map(str, self.trusted))


def ppv2_block_len(head: bytes) -> int | None:
    """
    Si `head` (los 16 primeros bytes) es una cabecera PROXY v2, devuelve la
    longitud del bloque de direcciones que sigue. Si no, devuelve None.
    """
    if len(head) < PPV2_FIXED_LEN or head[:12] != PPV2_SIGNATURE:
        return None
    if head[12] >> 4 != 0x2:
        return None
    return int.from_bytes(head[14:16], "big")


def ppv2_source_ip(head: bytes, block: bytes) -> str | None:
    """
    Extrae la IP de origen del bloque de direcciones. Devuelve None si el
    comando es LOCAL o la familia no es IPv4/IPv6.
    """
    if head[12] & 0x0F != 0x1:  # solo el comando PROXY trae dirección
        return None
    af = head[13] >> 4
    try:
        if af == 0x1 and len(block) >= 12:
            return str(ipaddress.IPv4Address(block[0:4]))
        if af == 0x2 and len(block) >= 36:
            return str(ipaddress.IPv6Address(block[0:16]))
    except ValueError:
        log.exception("Error en la traducción de la IP a string.")
    return None


def strip_proxy_protocol_v2(data: bytes) -> tuple[str | None, bytes]:
    """
    Para datagramas:
    En caso haber cabecera de PP, se separa el fragmento IP
    del fragmento payload. En caso no encontrarse, se devuelve
    la data tal cual.
    """
    block_len = ppv2_block_len(data[:PPV2_FIXED_LEN])

    if block_len is None or len(data) < PPV2_FIXED_LEN + block_len:
        return None, data
    end = PPV2_FIXED_LEN + block_len

    return ppv2_source_ip(data[:PPV2_FIXED_LEN], data[PPV2_FIXED_LEN:end]), data[end:]
