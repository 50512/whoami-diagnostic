import ipaddress
import logging

log = logging.getLogger("dns")

PPV2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"
PPV2_FIXED_LEN = 16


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
