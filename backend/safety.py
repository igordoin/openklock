"""Travas de rede do próprio OpenKlock.

Ao clonar um repositório por URL, o OpenKlock resolve o endereço e recusa destinos
internos (loopback, redes privadas, link-local e, em especial, o IP de metadados de nuvem
169.254.169.254). Sem isso, alguém poderia usar o OpenKlock como pivô de SSRF para a
infraestrutura onde ele roda.

A checagem pode ser desligada por quem sabe o que está fazendo (OPENKLOCK_ALLOW_PRIVATE=1),
por exemplo para clonar de um servidor Git interno, mas o padrão é seguro.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket

# IP de metadados das nuvens (AWS/GCP/Azure). Nunca deve ser alvo.
METADATA_IPS = {"169.254.169.254", "fd00:ec2::254", "100.100.100.200"}


def _allow_private() -> bool:
    return os.getenv("OPENKLOCK_ALLOW_PRIVATE") == "1"


def is_blocked_ip(ip: str) -> bool:
    """Endereço interno ou de metadados, que não pode ser destino de um clone."""
    if ip in METADATA_IPS:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # não parseou, bloqueia por precaução
    return (addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_reserved or addr.is_multicast or addr.is_unspecified)


def resolve_host(host: str) -> list[str]:
    """Resolve um host para seus IPs. Lista vazia se não resolver."""
    host = re.sub(r"^https?://", "", host).split("/")[0].split(":")[0]
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({i[4][0] for i in infos})
    except Exception:
        return []
