"""Travas de rede usadas no clone de repositório por URL."""

from backend.safety import is_blocked_ip


def test_ip_de_metadados_bloqueado():
    assert is_blocked_ip("169.254.169.254")


def test_rede_privada_e_loopback_bloqueados():
    assert is_blocked_ip("127.0.0.1")
    assert is_blocked_ip("10.0.0.1")
    assert is_blocked_ip("192.168.1.1")
    assert is_blocked_ip("::1")
    assert is_blocked_ip("isto não é ip")


def test_ip_publico_liberado():
    assert not is_blocked_ip("8.8.8.8")
