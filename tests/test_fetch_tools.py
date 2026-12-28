"""Script que baixa as ferramentas externas na construção da imagem."""

import importlib.util
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "fetch_tools", Path(__file__).resolve().parent.parent / "scripts" / "fetch_tools.py")
ft = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ft)


def _assets(*nomes):
    return [{"name": n, "browser_download_url": f"https://exemplo.invalid/{n}"} for n in nomes]


def test_escolhe_o_pacote_certo_por_arquitetura():
    assets = _assets("nuclei_3.4.0_checksums.txt", "nuclei_3.4.0_linux_386.zip",
                     "nuclei_3.4.0_linux_amd64.zip", "nuclei_3.4.0_linux_arm64.zip",
                     "nuclei_3.4.0_macOS_arm64.zip", "nuclei_3.4.0_windows_amd64.zip")
    assert ft.escolher(assets, "amd64")["name"] == "nuclei_3.4.0_linux_amd64.zip"
    assert ft.escolher(assets, "arm64")["name"] == "nuclei_3.4.0_linux_arm64.zip"
    gl = _assets("gitleaks_8.21.0_linux_x64.tar.gz", "gitleaks_8.21.0_linux_arm64.tar.gz",
                 "gitleaks_8.21.0_linux_x64.tar.gz.sig", "gitleaks_8.21.0_darwin_x64.tar.gz")
    assert ft.escolher(gl, "amd64")["name"] == "gitleaks_8.21.0_linux_x64.tar.gz"
    assert ft.escolher(_assets("ferramenta_windows_amd64.zip"), "amd64") is None


def test_prefere_pacote_comum_ao_musl():
    assets = _assets("x_linux_amd64_musl.tar.gz", "x_linux_amd64.tar.gz")
    assert ft.escolher(assets, "amd64")["name"] == "x_linux_amd64.tar.gz"


def test_extrai_somente_o_executavel():
    elf = b"\x7fELF" + b"\x00" * 32
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as arq:
        arq.writestr("LICENSE", "x")
        arq.writestr("../../etc/malicioso", "x")
        arq.writestr("nuclei", elf)
    assert ft.extrair(z.getvalue(), "nuclei_linux_amd64.zip", "nuclei") == elf

    t = io.BytesIO()
    with tarfile.open(fileobj=t, mode="w:gz") as arq:
        info = tarfile.TarInfo("pasta/gitleaks")
        info.size = len(elf)
        arq.addfile(info, io.BytesIO(elf))
    assert ft.extrair(t.getvalue(), "gitleaks_linux_x64.tar.gz", "gitleaks") == elf
    assert ft.extrair(elf, "osv-scanner_linux_amd64", "osv-scanner") == elf
    with pytest.raises(RuntimeError):
        ft.extrair(z.getvalue(), "x.zip", "outro")


def test_checksum_diferente_impede_a_instalacao(tmp_path, monkeypatch):
    elf = b"\x7fELF" + b"\x01" * 32
    pacote = io.BytesIO()
    with zipfile.ZipFile(pacote, "w") as arq:
        arq.writestr("subfinder", elf)
    nome = "subfinder_2.6.0_linux_amd64.zip"

    def falso_baixar(url, limite=0):
        if "api.github.com" in url:
            import json
            return json.dumps({"tag_name": "v2.6.0", "assets": [
                {"name": nome, "browser_download_url": "https://x.invalid/" + nome},
                {"name": "subfinder_2.6.0_checksums.txt",
                 "browser_download_url": "https://x.invalid/checksums"}]}).encode()
        if url.endswith("/checksums"):
            return (("0" * 64) + "  " + nome + "\n").encode()
        return pacote.getvalue()
    monkeypatch.setattr(ft, "baixar", falso_baixar)
    with pytest.raises(RuntimeError, match="SHA-256"):
        ft.instalar(ft.TOOLS[0], tmp_path, "amd64")
    assert not (tmp_path / "subfinder").exists()


def test_instala_com_checksum_correto_e_nome_alternativo(tmp_path, monkeypatch):
    import hashlib
    import json
    elf = b"\x7fELF" + b"\x02" * 32
    pacote = io.BytesIO()
    with zipfile.ZipFile(pacote, "w") as arq:
        arq.writestr("httpx", elf)
    nome = "httpx_1.6.0_linux_amd64.zip"
    soma = hashlib.sha256(pacote.getvalue()).hexdigest()

    def falso_baixar(url, limite=0):
        if "api.github.com" in url:
            return json.dumps({"tag_name": "v1.6.0", "assets": [
                {"name": nome, "browser_download_url": "https://x.invalid/" + nome},
                {"name": "httpx_1.6.0_checksums.txt",
                 "browser_download_url": "https://x.invalid/checksums"}]}).encode()
        if url.endswith("/checksums"):
            return f"{soma}  {nome}\n".encode()
        return pacote.getvalue()
    monkeypatch.setattr(ft, "baixar", falso_baixar)
    # ferramenta fictícia instalada com outro nome, para não colidir com um comando existente
    httpx = {"name": "httpx", "repo": "exemplo/httpx", "install_as": "httpx-toolkit",
             "templates": ["httpx_{v}_linux_{a}.zip"]}
    assert "checksum conferido" in ft.instalar(httpx, tmp_path, "amd64")
    instalado = tmp_path / "httpx-toolkit"
    assert instalado.read_bytes() == elf and instalado.stat().st_mode & 0o111


def test_nome_atual_do_opengrep_esta_nos_modelos():
    """A partir da 2.2.0, a release do Opengrep chama o binário de opengrep_linux_<arq>."""
    og = next(t for t in ft.TOOLS if t["name"] == "opengrep")
    nomes = [m.format(v="2.2.0", a="amd64", x="x64", t=og["nomes_arq"]["amd64"])
             for m in og["templates"]]
    assert "opengrep_linux_x86" in nomes
