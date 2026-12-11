"""Comparação de uma auditoria com a anterior do mesmo projeto."""

from backend import comparison, storage
from backend.models import Finding, Scan, ScanStatus, Severity


def _achado(titulo, arquivo, sev=Severity.HIGH, linha=10, cve=None):
    return Finding(kind="review", title=titulo, severity=sev, file=arquivo, line=linha,
                   url=f"{arquivo}:{linha}", cve=cve)


def _execucao(alvo, criada, achados, diff_base=""):
    s = Scan(target=alvo, mode="review", created_at=criada, diff_base=diff_base,
             status=ScanStatus.DONE, finished_at=criada + 5)
    s.findings = achados
    storage.put(s)
    return s


def test_corrigidas_novas_e_que_continuam(monkeypatch):
    monkeypatch.delenv("OPENKLOCK_DB", raising=False)
    _execucao("proj-comp", 1000, [
        _achado("SQL montado por concatenação", "api/busca.ts"),
        _achado("Chave no código", "lib/ai.ts", Severity.CRITICAL),
        _achado("Dependência lodash", "package-lock.json", cve="CVE-2021-23337"),
    ])
    atual = _execucao("proj-comp", 2000, [
        # mesma falha, outra linha: continua
        _achado("SQL montado por concatenação", "api/busca.ts", linha=42),
        _achado("Upload sem validação", "api/upload.ts"),
    ])
    c = comparison.compare(atual)
    assert c["previous_total"] == 3 and c["kept"] == 1
    assert [x["title"] for x in c["fixed"]] == ["Chave no código", "Dependência lodash"]
    novas = [f.title for f in atual.findings if f.id in c["new"]]
    assert novas == ["Upload sem validação"]


def test_sem_anterior_ou_revisao_parcial_nao_compara(monkeypatch):
    monkeypatch.delenv("OPENKLOCK_DB", raising=False)
    primeira = _execucao("proj-unico", 1000, [_achado("X", "a.ts")])
    assert comparison.compare(primeira) == {}
    # a anterior foi só das mudanças em relação a main: não serve de base
    _execucao("proj-parcial", 1000, [_achado("X", "a.ts")], diff_base="main")
    atual = _execucao("proj-parcial", 2000, [])
    assert comparison.compare(atual) == {}
    # e a atual parcial também não é comparada
    _execucao("proj-parcial2", 1000, [_achado("X", "a.ts")])
    parcial = _execucao("proj-parcial2", 2000, [], diff_base="main")
    assert comparison.compare(parcial) == {}


def test_ocorrencia_corrigida_de_achado_agrupado_nao_vira_nova(monkeypatch):
    monkeypatch.delenv("OPENKLOCK_DB", raising=False)
    antes = _achado("eval", "routes/captcha.ts")
    antes.locations = ["routes/userProfile.ts:65"]
    _execucao("proj-grupo", 1000, [antes])
    atual = _execucao("proj-grupo", 2000, [_achado("eval", "routes/userProfile.ts", linha=65)])
    c = comparison.compare(atual)
    assert c["new"] == [] and c["fixed"] == [] and c["kept"] == 1
