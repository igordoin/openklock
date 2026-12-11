"""Catálogo do OpenKlock e busca por padrões."""

import re

from backend.review import catalog, patterns, stack, workspace


def _varrer(pasta):
    co = workspace.Checkout(root=pasta, label="t", kind="example", source="t")
    arquivos, _ = workspace.walk(co)
    stk = stack.detect(arquivos)
    return patterns.scan_project(arquivos, stk, co), stk


def test_catalogo_tem_as_14_categorias_com_textos():
    assert [c.number for c in catalog.CATALOG] == list(range(1, 15))
    for c in catalog.CATALOG:
        assert c.name and c.description and c.impact and c.beginner and c.typical
        assert c.cwe.startswith("CWE-") and c.owasp


def test_toda_regra_compila_e_tem_texto_de_correcao():
    ids = set()
    for rid, (cat, regra) in catalog.ALL_RULES.items():
        assert rid not in ids
        ids.add(rid)
        assert regra.title and regra.detail and regra.fix.startswith("Recomenda-se")
        assert regra.severity in ("critical", "high", "medium", "low", "info")
        if regra.pattern:
            regra.regex()
        for extra in (regra.requires, regra.unless, regra.paths, regra.not_paths):
            if extra:
                re.compile(extra)


def test_exemplo_cobre_as_14_categorias(exemplo):
    ps, stk = _varrer(exemplo)
    assert {h.category for h in ps.hits} == set(range(1, 15))
    assert "Supabase" in stk["baas"] and "Next.js" in stk["frameworks"]
    assert "Cursor" in stk["plataforma"] and "OpenAI" in stk["ia"]


def test_segredo_nunca_aparece_em_claro_no_indicio(exemplo):
    ps, _ = _varrer(exemplo)
    brutos = {v for valores in ps.secrets.values() for v in valores}
    assert brutos, "o exemplo tem segredos fictícios que precisam ser detectados"
    for h in ps.hits:
        for s in brutos:
            assert s not in h.match and s not in h.note and s not in h.detail


def test_lado_do_arquivo(exemplo):
    ps, _ = _varrer(exemplo)
    assert ps.files["src/lib/supabaseAdmin.ts"].side == "cliente"       # "use client"
    assert ps.files["src/app/api/login/route.ts"].side == "servidor"
    assert ps.files["src/app/api/login/route.ts"].route is True
    assert ps.files["supabase/migrations/0001_init.sql"].side == "config"


def _regras(caminho, texto, lado="servidor"):
    return {h.rule_id for h in patterns.scan_text(caminho, texto, lado)}


def test_sql_com_tag_e_parametrizado_nao_e_indicio():
    seguro = "const r = await sql`SELECT * FROM pedidos WHERE id = ${id}`;\n"
    inseguro = "const r = await db.query(`SELECT * FROM pedidos WHERE id = ${id}`);\n"
    assert "inj-sql-template" not in _regras("src/api/a.ts", seguro)
    assert "inj-sql-template" in _regras("src/api/a.ts", inseguro)


def test_valor_de_exemplo_nao_e_segredo():
    assert "seg-atribuicao" not in _regras("src/a.ts", 'const apiKey = "your-api-key-here";\n')
    assert "seg-atribuicao" not in _regras("src/a.ts", 'password: "password_confirmation",\n')
    assert "seg-atribuicao" in _regras("src/a.ts", 'const dbPassword = "Xk9$mP2vLq8#wR5t";\n')


def test_regra_de_cliente_nao_dispara_no_servidor():
    linha = 'const admin = localStorage.getItem("isAdmin") === "true";\n'
    assert "auth-papel-no-front" in _regras("src/components/A.tsx", linha, "cliente")
    assert "auth-papel-no-front" not in _regras("src/api/a.ts", linha, "servidor")


def test_sanitizador_no_arquivo_descarta_o_indicio_de_xss():
    base = '<div dangerouslySetInnerHTML={{ __html: texto }} />\n'
    assert "xss-dangerously" in _regras("src/c/A.tsx", base, "cliente")
    assert "xss-dangerously" not in _regras(
        "src/c/A.tsx", "import DOMPurify from 'dompurify';\n" + base, "cliente")


def test_comentario_nao_gera_indicio_de_codigo():
    assert "inj-eval" not in _regras("src/api/a.ts", "// eval(req.body.codigo)\n")
    assert "inj-eval" in _regras("src/api/a.ts", "eval(req.body.codigo)\n")


def test_env_de_exemplo_nao_vira_achado_de_arquivo_versionado(tmp_path):
    projeto = tmp_path / "projeto"
    projeto.mkdir()
    (projeto / ".env.example").write_text("API_KEY=\nDATABASE_URL=\n")
    (projeto / "package.json").write_text('{"name": "x"}')
    ps, _ = _varrer(projeto)
    assert not [h for h in ps.hits if h.rule_id == "seg-env-versionado"]


def test_jwt_service_role_e_identificado_pelo_conteudo():
    import base64
    import json

    def parte(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    cabeca = parte({"alg": "HS256", "typ": "JWT"})
    servico = f"{cabeca}.{parte({'role': 'service_role'})}.assinaturaficticia"
    anon = f"{cabeca}.{parte({'role': 'anon'})}.assinaturaficticia"
    assert patterns.jwt_role(servico) == "service_role"
    assert patterns.jwt_role(anon) == "anon"
    assert patterns.jwt_role("texto qualquer") is None


def test_tabela_sem_rls_e_politica_permissiva():
    sql = {"supabase/migrations/1.sql": (
        "create table public.clientes (id uuid primary key);\n"
        "create table public.produtos (id int);\n"
        "alter table public.produtos enable row level security;\n"
        "create policy \"leitura\" on public.produtos for select using (true);\n"
        "create policy \"tudo\" on public.produtos for all using (true);\n")}
    hits = patterns.check_sql(sql, {"baas": ["Supabase"]})
    por_regra = {h.rule_id: h for h in hits}
    assert "clientes" in por_regra["baas-tabela-sem-rls"].note
    assert "produtos" not in por_regra["baas-tabela-sem-rls"].note
    permissivas = [h for h in hits if h.rule_id == "baas-politica-permissiva"]
    assert len(permissivas) == 1 and "all" in permissivas[0].note   # o select público passa
    assert patterns.check_sql(sql, {"baas": []}) == []              # sem Supabase não vale


def test_redact_troca_o_segredo_pela_forma_mascarada():
    segredo = "Xk9mP2vLq8wR5tZ1"
    texto = patterns.redact(f"senha = '{segredo}'", [segredo])
    assert segredo not in texto and "****" in texto
