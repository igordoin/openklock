"""Provedor de IA falso, no protocolo da API Messages da Anthropic.

Comporta-se como um revisor: confirma a maioria dos indícios, descarta alguns, acrescenta
um achado próprio e devolve textos com travessão, para exercitar a limpeza. Guarda todas
as requisições recebidas, para os testes conferirem o que saiu da máquina.
"""

import json
import re

import httpx

DESCARTAR = {"overfetch", "cfg-erros-ignorados", "dep-script-instalacao"}
T = chr(0x2014)      # travessão, para conferir que o OpenKlock o remove das respostas


class FakeAnthropic:
    def __init__(self, status: int = 200, recusa_x_api_key: bool = False):
        self.requests: list[dict] = []
        self.status = status
        self.recusa_x_api_key = recusa_x_api_key

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handler)

    # ------------------------------------------------------------------ respostas
    def _arquivo(self, user: str) -> str:
        caminho = re.search(r"Caminho: (.+)", user).group(1).strip()
        indicios = re.findall(r"- \[([\w-]+)\] linhas? ([\d, ]+): (.+)", user)
        achados, descartados = [], []
        for regra, linhas, titulo in indicios:
            linha = int(linhas.split(",")[0])
            if regra in DESCARTAR:
                descartados.append({"regra": regra, "linha": linha,
                                    "motivo": "Sem consequência de segurança neste contexto."})
                continue
            achados.append({
                "categoria": 4 if regra.startswith("inj") else 3 if regra.startswith("auth") else 1,
                "nome": titulo[:80], "severidade": "Alto",
                "cvss_vetor": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "cwe": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                "owasp": "A01:2021 - Broken Access Control", "linha": linha, "linha_fim": linha,
                "trecho": "",
                "descricao": f"A leitura de {caminho} confirma o comportamento {T} o dado "
                             "chega ao ponto sensível sem tratamento.",
                "explicacao": "Um atacante poderia enviar uma requisição direta ao trecho.",
                "impacto": "Um atacante poderia obter dados de outros usuários.",
                "recomendacoes": ["Recomenda-se validar a entrada no servidor."],
                "prioridade": "Alta", "tempo_estimado": "2 a 4 horas",
                "nota_iniciante": "O servidor confere tudo que chega do navegador.",
                "regra": regra})
        if caminho.endswith("login/route.ts"):
            achados.append({
                "categoria": 3, "nome": "Token de sessão emitido sem prazo de expiração",
                "severidade": "Médio", "cvss_vetor": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "cwe": "CWE-613: Insufficient Session Expiration",
                "owasp": "A07:2021 - Identification and Authentication Failures",
                "linha": 999, "linha_fim": 999,
                "trecho": "const token = jwt.sign({ id: usuario.id, papel: usuario.papel }, "
                          "process.env.JWT_SECRET!);",
                "descricao": "O token é assinado sem a opção de expiração.",
                "explicacao": "Um token obtido por terceiros permanece válido.",
                "impacto": "Um token vazado poderia ser reutilizado sem limite de tempo.",
                "recomendacoes": ["Recomenda-se definir expiresIn na emissão do token."],
                "prioridade": "Média", "tempo_estimado": "1 hora",
                "nota_iniciante": "Sessões precisam expirar.", "regra": ""})
            achados.append({     # achado sem evidência localizável: precisa ser descartado
                "categoria": 4, "nome": "Achado inventado", "severidade": "Crítico",
                "linha": 5000, "trecho": "isto não existe no arquivo",
                "descricao": "Texto sem correspondência no código."})
        return json.dumps({"achados": achados, "descartados": descartados}, ensure_ascii=False)

    def _handler(self, request: httpx.Request) -> httpx.Response:
        registro = {"method": request.method, "path": request.url.path,
                    "headers": dict(request.headers), "body": None}
        if request.content:
            registro["body"] = json.loads(request.content)
        self.requests.append(registro)
        if self.status != 200:
            return httpx.Response(self.status, json={"error": {
                "type": "authentication_error", "message": "invalid x-api-key"}})
        if self.recusa_x_api_key and "x-api-key" in request.headers:
            return httpx.Response(401, json={"error": {"message": "use bearer"}})
        if request.method == "GET":
            return httpx.Response(200, json={"data": [
                {"id": "claude-haiku-5-5", "display_name": "Claude Haiku 5.5", "line": "haiku",
                 "lifecycle": "active"},
                {"id": "claude-sonnet-5-5", "display_name": "Claude Sonnet 5.5",
                 "line": "sonnet", "lifecycle": "active"},
                {"id": "claude-antigo", "display_name": "Antigo", "line": "sonnet",
                 "lifecycle": "retired"}]})
        body = registro["body"] or {}
        system = body.get("system")
        system = system[0]["text"] if isinstance(system, list) and system else (system or "")
        user = body["messages"][0]["content"]
        if "segunda leitura de uma auditoria" in system:
            titulo = re.search(r"Título: (.+)", user).group(1)
            local = re.search(r"Local: (.+)", user).group(1)
            if "upload" in local:
                veredito = {"veredito": "descartado",
                            "motivo": "O tipo do arquivo é conferido antes de salvar."}
            elif "prazo de expiração" in titulo:
                veredito = {"veredito": "precisa_validar", "motivo": "Depende da sessão.",
                            "fato_pendente": "Conferir se o middleware renova o token."}
            else:
                veredito = {"veredito": "confirmado",
                            "motivo": "O dado do usuário chega ao trecho " + T + " sem filtro."}
            texto = json.dumps(veredito, ensure_ascii=False)
        elif "resumo de um projeto" in system:
            texto = json.dumps({
                "projeto": [{"regra": "rl-ausente", "confirmado": True, "motivo": "Sem limite."},
                            {"regra": "hdr-ausentes", "confirmado": False,
                             "motivo": "A hospedagem pode definir os cabeçalhos."}],
                "cadeia_ataque": [
                    {"passo": "Obtenção da chave", "descricao": "A chave está no pacote do "
                     "navegador (A1) " + T + " qualquer visitante a obtém."},
                    {"passo": "Leitura do banco", "descricao": "Com a chave, as tabelas sem "
                     "RLS podem ser lidas."}]}, ensure_ascii=False)
        elif "CAMPOS DE CADA ACHADO" in system:
            texto = self._arquivo(user)
        elif "sumário executivo" in system:
            texto = ("A revisão avaliou o repositório por leitura estática " + T + " sem testes "
                     "em execução.\n\nForam identificados achados críticos e altos.")
        else:
            texto = "OK"
        return httpx.Response(200, json={
            "id": "msg", "type": "message", "role": "assistant", "model": body.get("model"),
            "content": [{"type": "text", "text": texto}], "stop_reason": "end_turn",
            "usage": {"input_tokens": 900, "output_tokens": 200,
                      "cache_read_input_tokens": 2400}})

    # ------------------------------------------------------------------ consultas
    def enviados(self) -> str:
        """Todo o texto enviado ao provedor, concatenado."""
        return "\n".join(json.dumps(r["body"], ensure_ascii=False) for r in self.requests
                         if r["body"])


def conectar(monkeypatch, fake: FakeAnthropic) -> None:
    """Liga a IA falsa como se o usuário tivesse configurado a Anthropic pelo ambiente."""
    from backend import llm
    monkeypatch.setenv("OPENKLOCK_AI_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "chave-de-teste-" + "0123456789abcdef")
    monkeypatch.setenv("OPENKLOCK_AI_MODEL", "claude-sonnet-5-5")
    monkeypatch.setattr(llm, "BACKOFF", ())
    llm.DEFAULT_TRANSPORT = fake.transport()
