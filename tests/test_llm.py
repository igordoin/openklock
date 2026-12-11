"""Cliente dos provedores de IA e configuração em memória."""

import asyncio
import json

import httpx
import pytest

from backend import ai_config
from backend.llm import LLM, LLMError

from .fake_llm import FakeAnthropic

CHAVE = "chave-secreta-" + "0123456789abcdef"


def _cfg(**kw):
    base = dict(provider="anthropic", api_key=CHAVE, model="claude-sonnet-5-5")
    base.update(kw)
    return ai_config.AIConfig(**base)


def test_anthropic_usa_x_api_key_e_cache_do_prompt():
    fake = FakeAnthropic()
    llm = LLM(_cfg(), transport=fake.transport())
    saida = asyncio.run(llm.complete("sistema", "pergunta"))
    assert saida == "OK"
    req = fake.requests[0]
    assert req["path"] == "/v1/messages" and req["headers"]["x-api-key"] == CHAVE
    assert req["headers"]["anthropic-version"] == "2023-06-01"
    assert req["body"]["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert "temperature" not in req["body"]
    assert req["body"]["messages"][-1]["role"] == "user"       # sem prefill da resposta
    assert llm.usage == {"calls": 1, "input_tokens": 900, "output_tokens": 200,
                         "cached_tokens": 2400}


def test_anthropic_tenta_bearer_quando_x_api_key_e_recusada():
    fake = FakeAnthropic(recusa_x_api_key=True)
    llm = LLM(_cfg(), transport=fake.transport())
    assert asyncio.run(llm.complete("s", "u")) == "OK"
    assert "x-api-key" in fake.requests[0]["headers"]
    assert fake.requests[1]["headers"]["authorization"] == f"Bearer {CHAVE}"


def test_lista_de_modelos_e_padrao_escolhido():
    fake = FakeAnthropic()
    llm = LLM(_cfg(model=""), transport=fake.transport())
    modelos = asyncio.run(llm.list_models())
    assert [m["id"] for m in modelos] == ["claude-haiku-5-5", "claude-sonnet-5-5"]
    assert llm.pick_default(modelos) == "claude-sonnet-5-5"
    resultado = asyncio.run(llm.test())
    assert resultado["ok"] and resultado["model"] == "claude-sonnet-5-5"


def test_erro_do_provedor_nunca_expoe_a_chave(monkeypatch):
    from backend import llm as llm_mod
    monkeypatch.setattr(llm_mod, "BACKOFF", ())

    def handler(request):
        return httpx.Response(500, json={"error": {"message": f"falha com a chave {CHAVE}"}})
    cliente = LLM(_cfg(), transport=httpx.MockTransport(handler))
    with pytest.raises(LLMError) as erro:
        asyncio.run(cliente.complete("s", "u"))
    assert CHAVE not in str(erro.value) and "****" in str(erro.value)

    recusada = LLM(_cfg(), transport=FakeAnthropic(status=401).transport())
    with pytest.raises(LLMError) as erro:
        asyncio.run(recusada.complete("s", "u"))
    assert erro.value.status == 401 and "recusada" in str(erro.value)


def test_openai_compativel_repete_sem_response_format():
    vistos = []

    def handler(request):
        corpo = json.loads(request.content)
        vistos.append(corpo)
        if "response_format" in corpo:
            return httpx.Response(400, json={"error": {"message": "não suportado"}})
        return httpx.Response(200, json={
            "choices": [{"message": {"content": "{\"ok\": true}"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 3}})
    cfg = ai_config.AIConfig(provider="openai", api_key=CHAVE, model="modelo-x",
                             base_url="https://exemplo.invalid/v1")
    llm = LLM(cfg, transport=httpx.MockTransport(handler))
    assert asyncio.run(llm.complete("s", "u", json_mode=True)) == '{"ok": true}'
    assert "response_format" in vistos[0] and "response_format" not in vistos[1]
    assert all("temperature" not in v for v in vistos)


def test_ollama_usa_contexto_ampliado():
    def handler(request):
        corpo = json.loads(request.content)
        assert request.url.path == "/api/chat" and corpo["options"]["num_ctx"] >= 8192
        return httpx.Response(200, json={"message": {"content": "resposta"},
                                         "prompt_eval_count": 5, "eval_count": 2})
    cfg = ai_config.AIConfig(provider="ollama", model="llama3.1",
                             base_url="http://localhost:11434")
    llm = LLM(cfg, transport=httpx.MockTransport(handler))
    assert asyncio.run(llm.complete("s", "u")) == "resposta"


def test_configuracao_pela_interface_fica_em_memoria_e_nao_vaza():
    cfg = ai_config.set_runtime("anthropic", CHAVE, "claude-sonnet-5-5")
    visao = ai_config.public_view(cfg)
    assert CHAVE not in json.dumps(visao)
    assert visao["key_end"] == CHAVE[-4:] and visao["configured"] and visao["has_key"]
    assert asyncio.run(ai_config.resolve()) is cfg
    ai_config.clear_runtime()
    assert asyncio.run(ai_config.resolve()).provider == "rules"


@pytest.mark.parametrize("provedor,chave,base", [
    ("desconhecido", CHAVE, ""), ("anthropic", "", ""), ("anthropic", "com espaço", ""),
    ("openai", CHAVE, "ftp://x"), ("openai", CHAVE, "javascript:alert(1)"),
])
def test_configuracao_invalida_e_recusada(provedor, chave, base):
    with pytest.raises(ValueError):
        ai_config.set_runtime(provedor, chave, "", base)


def test_variaveis_do_motor_tambem_configuram_a_ia(monkeypatch):
    monkeypatch.setenv("OPENKLOCK_AI_PROVIDER", "auto")
    monkeypatch.setenv("OCR_LLM_URL", "https://api.anthropic.com/v1/messages")
    monkeypatch.setenv("OCR_LLM_TOKEN", CHAVE)
    monkeypatch.setenv("OCR_LLM_MODEL", "claude-sonnet-5-5")
    cfg = ai_config.from_env()
    assert cfg.provider == "anthropic" and cfg.base_url == "https://api.anthropic.com"
    assert cfg.model == "claude-sonnet-5-5"


def _provedor_falso(modelos_openai=None, modelos_ollama=None, pedidos=None):
    def handler(request):
        if pedidos is not None:
            pedidos.append(request.url.path)
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [
                {"id": i, "created": n} for n, i in enumerate(modelos_openai or [])]})
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [
                {"name": i} for i in (modelos_ollama or [])]})
        return httpx.Response(500, json={"error": "indisponível"})
    return httpx.MockTransport(handler)


def test_modelo_escolhido_sozinho_quando_o_env_nao_informa(monkeypatch):
    """Chave da OpenAI no .env, sem modelo: o nome vem da lista do provedor."""
    monkeypatch.setattr(ai_config, "_modelo_auto", {})
    pedidos = []
    cfg = ai_config.AIConfig(provider="openai", api_key=CHAVE, source="ambiente")
    llm = LLM(cfg, transport=_provedor_falso(
        ["text-embedding-3-large", "gpt-4o", "gpt-5.2", "gpt-5"], pedidos=pedidos))
    assert asyncio.run(llm.ensure_model()) == "gpt-5.2"
    assert cfg.model == "gpt-5.2"
    # A escolha fica lembrada: a próxima configuração lida do ambiente já vem com ela.
    nova = ai_config._com_modelo_lembrado(
        ai_config.AIConfig(provider="openai", api_key=CHAVE, source="ambiente"))
    assert nova.model == "gpt-5.2"
    # Modelo informado pelo usuário nunca é trocado, e nada é consultado.
    antes = len(pedidos)
    fixo = LLM(ai_config.AIConfig(provider="openai", api_key=CHAVE, model="meu-modelo"),
               transport=_provedor_falso(["gpt-5"], pedidos=pedidos))
    assert asyncio.run(fixo.ensure_model()) == "meu-modelo" and len(pedidos) == antes


def test_ollama_usa_um_modelo_instalado(monkeypatch):
    monkeypatch.setattr(ai_config, "_modelo_auto", {})
    com_padrao = LLM(ai_config.AIConfig(provider="ollama"),
                     transport=_provedor_falso(modelos_ollama=["llama3.1:latest", "phi3"]))
    assert asyncio.run(com_padrao.ensure_model()) == "llama3.1"
    monkeypatch.setattr(ai_config, "_modelo_auto", {})
    sem_padrao = LLM(ai_config.AIConfig(provider="ollama"),
                     transport=_provedor_falso(modelos_ollama=["phi3", "qwen2.5-coder:7b"]))
    assert asyncio.run(sem_padrao.ensure_model()) == "qwen2.5-coder:7b"


def test_sem_lista_de_modelos_o_padrao_e_mantido(monkeypatch):
    from backend import llm as llm_mod
    monkeypatch.setattr(llm_mod, "BACKOFF", ())
    monkeypatch.setattr(ai_config, "_modelo_auto", {})
    fora = httpx.MockTransport(lambda request: httpx.Response(500, json={"error": "x"}))
    anth = LLM(ai_config.AIConfig(provider="anthropic", api_key=CHAVE), transport=fora)
    assert asyncio.run(anth.ensure_model()) == "claude-sonnet-5-5"
    oai = LLM(ai_config.AIConfig(provider="openai", api_key=CHAVE), transport=fora)
    assert asyncio.run(oai.ensure_model()) == ""
    with pytest.raises(LLMError, match="Nenhum modelo"):
        asyncio.run(oai.complete("s", "u"))
