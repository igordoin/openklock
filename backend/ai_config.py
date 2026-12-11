"""Configuração da IA em tempo de execução.

A chave de API pode chegar de dois jeitos:

  1. Pela interface (tela inicial, "Conectar a IA"). Fica somente na memória do processo:
     não é gravada em disco, não aparece em log e nunca é devolvida por nenhuma rota.
     Ao reiniciar o OpenKlock, é preciso informar de novo.
  2. Por variável de ambiente (arquivo .env), para quem prefere deixar configurado.

A configuração feita pela interface tem prioridade sobre a do ambiente. Sem nenhuma das
duas, o OpenKlock funciona no modo "regras" (sem IA), que não custa nada.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass

import httpx

PROVIDERS = {
    "anthropic": {
        "label": "Anthropic (Claude)",
        "base_url": "https://api.anthropic.com",
        "needs_key": True,
        "default_model": "claude-sonnet-5-5",
        "key_help": "Crie em console.anthropic.com, em API Keys.",
    },
    "openai": {
        "label": "OpenAI ou compatível",
        "base_url": "https://api.openai.com/v1",
        "needs_key": True,
        "default_model": "",
        "key_help": "Crie em platform.openai.com. Para OpenRouter, Groq, Gemini, DeepSeek e "
                    "outros serviços compatíveis, informe também o endereço base.",
    },
    "ollama": {
        "label": "Ollama (local e gratuito)",
        "base_url": "http://localhost:11434",
        "needs_key": False,
        "default_model": "llama3.1",
        "key_help": "Não precisa de chave e nada sai da máquina. Instale o Ollama e baixe "
                    "um modelo.",
    },
}


@dataclass
class AIConfig:
    provider: str = "rules"          # rules | anthropic | openai | ollama
    api_key: str = ""
    model: str = ""
    base_url: str = ""
    auth_style: str = "auto"         # auto | x-api-key | bearer (só Anthropic)
    source: str = "nenhuma"          # interface | ambiente | nenhuma

    @property
    def enabled(self) -> bool:
        return self.provider in PROVIDERS

    def effective_base(self) -> str:
        if self.base_url:
            return self.base_url.rstrip("/")
        if self.provider == "ollama":
            return default_ollama()
        return PROVIDERS.get(self.provider, {}).get("base_url", "")

    def effective_model(self) -> str:
        return self.model or PROVIDERS.get(self.provider, {}).get("default_model", "")


def default_ollama() -> str:
    """Endereço padrão do Ollama. Dentro de contêiner, o Ollama roda na máquina do
    usuário, alcançável por host.docker.internal."""
    definido = os.getenv("OLLAMA_HOST", "").strip().rstrip("/")
    if definido:
        return definido if "://" in definido else "http://" + definido
    if os.path.exists("/.dockerenv"):
        return "http://host.docker.internal:11434"
    return PROVIDERS["ollama"]["base_url"]


_runtime: AIConfig | None = None
_ollama_cache: tuple[float, bool] = (0.0, False)
# Modelo escolhido na lista do provedor quando o .env não informa um (ver LLM.ensure_model).
_modelo_auto: dict[tuple[str, str], str] = {}


def remember_model(cfg: AIConfig, modelo: str) -> None:
    _modelo_auto[(cfg.provider, cfg.effective_base())] = modelo


def _com_modelo_lembrado(cfg: AIConfig) -> AIConfig:
    if cfg.enabled and not cfg.model:
        cfg.model = _modelo_auto.get((cfg.provider, cfg.effective_base()), "")
    return cfg


def get_runtime() -> AIConfig | None:
    return _runtime


def restore_runtime(cfg: AIConfig | None) -> None:
    global _runtime
    _runtime = cfg


def set_runtime(provider: str, api_key: str = "", model: str = "",
                base_url: str = "") -> AIConfig:
    """Grava a configuração informada pela interface (somente em memória)."""
    global _runtime
    provider = (provider or "").lower().strip()
    if provider not in PROVIDERS:
        raise ValueError("Provedor de IA desconhecido.")
    api_key, base_url = (api_key or "").strip(), (base_url or "").strip()
    if len(api_key) > 600 or any(ord(c) < 33 or ord(c) > 126 for c in api_key):
        raise ValueError("Chave de API em formato inválido.")
    if base_url and not (base_url.startswith(("http://", "https://")) and len(base_url) < 300
                         and " " not in base_url):
        raise ValueError("Endereço base inválido. Use http:// ou https://.")
    if PROVIDERS[provider]["needs_key"] and not api_key:
        raise ValueError("Informe a chave de API.")
    _runtime = AIConfig(provider=provider, api_key=api_key,
                        model=(model or "").strip()[:120], base_url=base_url,
                        source="interface")
    return _runtime


def update_runtime_model(model: str) -> None:
    if _runtime is not None:
        _runtime.model = (model or "").strip()


def clear_runtime() -> None:
    """Esquece a chave informada pela interface."""
    global _runtime
    _runtime = None


def _base_from_ocr_url(url: str) -> str:
    """OCR_LLM_URL pode vir com o caminho completo; aqui sobra só o endereço base."""
    u = url.rstrip("/")
    for sufixo in ("/chat/completions", "/v1/messages", "/messages"):
        if u.endswith(sufixo):
            u = u[: -len(sufixo)]
    return u


def from_env() -> AIConfig:
    """Lê a configuração das variáveis de ambiente, sem tocar a rede."""
    forced = os.getenv("OPENKLOCK_AI_PROVIDER", "auto").lower().strip()
    model = os.getenv("OPENKLOCK_AI_MODEL", "").strip()
    if forced == "rules":
        return AIConfig(provider="rules", source="ambiente")

    anthropic_key = os.getenv("ANTHROPIC_API_KEY", "").strip()
    anthropic_token = os.getenv("ANTHROPIC_AUTH_TOKEN", "").strip()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()
    ocr_url = os.getenv("OCR_LLM_URL", "").strip()
    ocr_token = os.getenv("OCR_LLM_TOKEN", "").strip()

    def anthropic() -> AIConfig:
        return AIConfig(
            provider="anthropic", api_key=anthropic_key or anthropic_token,
            model=model or os.getenv("ANTHROPIC_MODEL", "").strip(),
            base_url=os.getenv("ANTHROPIC_BASE_URL", "").strip(),
            auth_style="bearer" if (anthropic_token and not anthropic_key) else "auto",
            source="ambiente")

    def openai() -> AIConfig:
        return AIConfig(provider="openai", api_key=openai_key, model=model,
                        base_url=os.getenv("OPENAI_BASE_URL", "").strip(),
                        source="ambiente")

    def ollama() -> AIConfig:
        return AIConfig(provider="ollama", model=model,
                        base_url=os.getenv("OLLAMA_HOST", "").strip(), source="ambiente")

    if forced == "anthropic":
        return anthropic()
    if forced == "openai":
        return openai()
    if forced == "ollama":
        return ollama()

    # auto: usa o que estiver configurado.
    if anthropic_key or anthropic_token:
        return anthropic()
    if openai_key:
        return openai()
    if ocr_url and ocr_token:
        # Mesmas variáveis usadas pelo motor open-code-review em CI.
        if "anthropic" in ocr_url:
            return AIConfig(provider="anthropic", api_key=ocr_token,
                            model=model or os.getenv("OCR_LLM_MODEL", "").strip(),
                            base_url=_base_from_ocr_url(ocr_url), source="ambiente")
        return AIConfig(provider="openai", api_key=ocr_token,
                        model=model or os.getenv("OCR_LLM_MODEL", "").strip(),
                        base_url=_base_from_ocr_url(ocr_url), source="ambiente")
    return AIConfig(provider="rules", source="nenhuma")


async def _ollama_up(base: str) -> bool:
    """Ollama local respondendo? O resultado fica em cache por um minuto."""
    global _ollama_cache
    agora = time.monotonic()
    if agora - _ollama_cache[0] < 60:
        return _ollama_cache[1]
    ok = False
    try:
        async with httpx.AsyncClient(timeout=2.5) as c:
            r = await c.get(f"{base}/api/tags")
            ok = r.status_code == 200 and bool(r.json().get("models"))
    except Exception:
        ok = False
    _ollama_cache = (agora, ok)
    return ok


async def resolve() -> AIConfig:
    """Configuração em vigor: interface, depois ambiente, depois Ollama local, senão regras."""
    if _runtime is not None:
        return _runtime
    cfg = from_env()
    if cfg.enabled or os.getenv("OPENKLOCK_AI_PROVIDER", "auto").lower() == "rules":
        return _com_modelo_lembrado(cfg)
    base = default_ollama()
    if await _ollama_up(base):
        return _com_modelo_lembrado(AIConfig(
            provider="ollama", model=os.getenv("OPENKLOCK_AI_MODEL", "").strip(),
            base_url=base, source="ambiente"))
    return cfg


def public_view(cfg: AIConfig) -> dict:
    """O que pode ser mostrado na interface. A chave nunca sai daqui."""
    return {
        "configured": cfg.enabled,
        "provider": cfg.provider,
        "provider_label": PROVIDERS.get(cfg.provider, {}).get("label", "Sem IA (regras)"),
        "model": cfg.effective_model(),
        "base_url": cfg.base_url,
        "source": cfg.source,
        "has_key": bool(cfg.api_key),
        "key_end": cfg.api_key[-4:] if len(cfg.api_key) >= 12 else "",
    }


def providers_view() -> list[dict]:
    return [{"id": k, "label": v["label"], "needs_key": v["needs_key"],
             "default_model": v["default_model"], "default_base": v["base_url"],
             "key_help": v["key_help"]} for k, v in PROVIDERS.items()]
