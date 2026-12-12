"""Cliente HTTP dos provedores de IA.

Fala com três famílias de API, sem depender de SDK:

  - Anthropic (Messages API), com cache do prompt de sistema para reduzir custo.
  - OpenAI e qualquer serviço compatível (OpenRouter, Groq, Gemini, DeepSeek, LM Studio...).
  - Ollama, para rodar um modelo local sem custo e sem enviar código para fora.

Decisões de robustez:
  - Não envia temperature nem outros parâmetros de amostragem: os modelos mais novos de
    mais de um provedor recusam valores fora do padrão.
  - Não usa prefill da resposta (recusado por parte dos modelos atuais).
  - A lista de modelos vem do próprio provedor, então a interface nunca oferece um nome
    que a chave do usuário não alcança.
  - A chave nunca aparece em mensagem de erro nem em log.
"""

from __future__ import annotations

import asyncio
import os
import re

import httpx

from . import ai_config
from .ai_config import AIConfig

ANTHROPIC_VERSION = "2023-06-01"
RETRY_STATUS = {408, 409, 425, 429, 500, 502, 503, 504, 529}
BACKOFF = (2, 5, 12)

_NAO_CHAT = re.compile(r"embed|whisper|tts|dall-e|moderation|audio|realtime|image|"
                       r"transcri|babbage|davinci|speech|rerank|guard|search", re.I)


# Transporte HTTP alternativo, usado pelos testes para simular os provedores.
DEFAULT_TRANSPORT: httpx.AsyncBaseTransport | None = None


class LLMError(Exception):
    """Falha ao falar com o provedor de IA. A mensagem já vem pronta para a interface."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def _timeout() -> float:
    try:
        return float(os.getenv("OPENKLOCK_AI_TIMEOUT", "180"))
    except ValueError:
        return 180.0


class LLM:
    def __init__(self, cfg: AIConfig, transport: httpx.AsyncBaseTransport | None = None):
        self.cfg = cfg
        self._transport = transport
        self._auth_style = cfg.auth_style
        self.usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0}

    # ------------------------------------------------------------------ infra
    def _client(self) -> httpx.AsyncClient:
        # A resposta de um modelo pode demorar; estabelecer a conexão, não.
        return httpx.AsyncClient(timeout=httpx.Timeout(_timeout(), connect=15.0),
                                 transport=self._transport or DEFAULT_TRANSPORT)

    def _scrub(self, texto: str) -> str:
        """Garante que a chave não vaze em mensagens de erro."""
        k = self.cfg.api_key
        if k and k in texto:
            texto = texto.replace(k, "****")
        return texto

    def _erro(self, r: httpx.Response) -> LLMError:
        detalhe = ""
        try:
            data = r.json()
            err = data.get("error")
            if isinstance(err, dict):
                detalhe = str(err.get("message") or err.get("type") or "")
            elif isinstance(err, str):
                detalhe = err
            else:
                detalhe = str(data.get("message") or "")
        except Exception:
            detalhe = r.text[:200]
        detalhe = self._scrub(" ".join(detalhe.split()))[:300]
        s = r.status_code
        if s in (401, 403):
            msg = "A chave de API foi recusada pelo provedor. Confira a chave e tente de novo."
        elif s == 404:
            msg = (f"O modelo '{self.cfg.effective_model()}' não foi encontrado para esta "
                   "chave. Escolha outro modelo na lista.")
        elif s == 429:
            msg = "O provedor de IA limitou as requisições. Aguarde um pouco e tente de novo."
        elif s == 402:
            msg = "O provedor de IA informou falta de créditos na conta."
        else:
            msg = f"O provedor de IA respondeu com erro {s}."
        if detalhe and s not in (401, 403):
            msg += f" Detalhe: {detalhe}"
        return LLMError(msg, s)

    async def _send(self, method: str, url: str, headers: dict, json_body=None,
                    params=None) -> httpx.Response:
        """Envia com novas tentativas para erros temporários."""
        ultimo: Exception | None = None
        async with self._client() as client:
            for tentativa in range(len(BACKOFF) + 1):
                try:
                    r = await client.request(method, url, headers=headers, json=json_body,
                                             params=params)
                except httpx.TimeoutException:
                    ultimo = LLMError("O provedor de IA demorou demais para responder.")
                    if tentativa >= 1:       # um tempo esgotado já custou caro: uma nova
                        break                # tentativa basta
                except httpx.HTTPError as e:
                    ultimo = LLMError("Não foi possível conectar ao provedor de IA "
                                      f"({type(e).__name__}). Confira a rede e o endereço.")
                else:
                    if r.status_code not in RETRY_STATUS:
                        return r
                    ultimo = self._erro(r)
                    espera = r.headers.get("retry-after")
                    if espera and espera.isdigit() and tentativa < len(BACKOFF):
                        await asyncio.sleep(min(int(espera), 30))
                        continue
                if tentativa < len(BACKOFF):
                    await asyncio.sleep(BACKOFF[tentativa])
        raise ultimo or LLMError("Falha ao falar com o provedor de IA.")

    # -------------------------------------------------------------- anthropic
    def _anthropic_base(self) -> str:
        base = self.cfg.effective_base()
        return base[:-3] if base.endswith("/v1") else base

    def _anthropic_headers(self, style: str) -> dict:
        h = {"anthropic-version": ANTHROPIC_VERSION, "content-type": "application/json"}
        if style == "bearer":
            h["authorization"] = f"Bearer {self.cfg.api_key}"
        else:
            h["x-api-key"] = self.cfg.api_key
        return h

    async def _anthropic_request(self, method: str, path: str, json_body=None, params=None):
        """Usa x-api-key e, se o provedor recusar, tenta Authorization: Bearer.

        O estilo que funcionou por último passa a ser tentado primeiro nas próximas
        chamadas, mas o outro continua disponível enquanto a configuração for "auto".
        """
        if self.cfg.auth_style in ("x-api-key", "bearer"):
            estilos = [self.cfg.auth_style]
        else:
            preferido = self._auth_style if self._auth_style in ("x-api-key", "bearer") \
                else "x-api-key"
            estilos = [preferido, "bearer" if preferido == "x-api-key" else "x-api-key"]
        r = None
        for estilo in estilos:
            r = await self._send(method, self._anthropic_base() + path,
                                 self._anthropic_headers(estilo), json_body, params)
            if r.status_code != 401:
                self._auth_style = estilo
                break
        return r

    async def _anthropic_complete(self, system: str, user: str, max_tokens: int) -> str:
        body = {
            "model": self.cfg.effective_model(),
            "max_tokens": max_tokens,
            # O prompt de sistema é o mesmo em todas as chamadas de uma auditoria:
            # marcado para cache, as chamadas seguintes pagam uma fração dele.
            "system": [{"type": "text", "text": system,
                        "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": user}],
        }
        r = await self._anthropic_request("POST", "/v1/messages", body)
        if r.status_code != 200:
            raise self._erro(r)
        data = r.json()
        u = data.get("usage") or {}
        self.usage["input_tokens"] += int(u.get("input_tokens") or 0) + \
            int(u.get("cache_creation_input_tokens") or 0)
        self.usage["cached_tokens"] += int(u.get("cache_read_input_tokens") or 0)
        self.usage["output_tokens"] += int(u.get("output_tokens") or 0)
        return "".join(b.get("text", "") for b in data.get("content", [])
                       if b.get("type") == "text")

    # ----------------------------------------------------------------- openai
    def _openai_headers(self) -> dict:
        h = {"content-type": "application/json"}
        if self.cfg.api_key:
            h["authorization"] = f"Bearer {self.cfg.api_key}"
        return h

    async def _openai_complete(self, system: str, user: str, json_mode: bool) -> str:
        url = self.cfg.effective_base() + "/chat/completions"
        body = {"model": self.cfg.effective_model(),
                "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}]}
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        r = await self._send("POST", url, self._openai_headers(), body)
        if r.status_code == 400 and json_mode:
            # Alguns serviços compatíveis não aceitam response_format: tenta sem ele.
            body.pop("response_format", None)
            r = await self._send("POST", url, self._openai_headers(), body)
        if r.status_code != 200:
            raise self._erro(r)
        data = r.json()
        u = data.get("usage") or {}
        self.usage["input_tokens"] += int(u.get("prompt_tokens") or 0)
        self.usage["output_tokens"] += int(u.get("completion_tokens") or 0)
        cached = (u.get("prompt_tokens_details") or {}).get("cached_tokens")
        self.usage["cached_tokens"] += int(cached or 0)
        choices = data.get("choices") or [{}]
        return (choices[0].get("message") or {}).get("content") or ""

    # ----------------------------------------------------------------- ollama
    async def _ollama_complete(self, system: str, user: str, json_mode: bool) -> str:
        try:
            num_ctx = int(os.getenv("OPENKLOCK_OLLAMA_NUM_CTX", "16384"))
        except ValueError:
            num_ctx = 16384
        body = {"model": self.cfg.effective_model(), "stream": False,
                "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}],
                # O contexto padrão do Ollama é pequeno e cortaria arquivos de código.
                "options": {"num_ctx": num_ctx}}
        if json_mode:
            body["format"] = "json"
        r = await self._send("POST", self.cfg.effective_base() + "/api/chat",
                             {"content-type": "application/json"}, body)
        if r.status_code != 200:
            raise self._erro(r)
        data = r.json()
        self.usage["input_tokens"] += int(data.get("prompt_eval_count") or 0)
        self.usage["output_tokens"] += int(data.get("eval_count") or 0)
        return (data.get("message") or {}).get("content") or ""

    # ---------------------------------------------------------------- pública
    async def complete(self, system: str, user: str, *, json_mode: bool = False,
                       max_tokens: int = 4096) -> str:
        """Uma chamada ao modelo. Levanta LLMError com mensagem pronta para a interface."""
        if not self.cfg.enabled:
            raise LLMError("Nenhuma IA configurada.")
        if not self.cfg.effective_model():
            raise LLMError("Nenhum modelo de IA selecionado.")
        self.usage["calls"] += 1
        if self.cfg.provider == "anthropic":
            return await self._anthropic_complete(system, user, max_tokens)
        if self.cfg.provider == "openai":
            return await self._openai_complete(system, user, json_mode)
        return await self._ollama_complete(system, user, json_mode)

    async def list_models(self) -> list[dict]:
        """Modelos disponíveis para a chave informada: [{id, label, line}]."""
        p = self.cfg.provider
        if p == "anthropic":
            r = await self._anthropic_request("GET", "/v1/models", params={"limit": 200})
            if r.status_code != 200:
                raise self._erro(r)
            return [{"id": m.get("id", ""), "label": m.get("display_name") or m.get("id", ""),
                     "line": m.get("line") or ""}
                    for m in r.json().get("data", [])
                    if m.get("id") and m.get("lifecycle") != "retired"]
        if p == "openai":
            r = await self._send("GET", self.cfg.effective_base() + "/models",
                                 self._openai_headers())
            if r.status_code != 200:
                raise self._erro(r)
            itens = [m for m in r.json().get("data", [])
                     if m.get("id") and not _NAO_CHAT.search(m["id"])]
            itens.sort(key=lambda m: m.get("created") or 0, reverse=True)
            return [{"id": m["id"], "label": m["id"], "line": ""} for m in itens]
        if p == "ollama":
            r = await self._send("GET", self.cfg.effective_base() + "/api/tags", {})
            if r.status_code != 200:
                raise self._erro(r)
            return [{"id": m.get("name", ""), "label": m.get("name", ""), "line": ""}
                    for m in r.json().get("models", []) if m.get("name")]
        return []

    def pick_default(self, modelos: list[dict]) -> str:
        """Escolhe um modelo adequado para revisão de código entre os disponíveis."""
        if not modelos:
            return ""
        ids = [m["id"] for m in modelos]
        p = self.cfg.provider
        if p == "anthropic":
            for m in modelos:           # a API lista os mais recentes primeiro
                if m.get("line") == "sonnet":
                    return m["id"]
            for i in ids:
                if "sonnet" in i:
                    return i
        elif p == "openai":
            def versao(i: str) -> tuple:
                m = re.fullmatch(r"gpt-(\d+)(?:\.(\d+))?", i)
                return (int(m.group(1)), int(m.group(2) or 0)) if m else (0, 0)
            gpts = sorted((i for i in ids if versao(i) != (0, 0)), key=versao, reverse=True)
            if gpts:
                return gpts[0]
            for padrao in (r"^gpt-4o$", r"gpt", r"sonnet|claude", r"gemini.*pro", r"."):
                for i in ids:
                    if re.search(padrao, i):
                        return i
        elif p == "ollama":
            for padrao in (r"coder|codellama|codestral", r"llama3|qwen|mistral|gemma", r"."):
                for i in ids:
                    if re.search(padrao, i):
                        return i
        return ids[0]

    async def ensure_model(self) -> str:
        """Define o modelo quando nenhum foi informado (configuração feita pelo .env).

        Anthropic tem um padrão conhecido. Nos serviços compatíveis com a OpenAI e no
        Ollama, o nome depende do que a chave alcança ou do que está instalado, então o
        modelo é escolhido na lista do próprio provedor. Se a lista não vier, o padrão é
        mantido e o erro, se houver, aparece na primeira chamada.
        """
        if self.cfg.model or self.cfg.provider == "anthropic":
            return self.cfg.effective_model()
        try:
            modelos = await asyncio.wait_for(self.list_models(), timeout=25)
        except (LLMError, asyncio.TimeoutError):
            return self.cfg.effective_model()
        ids = [m["id"] for m in modelos]
        padrao = self.cfg.effective_model()
        if padrao and (padrao in ids or padrao + ":latest" in ids):
            escolhido = padrao
        else:
            escolhido = self.pick_default(modelos)
        if escolhido:
            self.cfg.model = escolhido
            ai_config.remember_model(self.cfg, escolhido)
        return self.cfg.effective_model()

    async def test(self) -> dict:
        """Valida chave e modelo com uma chamada mínima. Devolve o modelo em uso."""
        modelos: list[dict] = []
        try:
            modelos = await self.list_models()
        except LLMError as e:
            if e.status in (401, 403):
                raise
        if not self.cfg.model:
            escolhido = self.pick_default(modelos) or self.cfg.effective_model()
            if not escolhido:
                raise LLMError("Não foi possível listar os modelos deste provedor. "
                               "Informe o nome do modelo manualmente.")
            self.cfg.model = escolhido
        await self.complete("Responda apenas com a palavra OK.", "ping", max_tokens=16)
        return {"ok": True, "model": self.cfg.effective_model(), "models": modelos}
