/* OpenKlock: interface.
 *
 * Tudo o que aparece na tela e veio do código auditado, do alvo ou da IA é tratado como
 * texto: os elementos são criados por DOM (textContent), nunca por marcação montada em
 * texto. A política de conteúdo do servidor também bloqueia script inline, como segunda
 * barreira.
 */
(function () {
  "use strict";

  // ---------------------------------------------------------------- utilidades

  function h(tag, attrs) {
    var el = document.createElement(tag);
    var a = attrs || {};
    Object.keys(a).forEach(function (k) {
      var v = a[k];
      if (v === null || v === undefined || v === false) return;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = v;
      else if (k.slice(0, 2) === "on") el.addEventListener(k.slice(2), v);
      else if (k === "value") el.value = v;
      else if (k === "checked") el.checked = !!v;
      else el.setAttribute(k, v === true ? "" : String(v));
    });
    for (var i = 2; i < arguments.length; i++) acrescentar(el, arguments[i]);
    return el;
  }

  function acrescentar(el, filho) {
    if (filho === null || filho === undefined || filho === false) return;
    if (Array.isArray(filho)) { filho.forEach(function (f) { acrescentar(el, f); }); return; }
    el.appendChild(filho.nodeType ? filho : document.createTextNode(String(filho)));
  }

  function limpar(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function num(n) { return Number(n || 0).toLocaleString("pt-BR"); }
  function plural(n, um, varios) { return num(n) + " " + (n === 1 ? um : varios); }

  function relogio(seg) {
    seg = Math.max(0, Math.floor(seg));
    var m = Math.floor(seg / 60), s = seg % 60;
    return (m < 10 ? "0" : "") + m + ":" + (s < 10 ? "0" : "") + s;
  }

  function quando(ts) {
    if (!ts) return "";
    var d = new Date(ts * 1000);
    return d.toLocaleDateString("pt-BR") + " " +
      d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
  }

  var SEV = { critical: "Crítico", high: "Alto", medium: "Médio", low: "Baixo",
              info: "Informativo" };
  var SEVS = ["critical", "high", "medium", "low", "info"];
  var PESO = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  var ESTATICO = window.OPENKLOCK_ESTATICO || null;

  var S = {
    saude: null, meta: null, rota: { nome: "inicio", arg: "" }, precisaToken: false,
    execucoes: null, exec: null, fluxo: null, relogio: null
  };

  // --------------------------------------------------------------- transporte

  function api(caminho, o) {
    o = o || {};
    if (ESTATICO) return apiEstatica(caminho, o);
    var init = { method: o.method || "GET", headers: {}, credentials: "same-origin" };
    if (o.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(o.body);
    }
    if (o.bruto) {
      init.body = o.bruto;
      Object.keys(o.cabecalhos || {}).forEach(function (k) {
        init.headers[k] = o.cabecalhos[k];
      });
    }
    return fetch(caminho, init).then(function (r) {
      return r.json().catch(function () { return null; }).then(function (dados) {
        if (r.status === 401 && caminho !== "/api/login") {
          S.precisaToken = true;
          desenhar();
          throw new Error("Acesso restrito. Informe o token de acesso.");
        }
        if (!r.ok) throw new Error((dados && dados.error) || ("Erro " + r.status + "."));
        return dados;
      });
    }, function () {
      throw new Error("Não foi possível falar com o OpenKlock. Confira se ele continua " +
                      "em execução.");
    });
  }

  function abrirFluxo(id, aoEvento, aoFechar) {
    if (ESTATICO) return fluxoEstatico(id, aoEvento, aoFechar);
    var proto = location.protocol === "https:" ? "wss://" : "ws://";
    var ws = new WebSocket(proto + location.host + "/ws/scan/" + encodeURIComponent(id));
    ws.onmessage = function (m) {
      var ev;
      try { ev = JSON.parse(m.data); } catch (e) { return; }
      aoEvento(ev);
    };
    ws.onclose = function () { aoFechar(); };
    return { fechar: function () { ws.onclose = null; try { ws.close(); } catch (e) {} } };
  }

  // Página estática com a gravação de uma auditoria real (scripts/gravar_auditoria.py).
  // Não há servidor: ela mostra a execução gravada e não inicia execuções novas.
  function apiEstatica(caminho, o) {
    var d = ESTATICO;
    var aviso = "Esta página mostra uma auditoria gravada e não roda auditorias novas. " +
                "Para auditar o seu código, rode o OpenKlock no seu computador.";
    return new Promise(function (ok, falha) {
      var m;
      if (caminho === "/api/health") return ok(d.saude);
      if (caminho === "/api/meta") return ok(d.meta);
      if (caminho === "/api/scans") {
        return ok(Object.keys(d.execucoes).map(function (k) { return d.execucoes[k].resumo; }));
      }
      if (caminho === "/api/workspace") return ok({ root: "", folders: [], exists: false });
      if ((m = caminho.match(/^\/api\/scan\/([a-z0-9]+)$/)) && d.execucoes[m[1]]) {
        return ok(d.execucoes[m[1]].scan);
      }
      if (caminho === "/api/ai/chat") {
        var ex = d.execucoes[o.body.scan_id];
        var tres = (ex ? ex.scan.findings : []).slice(0, 3).map(function (f) {
          return "- " + f.title + " (" + SEV[f.severity] + "): " + f.remediation;
        });
        return ok({ answer: "Nesta página gravada não há IA conectada. Os três primeiros " +
                    "achados:\n" + tres.join("\n"),
                    provider: "rules" });
      }
      falha(new Error(aviso));
    });
  }

  function gravada() {
    var ex = ESTATICO.execucoes[ESTATICO.gravacao] || {};
    var r = ex.resumo || {};
    return (r.target || "projeto") + (r.created_at ? ", em " + quando(r.created_at) : "");
  }

  function fluxoEstatico(id, aoEvento, aoFechar) {
    var ex = ESTATICO.execucoes[id], vivo = true, i = 0;
    var eventos = ex ? ex.eventos : [];
    function passo() {
      if (!vivo) return;
      if (i >= eventos.length) { aoEvento({ type: "end" }); aoFechar(); return; }
      var lote = 0;
      // Eventos seguidos saem juntos; as pausas reais são encurtadas.
      do { aoEvento(eventos[i]); i++; lote++; }
      while (i < eventos.length && lote < 6 &&
             (eventos[i].t || 0) - (eventos[i - 1].t || 0) < 0.02);
      var espera = i < eventos.length
        ? Math.min(260, Math.max(30, ((eventos[i].t || 0) - (eventos[i - 1].t || 0)) * 900))
        : 30;
      setTimeout(passo, espera);
    }
    setTimeout(passo, 120);
    return { fechar: function () { vivo = false; } };
  }

  // -------------------------------------------------------------------- rotas

  // Seções de uma auditoria, na ordem do menu lateral.
  var SECOES = [
    ["Resultado", [["visao", "Visão geral"], ["achados", "Achados"], ["ameacas", "Ameaças"],
                   ["relatorio", "Relatório"]]],
    ["Projeto", [["mapa", "Mapa e cobertura"], ["arquivos", "Arquivos"],
                 ["registro", "Registro da auditoria"]]]];
  var TITULOS = { assistente: "Assistente" };
  SECOES.forEach(function (g) { g[1].forEach(function (s) { TITULOS[s[0]] = s[1]; }); });
  TITULOS.ameacas = "Modelo de ameaças";
  var TELAS = [["execucoes", "Histórico", "lista"], ["ia", "Configurações", "ajustes"],
               ["sobre", "Sobre", "sobre"]];

  // Endereço de uma tela. A interface local usa "#/tela/id/seção". A página gravada usa
  // "#tela-id-seção", o único formato que alguns serviços de hospedagem repassam à página.
  function rota(nome, arg, secao) {
    var sep = ESTATICO ? "-" : "/";
    var fim = (arg ? sep + arg : "") + (secao && secao !== "visao" ? sep + secao : "");
    if (ESTATICO) return "#" + nome + fim;
    return "#/" + (nome === "inicio" ? "" : nome) + fim;
  }

  function lerRota() {
    var partes = (location.hash || "#/").replace(/^#\/?/, "").split(/[\/-]/);
    var nome = partes[0] || "inicio";
    if (["inicio", "auditar", "execucoes", "execucao", "ia", "sobre"].indexOf(nome) < 0) {
      nome = "inicio";
    }
    return { nome: nome, arg: (partes[1] || "").replace(/[^a-z0-9]/gi, ""),
             secao: TITULOS[partes[2]] ? partes[2] : "visao" };
  }

  function ir(nome, arg, secao) {
    var hash = rota(nome, arg, secao);
    if (location.hash === hash) aoMudarRota(); else location.hash = hash;
  }

  // Troca de seção dentro da auditoria aberta. Passa pelo endereço, para o botão voltar do
  // navegador funcionar entre as seções.
  function abrirSecao(e, secao) { e.aba = secao; ir("execucao", e.id, secao); }

  function aoMudarRota() {
    // O atalho "Ir para o conteúdo" muda a âncora, mas não é uma troca de tela.
    if (location.hash === "#conteudo") return;
    var nova = lerRota(), mesma = S.rota.nome === "execucao" && nova.nome === "execucao" &&
      nova.arg === S.rota.arg && S.exec && S.exec.dom;
    if (S.rota.nome === "execucao" && !mesma) encerrarExecucao();
    S.rota = nova;
    if (mesma) {
      S.exec.aba = nova.secao;
      marcar("topo", "abas", nova.secao);
    } else {
      desenhar();
    }
    window.scrollTo(0, 0);
  }

  // Menu lateral, igual em todas as telas. Com uma auditoria aberta, mostra as seções dela.
  function desenharTopo() {
    var tela = S.rota.nome === "auditar" ? "inicio" : S.rota.nome;
    var e = tela === "execucao" ? S.exec : null;
    var nova = limpar(document.getElementById("nav-nova"));
    nova.appendChild(h("a", { href: rota("inicio"), class: "nova-auditoria",
                              "aria-current": tela === "inicio" ? "page" : null },
                       icone("nova"), "Nova auditoria"));
    var secoes = limpar(document.getElementById("nav-exec"));
    secoes.hidden = !e;
    if (e) {
      SECOES.forEach(function (g) {
        var grupo = h("div", { class: "grupo" }, h("span", { class: "grupo-nome" }, g[0]));
        g[1].forEach(function (s) {
          var n = contagemSecao(e, s[0]);
          grupo.appendChild(h("a", { href: rota("execucao", e.id, s[0]),
                                     "aria-current": e.aba === s[0] ? "page" : null },
                              s[1], n ? h("span", { class: "cont" }, num(n)) : null));
        });
        secoes.appendChild(grupo);
      });
    }
    var nav = limpar(document.getElementById("nav"));
    TELAS.forEach(function (r) {
      nav.appendChild(h("a", { href: rota(r[0]), "aria-current": r[0] === tela ? "page" : null },
                        r[1]));
    });
    var marca = document.querySelector(".marca");
    if (marca) marca.setAttribute("href", rota("inicio"));
    var pe = limpar(document.getElementById("rodape"));
    var sa = S.saude || {}, v = sa.version || "";
    if (sa.ai) {
      pe.appendChild(h("a", { href: rota("ia") }, sa.ai.configured
        ? "IA ligada: " + (sa.ai.model || sa.ai.provider) : "IA desligada"));
    }
    pe.appendChild(h("span", null, "OpenKlock" + (v ? " " + v : "") + ", por Igor Doin"));
    desenharBarraCelular(tela, e);
  }

  function contagemSecao(e, secao) {
    if (secao === "achados") return e.findings.length;
    if (secao === "ameacas") {
      var t = dadoExec(e, "threat_model");
      return t && t.ameacas ? t.ameacas.length : 0;
    }
    return 0;
  }

  // No celular, o menu lateral vira uma barra no pé da tela.
  function desenharBarraCelular(tela, e) {
    var barra = limpar(document.getElementById("barra-celular"));
    function item(nome, ic, href, ativo) {
      barra.appendChild(h("a", { href: href, "aria-current": ativo ? "page" : null },
                          icone(ic), nome));
    }
    if (e) {
      item("Resumo", "barras", rota("execucao", e.id), e.aba === "visao");
      item("Achados", "lista", rota("execucao", e.id, "achados"), e.aba === "achados");
      item("Projeto", "pasta", rota("execucao", e.id, "mapa"),
           ["mapa", "arquivos", "registro", "ameacas"].indexOf(e.aba) >= 0);
      item("Relatório", "folha", rota("execucao", e.id, "relatorio"), e.aba === "relatorio");
      item("Histórico", "relogio", rota("execucoes"), false);
      return;
    }
    item("Nova", "nova", rota("inicio"), tela === "inicio");
    item("Histórico", "relogio", rota("execucoes"), tela === "execucoes");
    item("Ajustes", "ajustes", rota("ia"), tela === "ia");
    item("Sobre", "sobre", rota("sobre"), tela === "sobre");
  }

  function desenhar() {
    desenharTopo();
    var main = document.getElementById("conteudo");
    if (S.precisaToken) { limpar(main).appendChild(telaToken()); return; }
    if (!S.saude) { limpar(main).appendChild(h("p", { class: "sub" }, "Carregando.")); return; }
    var r = S.rota.nome;
    if (r === "execucao") { telaExecucao(); return; }
    limpar(main);
    if (ESTATICO) {
      main.appendChild(h("p", { class: "aviso" },
        "Auditoria real, gravada: " + gravada() + ". ",
        h("a", { href: rota("execucao", ESTATICO.gravacao) }, "Abrir a auditoria"),
        ". Esta página não roda auditorias novas. Para auditar o seu código, rode o " +
        "OpenKlock no seu computador."));
    }
    if (r === "execucoes") main.appendChild(telaExecucoes());
    else if (r === "ia") main.appendChild(telaConfig());
    else if (r === "sobre") main.appendChild(telaSobre());
    else main.appendChild(telaNova());
  }

  // ----------------------------------------------------------- acesso por token

  function telaToken() {
    var erro = h("p", { class: "erro pequeno", role: "alert" });
    var campo = h("input", { type: "password", autocomplete: "current-password",
                             "aria-label": "Token de acesso" });
    function entrar(ev) {
      ev.preventDefault();
      erro.textContent = "";
      api("/api/login", { method: "POST", body: { token: campo.value } }).then(function () {
        S.precisaToken = false;
        return carregarBase();
      }).then(desenhar, function (e) { erro.textContent = e.message; });
    }
    return h("form", { class: "entrada painel", onsubmit: entrar },
      h("span", { class: "rotulo" }, "Acesso restrito"),
      h("h2", null, "Informe o token de acesso"),
      h("p", { class: "sub" }, "Este OpenKlock foi configurado com OPENKLOCK_AUTH_TOKEN."),
      h("label", { class: "campo" }, h("span", null, "Token"), campo),
      erro, h("button", { class: "botao", type: "submit" }, "Entrar"));
  }

  // -------------------------------------------------------------------- início

  // Estado real desta instalação, lido de /api/health e /api/meta. Nada aqui é fixo:
  // o que aparece é o que o OpenKlock encontrou ao subir.
  // Situação deste computador, lida de /api/health e /api/meta, em português comum.
  // Na página gravada, mostra o computador onde a auditoria foi feita.
  function estadoInstalacao() {
    var sa = S.saude || {}, rev = sa.review || {}, ia = sa.ai || {}, meta = S.meta || {};
    var formatos = (rev.formats || []).map(function (x) {
      return x === "findings.json" ? "JSON" : (/^markdown$/i.test(x) ? "Markdown" : x.toUpperCase());
    });
    // [estado, título, explicação]; estado: ok, opcional ou atencao
    var itens = [
      ["ok", "Pronto para auditar", (meta.categories || []).length + " categorias e " +
        num(meta.rules_total || 0) + " verificações de segurança."],
      ia.configured
        ? ["ok", "IA conectada", ia.provider_label + (ia.model ? ", modelo " + ia.model : "") +
           ". Cada falha encontrada é confirmada pela leitura do código."]
        : ["opcional", "IA não conectada (opcional)", "A auditoria funciona sem IA. Com IA, " +
           "cada falha encontrada é confirmada pela leitura do código."],
      rev.engine
        ? ["ok", "Revisão extra instalada", "O open-code-review amplia a revisão feita pela IA."]
        : ["opcional", "Revisão extra não instalada (opcional)", "O open-code-review amplia " +
           "a revisão feita pela IA. A versão em Docker já vem com ele."],
      ["ok", "Busca de senhas e chaves", rev.secrets_tool
        ? "Feita com o " + rev.secrets_tool + ", inclusive no histórico do projeto."
        : "Feita pela busca própria do OpenKlock."],
      rev.semantic_tool
        ? ["ok", "Análise semântica do código", "Feita com o " + (rev.semantic_tool ===
            "semgrep" ? "Semgrep" : "Opengrep") + " e as regras do OpenKlock para Python, " +
            "JavaScript, TypeScript, PHP, Java, Go, C# e Ruby."]
        : ["opcional", "Análise semântica não instalada (opcional)", "O Opengrep amplia a " +
           "análise para mais linguagens. A versão em Docker já vem com ele."],
      rev.config_tool
        ? ["ok", "Configuração de infraestrutura", "Dockerfile, Terraform e Kubernetes " +
            "verificados com o Trivy."]
        : ["opcional", "Verificação de infraestrutura não instalada (opcional)", "O Trivy " +
           "verifica Dockerfile, Terraform e Kubernetes. A versão em Docker já vem com ele."],
      rev.git
        ? ["ok", "Auditoria pelo link do GitHub", "Disponível."]
        : ["atencao", "Auditoria pelo link do GitHub indisponível", "Falta o programa git " +
           "neste computador. Use o envio do arquivo .zip."],
      ["ok", "Relatórios", formatos.length ? formatos.join(", ") + "." : "HTML, Markdown e JSON."]
    ];
    var lista = h("ul", { class: "estado-lista" });
    itens.forEach(function (x) {
      lista.appendChild(h("li", { class: x[0] },
        h("span", { class: "st", "aria-hidden": "true" }),
        h("span", null, h("b", null, x[1]), h("small", null, x[2]))));
    });
    return h("section", { class: "painel estado-painel" },
      h("span", { class: "rotulo" }, ESTATICO ? "Onde esta auditoria foi feita" : "Este computador"),
      h("h2", null, ESTATICO ? "Configuração gravada" : "O que está disponível"),
      lista,
      h("p", { class: "pequeno fraco" }, "OpenKlock versão " +
        (meta.version || sa.version || "") + "."));
  }

  function painelIA() {
    var ia = S.saude.ai || {};
    var provedores = (S.meta && S.meta.providers) || [];
    var estado = h("p", { class: "ia-estado" });
    var erro = h("p", { class: "erro pequeno", role: "alert" });
    var form = h("form", { novalidate: true });
    var painel = h("section", { class: "painel", id: "painel-ia" },
      h("span", { class: "rotulo" }, "Inteligência artificial"),
      h("h2", null, ia.configured ? "IA conectada" : "Conectar a IA"), estado, form);

    function pintarEstado() {
      limpar(estado);
      if (ia.configured) {
        estado.appendChild(h("b", null, ia.provider_label));
        estado.appendChild(document.createTextNode(", modelo " + (ia.model || "padrão") +
          (ia.key_end ? ", chave terminada em " + ia.key_end : "") + ". " +
          (ia.source === "interface" ? "A chave está só na memória deste processo."
            : "Configurada pelo ambiente (.env).")));
      } else {
        estado.appendChild(document.createTextNode(
          "Opcional. Com IA, o código é lido arquivo a arquivo e cada indício é confirmado " +
          "ou descartado. Use a sua própria chave."));
      }
    }

    function montar() {
      limpar(form);
      erro.textContent = "";
      if (ia.configured) {
        var seletor = h("select", { "aria-label": "Modelo" },
          h("option", { value: ia.model }, ia.model || "modelo padrão"));
        api("/api/settings/ai/models").then(function (r) {
          (r.models || []).forEach(function (m) {
            if (m.id !== ia.model) seletor.appendChild(h("option", { value: m.id }, m.label));
          });
        }, function () {});
        seletor.addEventListener("change", function () {
          api("/api/settings/ai/model", { method: "POST", body: { model: seletor.value } })
            .then(function (r) { ia = S.saude.ai = r.current; pintarEstado(); desenharTopo(); },
                  function (e) { erro.textContent = e.message; });
        });
        form.appendChild(h("label", { class: "campo" }, h("span", null, "Modelo"), seletor));
        form.appendChild(erro);
        form.appendChild(h("div", { class: "acoes" },
          h("button", { class: "botao sec menor", type: "button", onclick: function () {
            api("/api/settings/ai", { method: "DELETE" }).then(function (r) {
              ia = S.saude.ai = r.current;
              painel.querySelector("h2").textContent =
                ia.configured ? "IA conectada" : "Conectar a IA";
              pintarEstado(); montar(); desenharTopo();
            }, function (e) { erro.textContent = e.message; });
          } }, ia.source === "interface" ? "Desconectar" : "Trocar"),
          h("a", { class: "link", href: rota("auditar") }, "Auditar código")));
        return;
      }
      var escolhas = h("div", { class: "escolhas compacta", role: "radiogroup",
                                "aria-label": "Provedor" });
      provedores.forEach(function (p, i) {
        escolhas.appendChild(h("label", { class: "escolha" },
          h("input", { type: "radio", name: "provedor", value: p.id, checked: i === 0,
                       onchange: ajustar }),
          h("span", null, h("b", null, p.label), h("small", null, p.key_help))));
      });
      var chave = h("input", { type: "password", autocomplete: "off", spellcheck: "false",
                               placeholder: "Cole a chave de API" });
      var campoChave = h("label", { class: "campo" }, h("span", null, "Chave de API"), chave,
        h("span", { class: "dica" }, "Fica só na memória deste processo. Não é gravada em " +
          "disco, não aparece em log e some ao reiniciar."));
      var base = h("input", { type: "url", placeholder: "https://", spellcheck: "false" });
      var modelo = h("input", { type: "text", spellcheck: "false",
                                placeholder: "deixe vazio para escolher automaticamente" });
      var avancado = h("details", { class: "avancado" },
        h("summary", null, "Endereço base e modelo (opcional)"),
        h("label", { class: "campo" }, h("span", null, "Endereço base"), base,
          h("span", { class: "dica" }, "Para serviços compatíveis com a API da OpenAI " +
            "(OpenRouter, Groq, Gemini, DeepSeek) ou para um Ollama em outro endereço.")),
        h("label", { class: "campo" }, h("span", null, "Modelo"), modelo));
      var botao = h("button", { class: "botao", type: "submit" }, "Testar e conectar");

      function escolhido() {
        var m = form.querySelector("input[name=provedor]:checked");
        return m ? m.value : "anthropic";
      }
      function ajustar() {
        var p = provedores.filter(function (x) { return x.id === escolhido(); })[0] || {};
        campoChave.hidden = !p.needs_key;
        base.placeholder = p.default_base || "https://";
      }
      form.onsubmit = function (ev) {
        ev.preventDefault();
        erro.textContent = "";
        botao.disabled = true;
        botao.textContent = "Testando.";
        api("/api/settings/ai", { method: "POST", body: {
          provider: escolhido(), api_key: chave.value.trim(), model: modelo.value.trim(),
          base_url: base.value.trim() } }).then(function (r) {
          chave.value = "";
          ia = S.saude.ai = r.current;
          painel.querySelector("h2").textContent = "IA conectada";
          pintarEstado(); montar(); desenharTopo();
        }, function (e) {
          erro.textContent = e.message;
          botao.disabled = false;
          botao.textContent = "Testar e conectar";
        });
      };
      acrescentar(form, [escolhas, campoChave, avancado, erro, botao]);
      ajustar();
    }

    pintarEstado();
    montar();
    return painel;
  }

  function rotuloEstado(s) {
    return { queued: "na fila", running: "em andamento", done: "concluída", error: "erro",
             cancelled: "cancelada" }[s] || s;
  }

  function resumoSeveridades(counts) {
    var span = h("span", { class: "contagem" });
    var algum = false;
    SEVS.forEach(function (s) {
      if (counts && counts[s]) {
        span.appendChild(h("span", { class: "sev " + s, title: SEV[s] }, String(counts[s])));
        algum = true;
      }
    });
    if (!algum) span.appendChild(h("span", { class: "fraco" }, "nenhum"));
    return span;
  }

  function telaExecucoes() {
    var corpo = h("div", null, h("p", { class: "sub" }, "Carregando."));
    api("/api/scans").then(function (itens) {
      limpar(corpo).appendChild(listaAuditorias(itens));
    }, function (e) { limpar(corpo).appendChild(h("p", { class: "erro" }, e.message)); });
    return h("section", { class: "pagina" },
      h("div", { class: "boas-vindas" }, h("h1", null, "Minhas auditorias"),
        h("p", null, S.saude.history
          ? "As auditorias feitas neste computador. Clique em uma para ver o resultado."
          : "As auditorias desta sessão. Para manter o histórico entre reinícios, defina " +
            "OPENKLOCK_DB (a configuração do Docker já faz isso).")), corpo);
  }

  // ------------------------------------------------------------ auditar código

  function grupoEscolhas(nome, opcoes, atual, aoMudar) {
    var g = h("div", { class: "escolhas", role: "radiogroup" });
    opcoes.forEach(function (o) {
      g.appendChild(h("label", { class: "escolha" },
        h("input", { type: "radio", name: nome, value: o[0], checked: o[0] === atual,
                     onchange: function () { aoMudar(o[0]); } }),
        h("span", null, h("b", null, o[1]), o[2] ? h("small", null, o[2]) : null)));
    });
    return g;
  }

  // Ícones de traço simples, desenhados para o OpenKlock.
  var ICONES = {
    nova: ["M12 5v14", "M5 12h14"],
    lista: ["M9 6h11", "M9 12h11", "M9 18h11", "M4.5 6h.01", "M4.5 12h.01", "M4.5 18h.01"],
    ajustes: ["M4 7h9", "M17 7h3", "M4 17h3", "M11 17h9", "c15 7 2", "c9 17 2"],
    enviar: ["M12 15V4", "M7.5 8.5L12 4l4.5 4.5", "M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"],
    link: ["M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.1 1.1",
           "M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.1-1.1"],
    pasta: ["M3 7.5A2.5 2.5 0 0 1 5.5 5H9l2 2.2h7.5A2.5 2.5 0 0 1 21 9.7v7.8A2.5 2.5 0 0 1 " +
            "18.5 20h-13A2.5 2.5 0 0 1 3 17.5z"],
    escudo: ["M12 3l7.5 3v5.5c0 4.6-3.1 8-7.5 9.5-4.4-1.5-7.5-4.9-7.5-9.5V6z",
             "M8.8 12.2l2.2 2.2 4.4-4.6"],
    ok: ["c12 12 9", "M8.2 12.3l2.6 2.6 5-5.2"],
    sobre: ["c12 12 9", "M12 11v5.5", "M12 7.6h.01"],
    certo: ["M5 12.5l4.5 4.5L19 7.5"], cima: ["M7 14l5-5 5 5"], baixo: ["M7 10l5 5 5-5"],
    barras: ["M5 19v-7", "M12 19V5", "M19 19v-5"], relogio: ["c12 12 8.5", "M12 7.5V12l3 2"],
    folha: ["M7 3.5h7l4 4V19a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 6 19V5A1.5 1.5 0 0 1 7.5 3.5z",
            "M9 12h6", "M9 16h4"]
  };

  function icone(nome) {
    var el = svg("svg", { viewBox: "0 0 24 24", fill: "none", stroke: "currentColor",
                          "stroke-width": "1.9", "stroke-linecap": "round",
                          "stroke-linejoin": "round", "aria-hidden": "true" });
    (ICONES[nome] || []).forEach(function (d) {
      if (d.charAt(0) === "c") {
        var c = d.slice(1).split(" ");
        el.appendChild(svg("circle", { cx: c[0], cy: c[1], r: c[2] }));
      } else {
        el.appendChild(svg("path", { d: d }));
      }
    });
    return el;
  }

  // Lista de auditorias: projeto, contagem por gravidade, situação e data.
  function listaAuditorias(itens) {
    if (!itens || !itens.length) {
      return h("p", { class: "vazio" }, "Nenhuma auditoria ainda. As auditorias feitas " +
               "neste computador aparecem aqui.");
    }
    var lista = h("div", { class: "recentes" });
    itens.forEach(function (x) {
      var total = SEVS.reduce(function (a, s) { return a + ((x.counts || {})[s] || 0); }, 0);
      var pior = SEVS.filter(function (s) { return (x.counts || {})[s]; })[0];
      lista.appendChild(h("a", { class: "recente", href: rota("execucao", x.id) },
        h("span", { class: "nome" }, h("b", null, x.target),
          h("small", null, x.status === "done" ? quandoTexto(x.created_at)
            : rotuloEstado(x.status) + ", " + quandoTexto(x.created_at))),
        x.status !== "done" ? null : h("span", { class: "resultado" }, total
          ? [h("span", null, plural(total, "achado", "achados")), ", ",
             h("span", { class: "sev " + pior }, porGravidade(x.counts))]
          : "nenhum achado")));
    });
    return lista;
  }

  var FEM = { critical: ["crítica", "críticas"], high: ["alta", "altas"],
              medium: ["média", "médias"], low: ["baixa", "baixas"],
              info: ["informativa", "informativas"] };

  // A gravidade mais alta presente: "9 críticas".
  function porGravidade(counts) {
    var s = SEVS.filter(function (k) { return (counts || {})[k]; })[0];
    return s ? plural(counts[s], FEM[s][0], FEM[s][1]) : "";
  }

  // "hoje às 11:46", "ontem às 9:10" ou "em 28/12/2026 às 11:46".
  function quandoTexto(ts) {
    if (!ts) return "";
    var d = new Date(ts * 1000), agora = new Date();
    var hora = d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
    var dia = function (x) { return new Date(x.getFullYear(), x.getMonth(), x.getDate()); };
    var dif = Math.round((dia(agora) - dia(d)) / 86400000);
    return (dif === 0 ? "hoje" : (dif === 1 ? "ontem" : "em " + d.toLocaleDateString("pt-BR"))) +
      " às " + hora;
  }

  // ------------------------------------------------- pasta arrastada vira .zip
  //
  // O servidor recebe um .zip. Quando a pessoa arrasta ou escolhe uma pasta, o próprio
  // navegador monta esse .zip, sem as pastas que a auditoria ignora (bibliotecas, saída de
  // build) e sem arquivos binários. Nada sai do computador: o envio vai para o OpenKlock
  // local.

  var CRC = null;
  function crc32(bytes) {
    if (!CRC) {
      CRC = new Uint32Array(256);
      for (var n = 0; n < 256; n++) {
        var c = n;
        for (var k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
        CRC[n] = c >>> 0;
      }
    }
    var r = 0xFFFFFFFF;
    for (var i = 0; i < bytes.length; i++) r = CRC[(r ^ bytes[i]) & 255] ^ (r >>> 8);
    return (r ^ 0xFFFFFFFF) >>> 0;
  }

  function comprimir(bytes) {
    // Sem suporte à compressão nativa, o arquivo entra no .zip sem comprimir.
    if (typeof CompressionStream === "undefined" || !bytes.length) return Promise.resolve(null);
    try {
      var fluxo = new Blob([bytes]).stream().pipeThrough(new CompressionStream("deflate-raw"));
      return new Response(fluxo).arrayBuffer().then(function (b) { return new Uint8Array(b); },
                                                    function () { return null; });
    } catch (x) { return Promise.resolve(null); }
  }

  // [{caminho, arquivo}] -> Blob com o .zip
  function montarZip(itens, aoAvancar) {
    var partes = [], central = [], pos = 0, texto = new TextEncoder();
    function cabecalho(tam, valores) {
      var v = new DataView(new ArrayBuffer(tam)), p = 0;
      valores.forEach(function (x) {
        if (x[0] === 2) v.setUint16(p, x[1], true); else v.setUint32(p, x[1], true);
        p += x[0];
      });
      return new Uint8Array(v.buffer);
    }
    function incluir(i) {
      if (i >= itens.length) {
        var inicio = pos, tam = 0;
        central.forEach(function (c) { partes.push(c); tam += c.length; });
        var n = central.length / 2;
        partes.push(cabecalho(22, [[4, 0x06054b50], [2, 0], [2, 0], [2, n], [2, n], [4, tam],
                                   [4, inicio], [2, 0]]));
        return Promise.resolve(new Blob(partes, { type: "application/zip" }));
      }
      return itens[i].arquivo.arrayBuffer().then(function (b) {
        var bruto = new Uint8Array(b);
        return comprimir(bruto).then(function (menor) {
          var usa = menor && menor.length < bruto.length;
          var dados = usa ? menor : bruto, nome = texto.encode(itens[i].caminho);
          // 0x0800: nome em UTF-8. Data fixa (1º de janeiro de 1980): não interessa aqui.
          var comum = [[2, 20], [2, 0x0800], [2, usa ? 8 : 0], [2, 0], [2, 33],
                       [4, crc32(bruto)], [4, dados.length], [4, bruto.length],
                       [2, nome.length], [2, 0]];
          partes.push(cabecalho(30, [[4, 0x04034b50]].concat(comum)), nome, dados);
          central.push(cabecalho(46, [[4, 0x02014b50], [2, 20]].concat(comum,
            [[2, 0], [2, 0], [2, 0], [4, 0], [4, pos]])), nome);
          pos += 30 + nome.length + dados.length;
        });
      }, function () { /* arquivo ilegível (sem permissão): fica de fora */ })
        .then(function () {
          if (aoAvancar && i % 25 === 0) aoAvancar(i + 1, itens.length);
          return incluir(i + 1);
        });
    }
    return incluir(0);
  }

  function filtroDePasta() {
    var rev = (S.saude || {}).review || {}, dirs = {}, exts = {};
    (rev.ignored_dirs || ["node_modules", ".git"]).forEach(function (d) { dirs[d] = true; });
    (rev.binary_ext || []).forEach(function (x) { exts[x] = true; });
    return {
      pasta: function (nome) { return !dirs[nome]; },
      arquivo: function (nome, tamanho) {
        var p = nome.lastIndexOf(".");
        return nome !== ".DS_Store" && tamanho <= 5000000 &&
          !(p > 0 && exts[nome.slice(p).toLowerCase()]);
      }
    };
  }

  // Percorre uma pasta arrastada (API de entradas do navegador).
  function lerPastaArrastada(raiz) {
    var filtro = filtroDePasta(), itens = [], fora = 0;
    function listar(dir) {
      var leitor = dir.createReader(), tudo = [];
      return new Promise(function (ok, falha) {
        (function mais() {
          leitor.readEntries(function (lote) {
            if (!lote.length) { ok(tudo); return; }
            tudo = tudo.concat(lote);
            mais();
          }, falha);
        })();
      });
    }
    function percorrer(dir, prefixo) {
      return listar(dir).then(function (entradas) {
        return entradas.reduce(function (antes, en) {
          return antes.then(function () {
            if (en.isDirectory) {
              if (filtro.pasta(en.name)) return percorrer(en, prefixo + en.name + "/");
              fora++;
              return null;
            }
            return new Promise(function (ok) {
              en.file(function (a) {
                if (filtro.arquivo(a.name, a.size)) {
                  itens.push({ caminho: prefixo + a.name, arquivo: a });
                } else fora++;
                ok();
              }, function () { fora++; ok(); });
            });
          });
        }, Promise.resolve());
      });
    }
    return percorrer(raiz, raiz.name + "/").then(function () {
      return { nome: raiz.name, itens: itens, fora: fora };
    });
  }

  // Pasta escolhida pelo botão: o navegador entrega a lista pronta, com o caminho relativo.
  function lerPastaEscolhida(arquivos) {
    var filtro = filtroDePasta(), itens = [], fora = 0, nome = "";
    Array.prototype.forEach.call(arquivos, function (a) {
      var caminho = a.webkitRelativePath || a.name, partes = caminho.split("/");
      nome = nome || partes[0];
      var dentro = partes.slice(1, -1).every(filtro.pasta);
      if (dentro && filtro.arquivo(a.name, a.size)) itens.push({ caminho: caminho, arquivo: a });
      else fora++;
    });
    return { nome: nome, itens: itens, fora: fora };
  }

  // ------------------------------------------------------------- nova auditoria

  // A tela inicial é a própria ferramenta: soltar a pasta ou colar o link, confirmar a
  // autorização e iniciar. As opções técnicas ficam em "Mais opções".
  function telaNova() {
    var f = { kind: "upload", depth: "completa", alvo: "tudo", upload: null, enviando: false };
    var rev = S.saude.review || {}, prof = S.saude.depths || {}, ia = S.saude.ai || {};
    var erro = h("p", { class: "erro", role: "alert" });
    var url = h("input", { type: "url", id: "repo", spellcheck: "false",
                           placeholder: "https://github.com/empresa/projeto" });
    var ref = h("input", { type: "text", placeholder: "padrão do repositório",
                           spellcheck: "false" });
    var token = h("input", { type: "password", autocomplete: "off", spellcheck: "false",
                             placeholder: "somente para repositório privado" });
    var pasta = h("select", null, h("option", { value: "" }, "Carregando."));
    var arquivoZip = h("input", { type: "file", accept: ".zip,application/zip",
                                  class: "escondido", tabindex: "-1", "aria-hidden": "true" });
    var arquivoPasta = h("input", { type: "file", webkitdirectory: true, class: "escondido",
                                    tabindex: "-1", "aria-hidden": "true" });
    var base = h("input", { type: "text", value: "main", spellcheck: "false" });
    var dono = h("input", { type: "text", placeholder: "Ex.: Minha Empresa Ltda." });
    var autorizo = h("input", { type: "checkbox" });
    var motor = h("input", { type: "checkbox", checked: true });
    var historico = h("input", { type: "checkbox" });
    var previa = h("div", { class: "previa" });
    var botao = h("button", { class: "botao grande", type: "submit" }, "Iniciar auditoria");
    var botaoPrevia = h("button", { class: "link", type: "button" },
                        "Ver o que será lido, sem gastar tokens");

    // Área de soltar
    var titulo = h("b", { "aria-live": "polite" }), texto = h("span");
    var soltar = h("div", { class: "soltar" }, icone("enviar"), titulo, texto,
      h("span", { class: "soltar-botoes" },
        h("button", { type: "button", class: "botao sec",
                      onclick: function () { arquivoPasta.click(); } }, "Escolher pasta"),
        h("button", { type: "button", class: "botao sec",
                      onclick: function () { arquivoZip.click(); } }, "Escolher .zip")),
      arquivoZip, arquivoPasta);

    function mostrar(estado, t, x) {
      soltar.classList.toggle("pronto", estado === "pronto");
      soltar.classList.toggle("falhou", estado === "erro");
      soltar.replaceChild(icone(estado === "pronto" ? "ok" : "enviar"), soltar.firstChild);
      titulo.textContent = t;
      texto.textContent = x;
    }
    mostrar("", "Arraste a pasta ou o .zip do projeto", "ou escolha no computador");

    function enviar(blob, nome, fora) {
      var maxMb = rev.upload_max_mb || 100;
      if (blob.size > maxMb * 1024 * 1024) {
        mostrar("erro", "Projeto grande demais", "O limite é de " + num(maxMb) + " MB. " +
                "Apague pastas que não são código, como node_modules, dist, build e .git.");
        return Promise.resolve();
      }
      if (blob.size === 0) {
        mostrar("erro", "Arquivo vazio", "Esse .zip não tem conteúdo. Gere o arquivo de novo " +
                "e envie outra vez.");
        return Promise.resolve();
      }
      mostrar("", "Lendo " + nome.replace(/\.zip$/i, ""), "Leva poucos segundos.");
      return api("/api/review/upload", { method: "POST", bruto: blob, cabecalhos: {
        "Content-Type": "application/zip", "X-Filename": encodeURIComponent(nome) } })
        .then(function (r) {
          var ignorados = (r.skipped || 0) + (fora || 0);
          f.upload = r.upload_id;
          mostrar("pronto", nome.replace(/\.zip$/i, "") + " pronto para auditar",
            plural(r.files, "arquivo", "arquivos") + (ignorados ? ", " +
              plural(ignorados, "item ignorado", "itens ignorados") +
              " (bibliotecas, imagens e saída de build)" : "") + ".");
        }, function (e) { mostrar("erro", "Não foi possível enviar", e.message); });
    }

    function receber(tarefa) {
      f.kind = "upload";
      f.upload = null;
      f.enviando = true;
      erro.textContent = "";
      ajustar();
      tarefa().then(null, function () {
        mostrar("erro", "Não foi possível ler a pasta", "Compacte a pasta em .zip e envie o " +
                "arquivo.");
      }).then(function () { f.enviando = false; });
    }

    function receberPasta(lida) {
      if (!lida.itens.length) {
        mostrar("erro", "Nenhum arquivo de código nessa pasta", "Confira se escolheu a pasta " +
                "do projeto.");
        return Promise.resolve();
      }
      return montarZip(lida.itens, function (n, total) {
        mostrar("", "Lendo " + lida.nome, num(n) + " de " + num(total) + " arquivos.");
      }).then(function (blob) { return enviar(blob, lida.nome + ".zip", lida.fora); });
    }

    function receberArquivo(a) {
      if (!a) return;
      if (!/\.zip$/i.test(a.name)) {
        f.upload = null;
        mostrar("erro", "Esse arquivo não é .zip", "Arraste a pasta inteira do projeto ou um " +
                "arquivo .zip.");
        return;
      }
      receber(function () { return enviar(a, a.name, 0); });
    }

    arquivoZip.addEventListener("change", function () {
      receberArquivo(arquivoZip.files && arquivoZip.files[0]);
      arquivoZip.value = "";
    });
    arquivoPasta.addEventListener("change", function () {
      if (!arquivoPasta.files || !arquivoPasta.files.length) return;
      var lida = lerPastaEscolhida(arquivoPasta.files);
      arquivoPasta.value = "";
      receber(function () { return receberPasta(lida); });
    });
    ["dragenter", "dragover"].forEach(function (t) {
      soltar.addEventListener(t, function (ev) { ev.preventDefault(); soltar.classList.add("sobre"); });
    });
    ["dragleave", "drop"].forEach(function (t) {
      soltar.addEventListener(t, function () { soltar.classList.remove("sobre"); });
    });
    soltar.addEventListener("drop", function (ev) {
      ev.preventDefault();
      var dt = ev.dataTransfer, item = dt && dt.items && dt.items[0], entrada = null;
      try { entrada = item && item.webkitGetAsEntry && item.webkitGetAsEntry(); } catch (e) {}
      if (entrada && entrada.isDirectory) {
        receber(function () {
          mostrar("", "Lendo " + entrada.name, "Leva poucos segundos.");
          return lerPastaArrastada(entrada).then(receberPasta);
        });
        return;
      }
      receberArquivo(dt && dt.files && dt.files[0]);
    });

    function origem() {
      if (f.kind === "git") {
        return { kind: "git", url: url.value.trim(), ref: ref.value.trim(),
                 token: token.value.trim() };
      }
      if (f.kind === "local") return { kind: "local", path: pasta.value };
      return { kind: "upload", upload_id: f.upload || "" };
    }

    // Vale a última origem em que a pessoa mexeu.
    url.addEventListener("input", function () {
      f.kind = url.value.trim() ? "git" : "upload";
      ajustar();
    });
    var usarLocal = h("input", { type: "checkbox", onchange: function () {
      f.kind = usarLocal.checked ? "local" : (url.value.trim() ? "git" : "upload");
      ajustar();
    } });

    var blocoBase = h("label", { class: "campo" },
      h("span", null, "Comparar com (branch, tag ou commit de base)"), base);
    var opcoesAlvo = grupoEscolhas("alvo", [
      ["tudo", "O projeto inteiro", "Todos os arquivos de código."],
      ["diff", "Somente as mudanças", "Arquivos alterados em relação a uma base, como em " +
        "um pull request."]], f.alvo, function (v) { f.alvo = v; ajustar(); });
    var opDiff = opcoesAlvo.children[1];
    var linhaHistorico = h("label", { class: "marcar" }, historico,
      h("span", null, "Procurar senhas e chaves também no histórico do git",
        h("span", { class: "dica" }, "Baixa o histórico completo. Exige o gitleaks.")));
    var blocoGit = h("div", { class: "git-extra" },
      h("label", { class: "campo" }, h("span", null, "Token de acesso (repositório privado)"),
        token, h("span", { class: "dica" }, "Usado só para baixar o código. Não é gravado nem " +
          "aparece no relatório.")),
      h("label", { class: "campo" }, h("span", null, "Branch, tag ou commit"), ref),
      linhaHistorico);
    var blocoLocal = h("label", { class: "campo" }, h("span", null, "Pasta"), pasta,
      h("span", { class: "dica" }, "Pastas dentro de " + (rev.workspace || "workspace") +
        (S.saude.docker ? ", a pasta indicada em OPENKLOCK_CODE_DIR."
          : ". Para usar outra, defina OPENKLOCK_WORKSPACE.")));

    function ajustar() {
      usarLocal.checked = f.kind === "local";
      blocoLocal.hidden = f.kind !== "local";
      blocoGit.hidden = f.kind !== "git";
      soltar.classList.toggle("inativo", f.kind !== "upload");
      opDiff.hidden = f.kind === "upload";
      if (opDiff.hidden && f.alvo === "diff") {
        f.alvo = "tudo";
        opcoesAlvo.querySelector("input[value=tudo]").checked = true;
      }
      blocoBase.hidden = f.alvo !== "diff";
      botaoPrevia.hidden = f.kind === "git";
      limpar(previa);
      erro.textContent = "";
    }

    api("/api/workspace").then(function (w) {
      limpar(pasta);
      if (w.root_is_project) pasta.appendChild(h("option", { value: "" },
        "(a própria pasta de trabalho)"));
      (w.folders || []).forEach(function (p) {
        pasta.appendChild(h("option", { value: p.name }, p.name + (p.git ? " (git)" : "")));
      });
      if (!pasta.options.length) {
        pasta.appendChild(h("option", { value: "" }, "nenhuma pasta encontrada"));
      }
    }, function () { limpar(pasta).appendChild(h("option", { value: "" }, "indisponível")); });

    botaoPrevia.addEventListener("click", function () {
      limpar(previa).appendChild(h("p", { class: "sub" }, "Analisando."));
      api("/api/review/preview", { method: "POST",
        body: { source: origem(), depth: f.depth } }).then(function (p) {
        limpar(previa);
        previa.appendChild(h("p", null,
          plural(p.files_total, "arquivo", "arquivos") + ", " + num(p.lines) + " linhas, " +
          plural(p.candidates, "indício", "indícios") + " na busca por padrões. Stack: " +
          p.stack_summary + "."));
        previa.appendChild(h("p", { class: "sub" },
          "Com IA, seriam lidos " + plural(p.selected.length, "arquivo", "arquivos") +
          " (cerca de " + num(p.estimated_tokens) + " tokens de entrada)" +
          (p.left_out ? "; " + num(p.left_out) + " ficam de fora nesta profundidade." : ".")));
        var corpo = h("tbody");
        p.selected.slice(0, 12).forEach(function (s) {
          corpo.appendChild(h("tr", null, h("td", { class: "mono" }, s.path),
            h("td", { class: "pequeno sub" }, s.reasons.join(", ")),
            h("td", { class: "num pequeno" }, num(s.tokens))));
        });
        previa.appendChild(h("div", { class: "rolavel" }, h("table", { class: "lista" },
          h("thead", null, h("tr", null, h("th", null, "Arquivo"), h("th", null, "Motivo"),
            h("th", { class: "num" }, "Tokens"))), corpo)));
        if (p.selected.length > 12) {
          previa.appendChild(h("p", { class: "pequeno fraco" },
            "E mais " + num(p.selected.length - 12) + "."));
        }
      }, function (e) { limpar(previa).appendChild(h("p", { class: "erro" }, e.message)); });
    });

    var avancado = h("details", { class: "avancado" },
      h("summary", null, "Mais opções"),
      h("div", { class: "avancado-corpo" },
      h("label", { class: "campo" },
        h("span", null, "Nome da empresa ou do projeto"), dono,
        h("span", { class: "dica" }, "Aparece na capa do relatório como proprietário do código.")),
      h("label", { class: "marcar" }, usarLocal,
        h("span", null, "Usar um projeto da pasta de trabalho deste computador")),
      blocoLocal,
      h("span", { class: "campo-titulo" }, "O que revisar"),
      opcoesAlvo, blocoBase,
      h("span", { class: "campo-titulo" }, "Profundidade da leitura com IA"),
      grupoEscolhas("prof", [
        ["rapida", "Rápida", "A IA lê até " + ((prof.rapida || {}).max_files || 15) +
          " arquivos."],
        ["completa", "Completa (recomendada)", "A IA lê até " +
          ((prof.completa || {}).max_files || 40) + " arquivos e analisa o projeto como um " +
          "todo."],
        ["profunda", "Profunda", "A IA lê até " + ((prof.profunda || {}).max_files || 120) +
          " arquivos. Mais tempo e mais tokens."]], f.depth,
        function (v) { f.depth = v; limpar(previa); }),
      h("label", { class: "marcar" }, motor,
        h("span", null, "Usar também o motor open-code-review",
          h("span", { class: "dica" }, rev.engine
            ? "Mais cobertura, mais tokens. Os segredos são censurados antes da leitura."
            : "Não instalado neste computador (a imagem Docker já traz). A etapa será " +
              "pulada."))),
      h("p", null, botaoPrevia), previa));

    var form = h("form", { class: "nova", novalidate: true, onsubmit: function (ev) {
      ev.preventDefault();
      erro.textContent = "";
      if (f.kind === "upload" && !f.upload) {
        erro.textContent = f.enviando ? "O projeto ainda está sendo lido. Aguarde a confirmação."
          : "Arraste a pasta do projeto ou cole o link do repositório.";
        return;
      }
      if (!autorizo.checked) {
        erro.textContent = "Marque a confirmação de que o código é seu ou de que você tem " +
          "autorização para auditá-lo.";
        autorizo.focus();
        return;
      }
      botao.disabled = true;
      api("/api/review", { method: "POST", body: {
        source: origem(), diff_base: f.alvo === "diff" ? base.value.trim() : "",
        owner: dono.value.trim(), authorized: true, depth: f.depth,
        engine: motor.checked ? "auto" : "off", history: f.kind === "git" && historico.checked } })
        .then(function (r) { token.value = ""; ir("execucao", r.scan_id); },
              function (e) { erro.textContent = e.message; botao.disabled = false; });
    } },
      h("h1", null, "Qual projeto vamos auditar?"),
      h("p", { class: "intro" }, ia.configured
        ? "A análise roda no seu computador. Com a IA ligada, trechos do código vão para " +
          (ia.provider_label || "o provedor") + ", com as senhas censuradas."
        : "A análise roda no seu computador. O código não sai dele enquanto a IA estiver " +
          "desligada."),
      soltar,
      h("label", { class: "campo ou-link", for: "repo" },
        h("span", null, "Ou cole o link do repositório"), url),
      blocoGit,
      h("label", { class: "marcar" }, autorizo,
        h("span", null, "O código é meu ou tenho autorização do responsável para auditá-lo.")),
      erro,
      h("div", { class: "iniciar" }, botao,
        h("span", { class: "fraco" }, "Leva de segundos a poucos minutos. O código não é " +
          "alterado.")),
      avancado);

    var recentes = h("section", { class: "ultimas" });
    api("/api/scans").then(function (itens) {
      itens = (itens || []).filter(function (x) { return x.mode === "review"; });
      if (!itens.length) return;
      recentes.appendChild(h("h2", null, itens.length === 1 ? "Última auditoria"
        : "Últimas auditorias"));
      recentes.appendChild(listaAuditorias(itens.slice(0, 3)));
      if (itens.length > 3) {
        recentes.appendChild(h("a", { class: "link", href: rota("execucoes") },
                               "Ver todas as " + num(itens.length)));
      }
    }, function () {});
    ajustar();
    return h("div", { class: "centro" }, form, recentes);
  }

  // Limites e responsabilidade: o que a auditoria não garante e de quem é cada parte.
  var LIMITES = [
    ["Análise pontual.", "Verifica o código no momento em que você roda. Alterações feitas " +
      "depois não são verificadas."],
    ["Não garante que o projeto é seguro.", "Uma auditoria sem falhas não prova a ausência " +
      "de falhas. Ferramentas automáticas deixam passar erros de lógica de negócio e de " +
      "configuração do servidor."],
    ["Não testa a aplicação no ar.", "Lê apenas o código. Não substitui um teste de " +
      "intrusão feito por profissionais."],
    ["Revise antes de corrigir.", "O resultado pode trazer alarmes falsos. Sem IA, a maior " +
      "parte dos achados é indício e precisa de confirmação."],
    ["O seu código não é alterado.", "O OpenKlock só lê. A correção é decisão e " +
      "responsabilidade de quem desenvolve o projeto."],
    ["Use só com autorização.", "Audite apenas código seu ou de quem autorizou. O uso da " +
      "ferramenta é responsabilidade de quem a executa."],
    ["Privacidade.", "O código fica neste computador. Só é enviado à IA que você conectar, " +
      "conforme as regras do provedor escolhido."],
    ["Sem garantia.", "Software gratuito, fornecido no estado em que se encontra, " +
      "sem garantia de qualquer tipo."]];

  function telaSobre() {
    var meta = S.meta || {}, v = (S.saude || {}).version || meta.version || "";
    var limites = h("ul", { class: "limites-lista" });
    LIMITES.forEach(function (x) {
      limites.appendChild(h("li", null, h("b", null, x[0]), " " + x[1]));
    });
    var cats = h("ol", { class: "categorias" });
    (meta.categories || []).forEach(function (c) {
      cats.appendChild(h("li", null,
        h("span", { class: "n" }, (c.number < 10 ? "0" : "") + c.number),
        h("b", null, c.name), h("small", null, c.beginner)));
    });
    var repo = /^https:\/\/github\.com\//.test(meta.repo || "") ? meta.repo : "";
    return h("div", { class: "sobre" },
      h("div", { class: "boas-vindas" },
        h("h1", null, "Sobre o OpenKlock"),
        h("p", null, "Ferramenta gratuita que audita o código de um projeto em busca " +
          "de falhas de segurança. Roda no seu computador e explica cada falha em português, " +
          "com o que fazer para corrigir.")),
      h("section", { class: "painel bloco-sobre" },
        h("h2", null, "Como funciona"),
        h("ol", { class: "passos-sobre" },
          h("li", null, h("b", null, "Você envia o código."), " Arquivo .zip, link do " +
            "repositório ou uma pasta deste computador."),
          h("li", null, h("b", null, "O OpenKlock procura falhas."), " Verifica 14 " +
            "categorias de falha, procura senhas e chaves esquecidas no código e confere " +
            "bibliotecas com vulnerabilidade conhecida. Com IA conectada, cada indício é " +
            "confirmado ou descartado pela leitura do código."),
          h("li", null, h("b", null, "Você recebe o resultado."), " Lista de falhas por " +
            "gravidade, com arquivo, linha, explicação e correção, e o relatório em PDF, " +
            "Word e outros formatos."))),
      h("section", { class: "painel bloco-sobre limites-painel" },
        h("h2", null, "Limites e responsabilidade"),
        h("p", { class: "limites-intro" }, "Leia antes de usar o resultado para tomar " +
          "decisões."),
        limites),
      cats.children.length ? h("section", { class: "painel bloco-sobre" },
        h("h2", null, "O que é verificado"),
        h("p", { class: "sub" }, "As 14 categorias de falha, com a explicação para quem " +
          "está começando."),
        cats) : null,
      h("section", { class: "painel bloco-sobre" },
        h("h2", null, "Licença"),
        h("p", null, "O OpenKlock é gratuito e tem o código-fonte público, sob a licença " +
          "PolyForm Shield 1.0.0. Você pode usar, estudar, modificar e compartilhar, inclusive " +
          "na sua empresa. Não pode vender o OpenKlock nem oferecer um produto que concorra " +
          "com ele. O texto completo está no arquivo LICENSE do repositório."),
        h("p", null, "Criado e mantido por Igor Doin, pesquisador de cibersegurança."),
        h("p", { class: "pequeno fraco" }, "Versão " + v + "."),
        repo ? h("a", { class: "botao sec menor", href: repo, target: "_blank",
                        rel: "noopener noreferrer" }, "Ver o código no GitHub") : null));
  }

  // ------------------------------------------------------------- configurações

  function telaConfig() {
    return h("section", null,
      h("div", { class: "boas-vindas" },
        h("h1", null, "Configurações"),
        h("p", null, "Conecte uma IA (opcional) e confira o que está instalado neste " +
          "computador.")),
      h("div", { class: "config" }, painelIA(),
        estadoInstalacao()));
  }

  // ------------------------------------------------------------------ execução

  function novaExecucao(id) {
    return { id: id, mode: "review", target: "", stages: [], indice: {}, findings: [], logs: [],
             tempo: [], surface: {}, stack: null, files: [], usage: {}, summary: "",
             status: "running", error: "", progress: 0, inicio: Date.now(), fim: 0,
             aba: (S.exec && S.exec.id === id && S.exec.aba) || S.rota.secao || "visao",
             filtro: (S.exec && S.exec.id === id && S.exec.filtro) || novoFiltro(),
             aberto: (S.exec && S.exec.id === id && S.exec.aberto) || "",
             scan: null, conversa: (S.exec && S.exec.id === id && S.exec.conversa) || [],
             sujo: {}, tentativas: 0, terminou: false, dom: null, tempoDesenhado: 0,
             logsDesenhados: 0, final: false };
  }

  function encerrarExecucao() {
    if (S.fluxo) { S.fluxo.fechar(); S.fluxo = null; }
    if (S.relogio) { clearInterval(S.relogio); S.relogio = null; }
    S.exec = null;
  }

  function conectar(id) {
    if (S.fluxo) S.fluxo.fechar();
    var anterior = S.exec;
    S.exec = novaExecucao(id);
    if (anterior && anterior.id === id) S.exec.tentativas = anterior.tentativas;
    S.fluxo = abrirFluxo(id, aoEvento, function () {
      var e = S.exec;
      if (!e || e.id !== id || e.terminou) return;
      // A conexão caiu no meio: tenta de novo (o servidor reenvia tudo desde o início).
      if (e.tentativas < 5) {
        e.tentativas++;
        setTimeout(function () { if (S.exec && S.exec.id === id) { conectar(id); montarExec(); } },
                   1200);
      } else {
        e.status = "error";
        e.error = "A conexão com o OpenKlock foi perdida. Confira se ele continua " +
                  "aberto e recarregue a página.";
        marcar("topo");
      }
    });
  }

  function marcar() {
    var e = S.exec;
    if (!e) return;
    for (var i = 0; i < arguments.length; i++) e.sujo[arguments[i]] = true;
    if (!e.quadro) {
      e.quadro = true;
      (window.requestAnimationFrame || setTimeout)(function () {
        if (S.exec !== e) return;
        e.quadro = false;
        atualizarExec();
      });
    }
  }

  function aoEvento(ev) {
    var e = S.exec;
    if (!e) return;
    var t = ev.t || 0;
    // Ao abrir uma auditoria já em curso, o relógio começa de quando ela começou.
    if (!ESTATICO && !e.terminou && t) e.inicio = Math.min(e.inicio, Date.now() - t * 1000);
    switch (ev.type) {
      case "meta":
        e.mode = ev.mode; e.target = ev.target;
        e.grupos = (ev.groups || []).filter(function (g) {
          return g && typeof g[0] === "number" && typeof g[1] === "string";
        });
        e.stages = (ev.stages || []).map(function (n) {
          return { name: n, state: "", count: null, unit: "" };
        });
        e.indice = {};
        e.stages.forEach(function (s, i) { e.indice[s.name] = i; });
        marcar("topo", "etapas", "visao", "abas");
        break;
      case "stage":
        var i = e.indice[ev.name];
        if (i === undefined) {
          i = e.stages.length;
          e.indice[ev.name] = i;
          e.stages.push({ name: ev.name, state: "", count: null, unit: "" });
        }
        e.stages[i].state = ev.state;
        if (ev.count !== null && ev.count !== undefined) e.stages[i].count = ev.count;
        e.stages[i].unit = ev.unit || "";
        if (ev.state !== "start") {
          e.tempo.push({ t: t, tipo: "etapa", quem: ev.state === "skipped" ? "pulada"
            : "concluída", texto: ev.name + (ev.count ? " (" + ev.count + ")" : "") });
        }
        marcar("etapas", "visao", "tempo");
        break;
      case "log":
        e.logs.push({ t: t, tool: ev.tool, message: ev.message, kind: ev.kind });
        e.tempo.push({ t: t, tipo: "msg", quem: ev.tool, texto: ev.message,
                       hit: ev.kind === "hit" });
        marcar("tempo", "atividade");
        break;
      case "progress":
        e.progress = ev.value; marcar("topo");
        break;
      case "surface":
        e.surface = ev.surface || {}; marcar("visao");
        break;
      case "stack":
        e.stack = ev.stack; marcar("visao");
        break;
      case "files":
        e.files = ev.files || []; marcar("arquivos", "abas");
        break;
      case "usage":
        e.usage = ev.usage || {}; marcar("visao");
        break;
      case "extra":
        if (["project_map", "guides", "coverage", "threat_model"].indexOf(ev.key) >= 0) {
          e[ev.key] = ev.value; marcar("mapa", "ameacas", "abas");
        }
        break;
      case "finding":
        e.findings.push(ev.finding);
        e.tempo.push({ t: t, tipo: "achado", quem: SEV[ev.finding.severity],
                       texto: ev.finding.title + "  " + (ev.finding.url || ""),
                       sev: ev.finding.severity });
        marcar("achados", "visao", "abas", "tempo", "arquivos");
        break;
      case "replace":
        e.findings = ev.findings || [];
        e.final = true;
        e.tempo.push({ t: t, tipo: "etapa", quem: "consolidado",
                       texto: plural(e.findings.length, "achado", "achados") +
                              " após a triagem" });
        marcar("achados", "visao", "abas", "tempo", "arquivos");
        break;
      case "summary":
        e.summary = ev.text || ""; marcar("visao");
        break;
      case "done":
        e.status = ev.status || "done";
        e.error = ev.error || "";
        e.terminou = true;
        e.fim = Date.now();
        if (e.status === "done") e.progress = 100;
        api("/api/scan/" + e.id).then(function (scan) {
          if (S.exec !== e) return;
          e.scan = scan;
          // A cópia do servidor traz a situação de cada achado (corrigido, alarme falso).
          e.findings = scan.findings || e.findings;
          if (scan.created_at && scan.finished_at) {
            e.duracaoReal = scan.finished_at - scan.created_at;
          }
          marcar("topo", "abas", "visao", "relatorio", "mapa", "ameacas", "achados", "arquivos");
        }, function () {});
        marcar("topo", "etapas", "visao", "relatorio", "abas");
        break;
      case "end":
        e.terminou = true;
        if (e.status === "running") {
          // Fim sem conclusão: execução desconhecida ou interrompida ao fechar o OpenKlock.
          e.status = "error";
          e.error = "Esta auditoria não foi concluída. Ela não existe mais ou foi " +
            "interrompida porque o OpenKlock foi fechado. Inicie uma nova auditoria.";
          e.fim = Date.now();
          marcar("topo", "etapas", "visao", "relatorio", "abas");
        }
        break;
    }
  }

  function telaExecucao() {
    var id = S.rota.arg;
    if (!id) { ir("execucoes"); return; }
    if (!S.exec || S.exec.id !== id) conectar(id);
    S.exec.aba = S.rota.secao;
    montarExec();
  }

  function montarExec() {
    var e = S.exec, main = limpar(document.getElementById("conteudo"));
    e.dom = { cab: h("header", { class: "cab" }), painel: h("div", { class: "secao-painel" }) };
    if (ESTATICO) {
      main.appendChild(h("p", { class: "aviso" }, "Auditoria real, gravada: os eventos " +
        "são reproduzidos na ordem em que aconteceram. Para auditar o seu código, rode o " +
        "OpenKlock no seu computador."));
    }
    main.appendChild(e.dom.cab);
    main.appendChild(e.dom.painel);
    e.tempoDesenhado = 0;
    e.logsDesenhados = 0;
    e.painelDe = "";
    e.sujo = { topo: true, abas: true };
    e.sujo[e.aba] = true;
    atualizarExec();
    if (S.relogio) clearInterval(S.relogio);
    S.relogio = setInterval(function () {
      if (S.exec && !S.exec.terminou) { S.exec.sujo.topo = true; atualizarExec(); }
    }, 1000);
  }

  // Com a auditoria em andamento, a visão geral é a tela de progresso.
  function telaDaSecao(e) {
    return e.aba === "visao" && !e.terminou ? "andamento" : e.aba;
  }

  function atualizarExec() {
    var e = S.exec;
    if (!e || !e.dom) return;
    var sujo = e.sujo, tela = telaDaSecao(e);
    e.sujo = {};
    if (sujo.topo || sujo.abas) desenharCabecalho(e, tela);
    if (sujo.abas) desenharTopo();
    var mudou = e.painelDe !== tela;
    if (mudou) {
      limpar(e.dom.painel);
      e.painelDe = tela;
      e.tempoDesenhado = 0;
      e.logsDesenhados = 0;
    }
    if (tela === "andamento") {
      if (mudou || sujo.topo || sujo.etapas || sujo.visao) abaAndamento(e, e.dom.painel, mudou);
      return;
    }
    var suja = sujo[tela] || (tela === "registro" && (sujo.tempo || sujo.atividade || sujo.etapas));
    if (mudou || suja) {
      ({ visao: abaVisao, achados: abaAchados, arquivos: abaArquivos, registro: abaRegistro,
         relatorio: abaRelatorio, assistente: abaAssistente, mapa: abaMapa, ameacas: abaAmeacas
       })[tela](e, e.dom.painel, mudou);
    }
  }

  // Cabeçalho de cada seção: na visão geral, o projeto; nas demais, a seção.
  function desenharCabecalho(e, tela) {
    document.title = (e.target ? e.target + " | " : "") + "OpenKlock";
    var assinatura = [tela, e.target, e.status, e.terminou, e.duracaoReal, !!e.scan].join("|");
    if (e.cabecalho === assinatura && e.dom.cab.firstChild) return;
    e.cabecalho = assinatura;
    var cab = limpar(e.dom.cab);
    cab.hidden = tela === "andamento";
    if (cab.hidden) return;
    var projeto = e.target || (e.terminou ? "Auditoria não encontrada" : "Carregando.");
    if (tela !== "visao") {
      cab.appendChild(h("div", null, h("h1", null, TITULOS[tela]),
        h("p", null, projeto + (e.terminou ? "" : ", auditoria em andamento"))));
      // No celular, o item Projeto da barra reúne quatro seções; aqui se troca entre elas.
      var irmas = [["mapa", "Mapa"], ["ameacas", "Ameaças"], ["arquivos", "Arquivos"],
                   ["registro", "Registro"]];
      if (irmas.some(function (x) { return x[0] === tela; })) {
        cab.appendChild(h("nav", { class: "sub-celular", "aria-label": "Seções do projeto" },
          irmas.map(function (x) {
            return h("a", { href: rota("execucao", e.id, x[0]),
                            "aria-current": x[0] === tela ? "page" : null }, x[1]);
          })));
      }
      return;
    }
    var texto = [];
    if (e.status === "done") {
      var inicio = e.scan && e.scan.created_at;
      texto.push("Auditado" + (inicio ? " " + quandoTexto(inicio) : "") +
        (e.duracaoReal !== undefined ? ", em " + duracaoTexto(e.duracaoReal) : "") + ".");
      var n = (e.surface || {}).files || (e.scan || {}).files_total;
      if (n) texto.push(plural(n, "arquivo.", "arquivos."));
    } else if (e.status === "cancelled") texto.push("Auditoria cancelada antes do fim.");
    else texto.push("Auditoria não concluída.");
    cab.appendChild(h("div", null, h("h1", null, projeto), h("p", null, texto.join(" "))));
    cab.appendChild(h("div", { class: "cab-acoes" }, e.status === "done"
      ? [h("a", { class: "botao sec", href: rota("execucao", e.id, "assistente") },
           "Perguntar ao assistente"),
         h("a", { class: "botao", href: rota("execucao", e.id, "relatorio") },
           "Baixar relatório")]
      : h("a", { class: "botao", href: rota("inicio") }, "Nova auditoria")));
  }

  function duracaoTexto(seg) {
    seg = Math.max(1, Math.round(seg));
    if (seg < 60) return plural(seg, "segundo", "segundos");
    var m = Math.round(seg / 60);
    return plural(m, "minuto", "minutos");
  }

  // ---- auditoria em andamento

  // As etapas técnicas (cerca de 30) viram poucas fases. Cada fase aponta para os grupos ou
  // nomes de etapa que o servidor envia; o detalhe completo fica no registro.
  var FASES = [
    { nome: "Ler o projeto", grupo: "Preparação" },
    { nome: "Procurar falhas no código", grupo: "Catálogo de verificações",
      etapas: ["Varredura de segredos"] },
    { nome: "Conferir bibliotecas e configuração",
      etapas: ["Análise de dependências", "Análise semântica do código",
               "Configuração de infraestrutura"] },
    { nome: "Ler o código com a IA", ia: true,
      etapas: ["Revisão automatizada (motor)", "Leitura do código pela IA"] },
    { nome: "Validar cada achado", grupo: "Validação" },
    { nome: "Montar o relatório", grupo: "Fecho" }];

  function fasesDe(e) {
    var grupoDe = {}, grupos = e.grupos || [], ia = (S.saude && S.saude.ai) || {};
    grupos.forEach(function (g, i) {
      var fim = grupos[i + 1] ? grupos[i + 1][0] : e.stages.length;
      for (var k = g[0]; k < fim; k++) grupoDe[k] = g[1];
    });
    return FASES.map(function (f) {
      var minhas = e.stages.filter(function (s, i) {
        return (f.grupo && grupoDe[i] === f.grupo) || (f.etapas || []).indexOf(s.name) >= 0;
      });
      var feitas = minhas.filter(function (s) { return s.state === "done" || s.state === "skipped"; });
      var agora = minhas.filter(function (s) { return s.state === "start"; })[0];
      var pulada = minhas.length && minhas.every(function (s) { return s.state === "skipped"; });
      return { nome: f.nome, agora: agora ? agora.name : "", total: minhas.length,
               some: f.ia && (pulada || !ia.configured),
               estado: minhas.length && feitas.length === minhas.length ? "feita"
                 : (agora || feitas.length ? "agora" : "espera") };
    }).filter(function (f) { return f.total && !f.some; });
  }

  function detalheFase(e, f, i) {
    var su = e.surface || {}, mapa = dadoExec(e, "project_map");
    if (i === 0 && su.files) {
      var en = mapa && mapa.resumo ? mapa.resumo.entradas : 0;
      return plural(su.files, "arquivo", "arquivos") +
        (en ? " e " + plural(en, "ponto de entrada", "pontos de entrada") : "");
    }
    if (/falhas no código/.test(f.nome) && f.estado !== "espera") {
      var n = e.findings.filter(function (x) { return !ehDependencia(x); }).length;
      return n ? plural(n, "trecho suspeito até agora", "trechos suspeitos até agora")
        : "Nada encontrado até agora";
    }
    if (/bibliotecas/.test(f.nome) && f.estado === "feita" && su.dependencies) {
      return plural(su.dependencies, "biblioteca", "bibliotecas");
    }
    return f.estado === "agora" ? f.agora : "";
  }

  // Estimativa simples: o ritmo até aqui, suavizado para o número não ficar pulando.
  function tempoRestante(e) {
    var seg = (Date.now() - e.inicio) / 1000, p = e.progress;
    if (p < 10 || seg < 3) return "Estimando o tempo restante.";
    var r = seg * (100 - p) / p;
    e.restante = e.restante === undefined ? r : e.restante * 0.6 + r * 0.4;
    r = e.restante;
    if (p >= 97 || r < 6) return "Faltam poucos segundos.";
    if (r < 55) return "Faltam cerca de " + Math.ceil(r / 5) * 5 + " segundos.";
    var m = Math.max(1, Math.round(r / 60));
    return m === 1 ? "Falta cerca de 1 minuto." : "Faltam cerca de " + m + " minutos.";
  }

  function abaAndamento(e, caixa, primeira) {
    if (primeira || !e.dom.andamento || !caixa.contains(e.dom.andamento.raiz)) {
      var a = e.dom.andamento = { titulo: h("h1"), tempo: h("p", { class: "intro" }),
        barra: h("i"), fases: h("ol", { class: "fases" }), ver: h("p"), assinatura: "" };
      a.trilho = h("div", { class: "progresso", role: "progressbar", "aria-valuemin": "0",
                            "aria-valuemax": "100", "aria-label": "Progresso da auditoria" }, a.barra);
      a.raiz = h("div", { class: "centro andamento" },
        h("div", { class: "andamento-topo" }, h("div", null, a.titulo, a.tempo),
          ESTATICO ? null : h("button", { class: "botao sec", type: "button", onclick: function (ev) {
            ev.target.disabled = true;
            api("/api/scan/" + e.id + "/cancel", { method: "POST" }).then(null, function () {
              ev.target.disabled = false; });
          } }, "Cancelar")),
        a.trilho, a.fases, a.ver);
      limpar(caixa).appendChild(a.raiz);
    }
    var d = e.dom.andamento;
    d.titulo.textContent = e.target ? "Auditando " + e.target : "Abrindo a auditoria";
    d.tempo.textContent = tempoRestante(e) + " Você pode sair desta tela, a auditoria continua.";
    d.barra.style.width = Math.max(1, Math.min(100, e.progress)) + "%";
    d.trilho.setAttribute("aria-valuenow", String(Math.round(e.progress)));
    var fases = fasesDe(e).map(function (f, i) { f.detalhe = detalheFase(e, f, i); return f; });
    var assinatura = JSON.stringify(fases) + e.findings.length;
    if (assinatura === d.assinatura) return;
    d.assinatura = assinatura;
    limpar(d.fases);
    fases.forEach(function (f) {
      d.fases.appendChild(h("li", { class: f.estado }, h("span", { class: "marca-fase",
          "aria-hidden": "true" }, f.estado === "feita" ? icone("certo") : null),
        h("span", null, h("b", null, f.nome),
          h("span", { class: "so-leitor" }, { feita: ", concluída", agora: ", em andamento",
                                              espera: ", aguardando" }[f.estado]),
          f.detalhe ? h("small", null, f.detalhe) : null)));
    });
    limpar(d.ver);
    if (e.findings.length) {
      d.ver.appendChild(h("a", { class: "link", href: rota("execucao", e.id, "achados") },
        "Ver o que já foi encontrado"));
    }
  }

  // ---- registro da auditoria: etapas, linha do tempo e saída

  function abaRegistro(e, caixa, primeira) {
    var modos = [["etapas", "Etapas"], ["tempo", "Linha do tempo"], ["atividade", "Saída completa"]];
    e.modoRegistro = e.modoRegistro || "etapas";
    if (primeira) {
      e.dom.registroCorpo = h("div");
      limpar(caixa);
      caixa.appendChild(alternador(modos, e.modoRegistro, "Tipo de registro", function (m) {
        e.modoRegistro = m;
        e.tempoDesenhado = 0;
        e.logsDesenhados = 0;
        abaRegistro(e, caixa, true);
      }));
      caixa.appendChild(e.dom.registroCorpo);
    }
    ({ etapas: listaEtapas, tempo: abaTempo, atividade: abaAtividade
     })[e.modoRegistro](e, e.dom.registroCorpo, primeira);
  }

  // Botões que alternam entre poucas opções: [[id, nome, quantidade]].
  function alternador(opcoes, atual, rotulo, aoMudar) {
    var g = h("div", { class: "alternador", role: "group", "aria-label": rotulo });
    opcoes.forEach(function (o) {
      g.appendChild(h("button", { type: "button", "aria-pressed": o[0] === atual ? "true" : "false",
        onclick: function () { aoMudar(o[0]); } }, o[1],
        o[2] !== undefined ? h("span", { class: "cont" }, num(o[2])) : null));
    });
    return g;
  }

  function listaEtapas(e, caixa) {
    limpar(caixa);
    var grupos = e.grupos || [], ol = null;
    e.stages.forEach(function (s, i) {
      grupos.forEach(function (g) {
        if (g[0] !== i) return;
        ol = h("ol", { class: "etapas" });
        caixa.appendChild(h("section", { class: "bloco" }, h("h2", null, g[1]), ol));
      });
      if (!ol) { ol = h("ol", { class: "etapas" }); caixa.appendChild(ol); }
      // Nas categorias do catálogo, o número é o de achados daquela categoria, venham da
      // busca por padrões, da varredura de segredos ou da análise de dependências.
      var cat = /^(\d+)\. /.exec(s.name), contagem = s.count, unidade = s.unit;
      if (cat && s.state === "done") {
        var n = Number(cat[1]);
        contagem = e.findings.filter(function (f) { return f.category === n; }).length;
        unidade = contagem === 1 ? "achado" : "achados";
      }
      var pedeIA = s.state === "skipped" && /\bIA\b|motor|Segunda leitura/.test(s.name);
      var texto = s.state === "skipped" ? (pedeIA ? "disponível com IA" : "não executada")
        : (s.state === "start" ? "em andamento" : (s.state !== "done" ? "aguardando"
          : (contagem ? num(contagem) + " " + (unidade || "") : (cat ? "sem achados" : "concluída"))));
      ol.appendChild(h("li", { class: s.state || "espera" },
        h("span", null, s.name.replace(/^\d+\. /, "")), h("span", { class: "fraco" }, texto)));
    });
    if (!e.stages.length) {
      caixa.appendChild(h("p", { class: "vazio" }, "Nada registrado."));
    }
  }

  function ordenar(lista) {
    return lista.slice().sort(function (a, b) {
      return (PESO[b.severity] - PESO[a.severity]) || (b.risk_score - a.risk_score);
    });
  }

  // Biblioteca de terceiros com vulnerabilidade publicada. A categoria 10 também tem achados
  // do projeto (por exemplo, falta de lockfile), que ficam com o código.
  function ehDependencia(f) { return f.category === 10 && /^Dependência \S+ \S+ com /.test(f.title); }
  function confirmado(f) { return f.confidence === "confirmed"; }

  function novoFiltro(extra) {
    var fl = { sev: {}, modo: "todos", busca: "", arquivo: "", origem: "codigo" };
    Object.keys(extra || {}).forEach(function (k) { fl[k] = extra[k]; });
    return fl;
  }

  // Leva para a lista já filtrada. Se só houver bibliotecas no resultado, abre nelas.
  function verAchados(e, extra) {
    e.filtro = novoFiltro(extra);
    if (!extra || !extra.origem) {
      var acha = function () { return e.findings.some(function (f) { return passaFiltro(e, f); }); };
      if (!acha()) {
        e.filtro.origem = "dependencias";
        if (!acha()) e.filtro.origem = "codigo";
      }
    }
    e.aberto = "";
    e.dom.busca = null;
    if (e.aba === "achados") { e.painelDe = ""; marcar("achados"); }
    abrirSecao(e, "achados");
  }

  function abrirAchado(e, id) {
    var f = e.findings.filter(function (x) { return x.id === id; })[0];
    e.filtro = novoFiltro({ origem: f && ehDependencia(f) ? "dependencias" : "codigo" });
    e.aberto = id;
    e.detalheAberto = true;
    abrirSecao(e, "achados");
  }


  // ---- gráficos (DOM e SVG criados por código, sem marcação montada em texto)

  var SVGNS = "http://www.w3.org/2000/svg";
  function svg(tag, attrs) {
    var el = document.createElementNS(SVGNS, tag);
    Object.keys(attrs || {}).forEach(function (k) { el.setAttribute(k, String(attrs[k])); });
    for (var i = 2; i < arguments.length; i++) {
      var f = arguments[i];
      if (f) el.appendChild(f.nodeType ? f : document.createTextNode(String(f)));
    }
    return el;
  }
  function largura(el, pct) { el.style.width = Math.max(0, Math.min(100, pct)) + "%"; return el; }
  function contar(lista) {
    var c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    lista.forEach(function (f) { c[f.severity] = (c[f.severity] || 0) + 1; });
    return c;
  }
  function faixaCvss(v) {
    return v >= 9 ? "critical" : (v >= 7 ? "high" : (v >= 4 ? "medium" : (v > 0 ? "low" : "info")));
  }

  // Uma barra dividida por gravidade. total é a referência de 100% (o maior da série).
  function trilho(cont, total) {
    var t = h("div", { class: "trilho" });
    SEVS.forEach(function (s) {
      if (!cont[s]) return;
      t.appendChild(largura(h("i", { class: "seg " + s, title: SEV[s] + ": " + cont[s] }),
                            cont[s] * 100 / total));
    });
    return t;
  }

  // Lista de barras horizontais: [{rotulo, dica, cont, acao}]
  function barras(linhas, vazio, classe) {
    if (!linhas.length) return h("p", { class: "vazio pequeno" }, vazio || "Sem dados.");
    var max = 0;
    linhas.forEach(function (l) {
      l.total = SEVS.reduce(function (a, s) { return a + (l.cont[s] || 0); }, 0);
      max = Math.max(max, l.total);
    });
    var ol = h("ol", { class: "barras" + (classe ? " " + classe : "") });
    linhas.forEach(function (l) {
      var rot = l.acao
        ? h("button", { type: "button", class: "rot link-seco", onclick: l.acao,
                        title: l.dica || l.rotulo }, l.rotulo)
        : h("span", { class: "rot", title: l.dica || l.rotulo }, l.rotulo);
      ol.appendChild(h("li", { class: l.total ? "" : "zero" }, rot,
        l.total ? trilho(l.cont, max) : h("div", { class: "trilho" }),
        h("span", { class: "tot" }, num(l.total))));
    });
    return ol;
  }

  // Histograma do CVSS, de 0 a 10, uma coluna por ponto.
  function histogramaCvss(lista) {
    var bins = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var com = 0;
    lista.forEach(function (f) {
      if (typeof f.cvss !== "number" || !(f.cvss > 0)) return;
      bins[Math.min(9, Math.floor(f.cvss))]++; com++;
    });
    if (!com) return h("p", { class: "vazio pequeno" }, "Nenhum achado com nota CVSS.");
    var max = Math.max.apply(null, bins);
    var cols = h("div", { class: "histograma", role: "img",
      "aria-label": "Distribuição das notas CVSS de " + com + " achados" });
    bins.forEach(function (n, i) {
      var col = h("div", { class: "col", title: "CVSS " + i + " a " + (i + 1) + ": " + n });
      var barra = h("i", { class: "seg " + faixaCvss(i + 0.5) + (n ? "" : " vazia") });
      barra.style.height = (n ? Math.max(3, n * 86 / max) : 0) + "%";
      col.appendChild(h("div", { class: "haste" },
        h("span", { class: "q" }, n ? String(n) : ""), barra));
      cols.appendChild(col);
    });
    var eixo = h("div", { class: "eixo" });
    for (var i = 0; i <= 10; i++) eixo.appendChild(h("span", null, String(i)));
    return h("div", null, cols, eixo,
      h("p", { class: "eixo-nota" }, "nota CVSS 3.1 (baixa até 3,9; média até 6,9; alta até 8,9; crítica a partir de 9)"));
  }

  var NIVEL = {
    critical: ["Risco crítico", "Há falhas que permitem acesso a dados ou contas sem autenticação. A correção delas deve vir antes de qualquer publicação."],
    high: ["Risco alto", "Há falhas sérias, exploráveis em condições realistas. Recomenda-se corrigi-las antes da próxima versão."],
    medium: ["Risco moderado", "As falhas encontradas têm impacto limitado ou dependem de outra falha para serem exploradas."],
    low: ["Risco baixo", "Os apontamentos são de boas práticas e defesa adicional."],
    info: ["Sem falhas relevantes", "As verificações executadas não encontraram falhas com impacto."]
  };

  var OWASP_NOMES = {
    A01: "Controle de acesso quebrado", A02: "Falhas de criptografia", A03: "Injeção",
    A04: "Design inseguro", A05: "Configuração incorreta", A06: "Componentes vulneráveis",
    A07: "Identificação e autenticação", A08: "Integridade de software e dados",
    A09: "Registro e monitoramento", A10: "SSRF"
  };

  function cartao(titulo, sub) {
    var c = h("section", { class: "cartao" }, h("h2", null, titulo));
    if (sub) c.appendChild(h("p", { class: "cartao-sub" }, sub));
    for (var i = 2; i < arguments.length; i++) acrescentar(c, arguments[i]);
    return c;
  }

  // ---- visão geral

  // Números da execução: ao vivo chegam por evento; depois, vêm da auditoria guardada.
  function superficie(e) {
    var viva = e.surface || {};
    return viva.files ? viva : ((e.scan && e.scan.surface) || viva);
  }

  function emAberto(f) { return !f.triage; }

  function abaVisao(e, caixa) {
    limpar(caixa);
    if (e.status === "error" && e.error) {
      caixa.appendChild(h("p", { class: "aviso erro" }, e.error));
    }
    if (!e.findings.length && e.status !== "done") return;
    caixa.appendChild(faixaDeRisco(e));
    var comp = comparacao(e);
    if (comp) caixa.appendChild(comp);
    var plano = e.scan && e.scan.plan;
    if (plano && (plano.tasks || []).length) caixa.appendChild(planoDeCorrecao(e, plano));
    caixa.appendChild(h("div", { class: "cartoes duas-col" }, ondeEstao(e), oQueFoiRevisado(e)));
    if (e.summary) {
      caixa.appendChild(cartao("Resumo da auditoria", null, e.summary.split(/\n\n+/).map(
        function (p) { return h("p", { class: "texto" }, p); })));
    }
    var lim = (e.scan && e.scan.limitations) || [];
    if (lim.length) {
      caixa.appendChild(h("details", { class: "cartao dobra" },
        h("summary", null, "O que esta auditoria não verificou"), listaSimples(lim)));
    }
    if (e.findings.length) {
      var corpo = h("div", { class: "tecnico" }), dobra = h("details", { class: "cartao dobra",
        ontoggle: function () {
          e.tecnicoAberto = dobra.open;
          if (dobra.open && !corpo.firstChild) numerosTecnicos(e, corpo);
        } }, h("summary", null, "Números técnicos: categorias, CVSS, OWASP e CWE"), corpo);
      if (e.tecnicoAberto) dobra.open = true;
      caixa.appendChild(dobra);
    }
  }

  function faixaDeRisco(e) {
    var abertos = e.findings.filter(emAberto), conf = abertos.filter(confirmado);
    // A nota considera só o que foi confirmado. Indício não vira alarme: sem nenhum
    // confirmado, ela mostra o maior indício, dito como tal.
    var base = conf.length ? conf : abertos, nota = 0, cont = contar(abertos);
    base.forEach(function (f) { nota = Math.max(nota, f.risk_score || 0); });
    var pior = SEVS.filter(function (s) { return contar(base)[s]; })[0] || "info";
    var nivel = abertos.length && !conf.length ? ["Indícios a revisar", "Nenhuma falha foi " +
      "confirmada ainda. A nota é a do indício mais grave. Com uma IA conectada, cada um é " +
      "confirmado ou descartado."] : NIVEL[pior];
    if (!abertos.length && e.findings.length) {
      nivel = ["Nada em aberto", "Todos os achados foram corrigidos ou marcados como alarme " +
        "falso. Rode uma nova auditoria para confirmar."];
    }
    var ind = abertos.length - conf.length;
    var barra = h("div", { class: "risco-barra", role: "img", "aria-label": SEVS.filter(
      function (s) { return cont[s]; }).map(function (s) {
        return plural(cont[s], FEM[s][0], FEM[s][1]); }).join(", ") });
    var contas = h("div", { class: "risco-contas" });
    SEVS.forEach(function (s) {
      if (!cont[s]) return;
      var seg = h("i", { class: s });
      seg.style.flexGrow = String(cont[s]);
      barra.appendChild(seg);
      var extra = { sev: {} };
      extra.sev[s] = true;
      contas.appendChild(h("button", { type: "button", class: s,
        onclick: function () { verAchados(e, extra); } },
        h("b", null, num(cont[s])), FEM[s][cont[s] === 1 ? 0 : 1]));
    });
    return h("section", { class: "risco", "aria-label": "Nível de risco" },
      h("div", null,
        h("p", { class: "risco-nota" }, h("b", { title: "Nota da falha confirmada mais grave, " +
          "de 0 a 100" }, String(Math.round(nota))), h("span", null, nivel[0])),
        h("p", null, nivel[1])),
      abertos.length ? h("div", null, barra, contas,
        h("p", { class: "risco-obs" }, !ind ? "Todas confirmadas."
          : (conf.length ? plural(conf.length, "confirmada", "confirmadas") + ". " +
             plural(ind, "é indício a revisar e não entra", "são indícios a revisar e não entram") +
             " na nota." : plural(ind, "indício", "indícios") + ", nenhuma falha confirmada."))) : null);
  }

  // ---- plano de correção: poucas tarefas, na ordem de fazer (montado em backend/plano.py)

  function achadosDaTarefa(e, t) {
    return (t.findings || []).map(function (id) {
      return e.findings.filter(function (f) { return f.id === id; })[0];
    }).filter(Boolean);
  }

  function planoDeCorrecao(e, plano) {
    var ol = h("ol", { class: "plano" });
    plano.tasks.forEach(function (t, i) {
      var fs = achadosDaTarefa(e, t);
      var abrir = function () {
        if (t.kind === "bibliotecas") verAchados(e, { origem: "dependencias" });
        else if (t.kind === "indicios") verAchados(e, { origem: "codigo", modo: "indicios" });
        else if (fs.length === 1) abrirAchado(e, fs[0].id);
        else verAchados(e, t.kind === "segredos" ? { origem: "codigo", modo: "confirmados",
          busca: (fs[0] || {}).category_name || "" } : { origem: "codigo", modo: "confirmados",
          busca: (fs[0] || {}).category_name || "" });
      };
      var acao;
      if (t.kind === "indicios") {
        acao = h("button", { type: "button", class: "botao suave", onclick: abrir }, "Revisar");
      } else {
        acao = h("button", { type: "button", class: "botao suave" }, "Copiar prompt");
        acao.addEventListener("click", function () {
          copiar(promptTarefa(t, fs), acao, "Copiar prompt");
        });
      }
      ol.appendChild(h("li", null, h("span", { class: "ordem" }, String(i + 1)),
        h("div", { class: "tarefa" }, h("button", { type: "button", class: "titulo-tarefa",
          onclick: abrir }, t.title), h("p", null, t.detail)),
        h("span", { class: "horas" }, t.effort), acao));
    });
    var tudo = h("button", { type: "button", class: "botao sec" }, "Copiar tudo em um prompt");
    tudo.addEventListener("click", function () {
      copiar(promptPlano(e, plano), tudo, "Copiar tudo em um prompt");
    });
    var feitos = [];
    if (plano.fixed) feitos.push(plural(plano.fixed, "corrigido", "corrigidos"));
    if (plano.false_positives) {
      feitos.push(plural(plano.false_positives, "alarme falso", "alarmes falsos"));
    }
    return h("section", { class: "cartao sem-lado" },
      h("div", { class: "cartao-topo" }, h("div", null, h("h2", null, "Plano de correção"),
        h("p", { class: "cartao-sub" }, plural(plano.open, "achado em aberto", "achados em aberto") +
          " em " + plural(plano.tasks.length, "tarefa", "tarefas") + ". Esforço total de " +
          plano.effort + "." + (feitos.length ? " Já resolvidos: " + feitos.join(" e ") + "." : ""))),
        tudo), ol);
  }

  function ondeEstao(e) {
    var por = {};
    e.findings.filter(emAberto).forEach(function (f) {
      if (ehDependencia(f)) return;
      var k = f.category_name || "Outros";
      por[k] = (por[k] || 0) + 1;
    });
    var nomes = Object.keys(por).sort(function (a, b) { return por[b] - por[a]; });
    if (!nomes.length) {
      return cartao("Onde estão no seu código", null,
        h("p", { class: "vazio" }, "Nenhuma falha no código do projeto."));
    }
    var max = por[nomes[0]], ol = h("ol", { class: "barras" });
    nomes.slice(0, 7).forEach(function (k) {
      ol.appendChild(h("li", null,
        h("button", { type: "button", class: "rot", onclick: function () {
          verAchados(e, { busca: k, origem: "codigo" }); } }, k),
        h("div", { class: "trilho" }, largura(h("i"), por[k] * 100 / max)),
        h("span", { class: "tot" }, num(por[k]))));
    });
    return cartao("Onde estão no seu código", null, ol);
  }

  function oQueFoiRevisado(e) {
    var su = superficie(e), scan = e.scan || {}, mapa = dadoExec(e, "project_map");
    var ai = (S.saude && S.saude.ai) || {}, lidos = su.reviewed || scan.files_reviewed || 0;
    var ind = e.findings.filter(function (f) { return emAberto(f) && !confirmado(f); }).length;
    var grade = h("div", { class: "fatos" });
    [[su.files || scan.files_total, "arquivos"],
     [mapa && mapa.resumo ? mapa.resumo.entradas : undefined, "pontos de entrada"],
     [su.dependencies, "bibliotecas"], [lidos, "arquivos lidos por IA"]].forEach(function (x) {
      if (x[0] === undefined) return;
      grade.appendChild(h("div", null, h("b", null, num(x[0])), h("span", null, x[1])));
    });
    return cartao("O que foi revisado", null, grade,
      !lidos && ind && !ESTATICO ? h("p", { class: "nota" }, ai.configured
        ? "Esta auditoria rodou sem IA. Rode de novo para confirmar ou descartar os indícios."
        : ["Com uma IA conectada, " + (ind === 1 ? "o indício é confirmado ou descartado. "
             : "os " + num(ind) + " indícios são confirmados ou descartados. "),
           h("a", { class: "link", href: rota("ia") }, "Conectar IA")]) : null);
  }

  // Detalhe para quem trabalha com segurança. Fica dobrado para não competir com o plano.
  function numerosTecnicos(e, caixa) {
    var lista = e.findings.filter(emAberto);
    function buscar(txt) { return function () { verAchados(e, { busca: txt }); }; }
    var porCat = {};
    lista.forEach(function (f) { (porCat[f.category || 0] = porCat[f.category || 0] || []).push(f); });
    var linhasCat = ((S.meta && S.meta.categories) || []).map(function (c) {
      var x = porCat[c.number];
      return { rotulo: c.name, cont: contar(x || []), acao: x ? buscar(c.name) : null };
    });
    var porOwasp = {}, porCwe = {}, porArq = {};
    lista.forEach(function (f) {
      var m = /A(\d{2}):20\d\d/.exec(f.owasp || "");
      if (m) (porOwasp["A" + m[1]] = porOwasp["A" + m[1]] || []).push(f);
      if (f.cwe) {
        var id = f.cwe.split(":")[0];
        (porCwe[id] = porCwe[id] || { nome: f.cwe, lista: [] }).lista.push(f);
      }
      if (f.file) (porArq[f.file] = porArq[f.file] || []).push(f);
    });
    function parte(titulo, conteudo) {
      caixa.appendChild(h("section", null, h("h3", null, titulo), conteudo));
    }
    parte("Categorias do catálogo", barras(linhasCat));
    parte("Notas CVSS 3.1", histogramaCvss(lista));
    parte("OWASP Top 10 (2021)", barras(Object.keys(OWASP_NOMES).map(function (k) {
      return { rotulo: k + " " + OWASP_NOMES[k], cont: contar(porOwasp[k] || []),
               acao: porOwasp[k] ? buscar(k) : null };
    })));
    parte("CWE mais frequentes", barras(Object.keys(porCwe).sort(function (a, b) {
      return porCwe[b].lista.length - porCwe[a].lista.length; }).slice(0, 10).map(function (k) {
        return { rotulo: porCwe[k].nome, cont: contar(porCwe[k].lista), acao: buscar(k) };
      }), "Nenhum achado com CWE."));
    parte("Arquivos com mais achados", barras(Object.keys(porArq).sort(function (a, b) {
      return porArq[b].length - porArq[a].length; }).slice(0, 10).map(function (k) {
        return { rotulo: k, cont: contar(porArq[k]),
                 acao: function () { verAchados(e, { arquivo: k }); } };
      })));
    if (e.stack) {
      var dl = h("dl", { class: "pares" });
      [["linguagens", "Linguagens"], ["frameworks", "Frameworks"],
       ["baas", "Backend como serviço"], ["auth", "Autenticação"], ["dados", "Dados"],
       ["ia", "Recursos de IA"], ["pagamentos", "Pagamentos"],
       ["plataforma", "Plataforma de desenvolvimento"], ["deploy", "Deploy"]]
        .forEach(function (p) {
          var v = e.stack[p[0]] || [];
          if (!v.length) return;
          dl.appendChild(h("div", null, h("dt", null, p[1]), h("dd", null, p[0] === "linguagens"
            ? v.map(function (l) { return l.nome + " (" + l.arquivos + ")"; }).join(", ")
            : v.join(", "))));
        });
      if (dl.children.length) parte("Tecnologias identificadas", dl);
    }
    var u = e.usage || {};
    if (u.calls || u.engine_tokens) {
      parte("Uso da IA", h("p", null, plural(u.calls || 0, "chamada", "chamadas") + ", " +
        num(u.input_tokens) + " tokens de entrada" +
        (u.cached_tokens ? " (mais " + num(u.cached_tokens) + " lidos do cache)" : "") +
        " e " + num(u.output_tokens) + " de saída" +
        (u.engine_tokens ? "; o motor usou " + num(u.engine_tokens) + " tokens" : "") + "."));
    }
  }

  // ---- achados

  function passaFiltro(e, f, semModo) {
    var fl = e.filtro;
    if ((fl.origem === "dependencias") !== ehDependencia(f)) return false;
    if (SEVS.some(function (s) { return fl.sev[s]; }) && !fl.sev[f.severity]) return false;
    if (!semModo && fl.modo === "confirmados" && !confirmado(f)) return false;
    if (!semModo && fl.modo === "indicios" && confirmado(f)) return false;
    if (!semModo && fl.modo === "novas" && !novaDesdeAnterior(e, f)) return false;
    if (fl.arquivo && f.file !== fl.arquivo) return false;
    if (fl.busca) {
      var alvo = (f.title + " " + f.url + " " + (f.cwe || "") + " " + (f.owasp || "") + " " +
                  (f.category_name || "") + " " + (f.vid || "")).toLowerCase();
      if (alvo.indexOf(fl.busca.toLowerCase()) < 0) return false;
    }
    return true;
  }

  function abaAchados(e, caixa, primeira) {
    var d = e.dom;
    if (primeira || !d.achados || !caixa.contains(d.achados)) {
      d.origem = h("div");
      d.achados = h("div");
      limpar(caixa);
      caixa.appendChild(d.origem);
      caixa.appendChild(d.achados);
      d.achadosDe = "";
    }
    var nDeps = e.findings.filter(ehDependencia).length, nCod = e.findings.length - nDeps;
    limpar(d.origem);
    if (!e.findings.length) {
      d.achadosDe = "";
      limpar(d.achados).appendChild(h("p", { class: "vazio" }, e.terminou
        ? "Nenhum achado nesta auditoria."
        : "Os achados aparecem aqui conforme são encontrados."));
      return;
    }
    if (e.filtro.origem === "codigo" && !nCod) e.filtro.origem = "dependencias";
    if (nDeps && nCod) {
      d.origem.appendChild(alternador([["codigo", "No seu código", nCod],
        ["dependencias", "Bibliotecas", nDeps]], e.filtro.origem, "Origem do achado",
        function (o) { e.filtro = novoFiltro({ origem: o }); d.achadosDe = "";
                       abaAchados(e, caixa, false); }));
    }
    if (e.filtro.origem === "dependencias") listaBibliotecas(e, d.achados);
    else ladoALado(e, d.achados);
  }

  // Filtros ligados por outra tela (gravidade, arquivo), com o botão de limpar.
  function filtroAtivo(e, aoLimpar) {
    var fl = e.filtro, sevs = SEVS.filter(function (s) { return fl.sev[s]; });
    if (!sevs.length && !fl.arquivo) return null;
    var texto = sevs.length ? "Só gravidade " + sevs.map(function (s) {
      return FEM[s][0]; }).join(" e ") : "";
    if (fl.arquivo) texto += (texto ? ", em " : "Só em ") + fl.arquivo;
    return h("p", { class: "filtro-ativo" }, h("span", null, texto),
      h("button", { type: "button", class: "link", onclick: function () {
        fl.sev = {}; fl.arquivo = ""; aoLimpar(); } }, "Limpar"));
  }

  function campoBusca(e, dica, aoMudar) {
    var campo = h("input", { type: "search", placeholder: dica, "aria-label": dica,
      value: e.filtro.busca, oninput: function () { e.filtro.busca = campo.value; aoMudar(); } });
    return campo;
  }

  function ladoALado(e, caixa) {
    var d = e.dom;
    if (d.achadosDe !== "codigo") {
      d.achadosDe = "codigo";
      d.filtros = h("div");
      d.lista = h("div", { class: "lista-achados", onkeydown: function (ev) {
        if (ev.key !== "ArrowDown" && ev.key !== "ArrowUp") return;
        ev.preventDefault();
        andarAchado(e, ev.key === "ArrowDown" ? 1 : -1, true);
      } });
      d.detalhe = h("article", { class: "detalhe" });
      d.lado = h("div", { class: "lado-a-lado" + (e.detalheAberto ? " com-detalhe" : "") },
        h("section", { class: "cartao coluna-lista", "aria-label": "Lista de achados" },
          campoBusca(e, "Buscar por título, arquivo ou CWE", function () { preencherLista(e); }),
          d.filtros, d.lista), d.detalhe);
      limpar(caixa).appendChild(d.lado);
      d.detalheDe = "";
    }
    preencherLista(e);
  }

  function visiveis(e) {
    // Confirmadas antes dos indícios da mesma gravidade.
    return ordenar(e.findings.filter(function (f) { return passaFiltro(e, f); }))
      .sort(function (a, b) { return (PESO[b.severity] - PESO[a.severity]) ||
        ((confirmado(b) ? 1 : 0) - (confirmado(a) ? 1 : 0)); });
  }

  function preencherLista(e) {
    var d = e.dom, lista = visiveis(e), rolagem = d.lista.scrollTop;
    var base = e.findings.filter(function (f) { return passaFiltro(e, f, true); });
    var nConf = base.filter(confirmado).length;
    var modos = [["todos", "Todos", base.length], ["confirmados", "Confirmados", nConf],
                 ["indicios", "Indícios", base.length - nConf]];
    var nNovas = base.filter(function (f) { return novaDesdeAnterior(e, f); }).length;
    if (nNovas) modos.push(["novas", "Novos", nNovas]);
    limpar(d.filtros);
    var g = h("div", { class: "modos", role: "group", "aria-label": "Filtrar" });
    modos.forEach(function (m) {
      g.appendChild(h("button", { type: "button", "aria-pressed": e.filtro.modo === m[0] ? "true"
        : "false", onclick: function () { e.filtro.modo = m[0]; preencherLista(e); } },
        m[1] + " " + num(m[2])));
    });
    d.filtros.appendChild(g);
    acrescentar(d.filtros, filtroAtivo(e, function () { preencherLista(e); }));

    // Um prompt só para o que está filtrado, como na tarefa do plano.
    var paraPrompt = lista.filter(emAberto).slice(0, 25);
    if (e.terminou && paraPrompt.length > 1) {
      var rot = "Copiar prompt destes " + num(paraPrompt.length);
      var bp = h("button", { type: "button", class: "link prompt-lista" }, rot);
      bp.addEventListener("click", function () { copiar(promptVarias(paraPrompt), bp, rot); });
      d.filtros.appendChild(bp);
    }

    limpar(d.lista);
    if (!lista.some(function (f) { return f.id === e.aberto; })) {
      e.aberto = lista.length ? lista[0].id : "";
    }
    if (!lista.length) {
      d.lista.appendChild(h("p", { class: "vazio" }, "Nenhum achado com este filtro."));
    }
    lista.forEach(function (f) {
      var classe = "item" + (f.triage ? " resolvido" : "");
      d.lista.appendChild(h("button", { type: "button", class: classe, "data-id": f.id,
        "aria-current": f.id === e.aberto ? "true" : null,
        onclick: function () { selecionarAchado(e, f.id); } },
        h("b", null, f.title, novaDesdeAnterior(e, f) ? h("em", null, " novo") : null),
        h("span", null, f.triage
          ? h("span", { class: "fraco" }, f.triage === "falso" ? "Alarme falso" : "Corrigido")
          : h("span", { class: "sev " + f.severity }, SEVF[f.severity]),
          confirmado(f) || f.triage ? null : ", indício", " em " + nomeArquivo(f))));
    });
    d.lista.scrollTop = rolagem;
    desenharDetalhe(e);
  }

  var SEVF = { critical: "Crítica", high: "Alta", medium: "Média", low: "Baixa",
               info: "Informativa" };
  function nomeArquivo(f) { return (f.url || f.host || "").split("/").pop(); }

  function selecionarAchado(e, id) {
    e.aberto = id;
    e.detalheAberto = true;
    var d = e.dom;
    Array.prototype.forEach.call(d.lista.querySelectorAll(".item"), function (b) {
      if (b.getAttribute("data-id") === id) b.setAttribute("aria-current", "true");
      else b.removeAttribute("aria-current");
    });
    d.lado.classList.add("com-detalhe");
    desenharDetalhe(e);
    // No celular o detalhe toma o lugar da lista; no computador, só sobe se estiver fora.
    if (d.detalhe.getBoundingClientRect().top < 0 || window.innerWidth < 900) window.scrollTo(0, 0);
  }

  function andarAchado(e, passo, focar) {
    var lista = visiveis(e), i = 0;
    lista.forEach(function (f, k) { if (f.id === e.aberto) i = k; });
    var alvo = lista[i + passo];
    if (!alvo) return;
    selecionarAchado(e, alvo.id);
    var b = e.dom.lista.querySelector('[data-id="' + alvo.id + '"]');
    if (b) { b.scrollIntoView({ block: "nearest" }); if (focar) b.focus(); }
  }

  function desenharDetalhe(e) {
    var d = e.dom, f = e.findings.filter(function (x) { return x.id === e.aberto; })[0];
    // Durante a auditoria a lista cresce a todo momento: o detalhe só muda se o achado mudar.
    var assinatura = f ? [f.id, f.triage, f.confidence, e.terminou, !!e.scan].join("|") : "";
    if (assinatura && assinatura === d.detalheDe) return;
    d.detalheDe = assinatura;
    limpar(d.detalhe);
    if (f) d.detalhe.appendChild(detalheAchado(e, f));
  }

  // Situação informada pela pessoa: corrigido, alarme falso ou de volta para em aberto.
  function marcarSituacao(e, f, situacao, erro) {
    api("/api/scan/" + e.id + "/triage", { method: "POST",
      body: { finding_id: f.id, status: situacao } }).then(function (r) {
      f.triage = r.status;
      if (e.scan) e.scan.plan = r.plan;
      marcar("achados", "abas");
    }, function (er) { erro.textContent = er.message; });
  }

  function acoesSituacao(e, f, erro) {
    if (!e.terminou || e.status !== "done" || ESTATICO) return [];
    if (f.triage) {
      return [h("button", { type: "button", class: "botao suave", onclick: function () {
        marcarSituacao(e, f, "", erro); } }, f.triage === "falso" ? "Não é alarme falso"
          : "Voltar para em aberto")];
    }
    return [h("button", { type: "button", class: "botao suave", onclick: function () {
              marcarSituacao(e, f, "corrigido", erro); } }, "Já corrigi"),
            h("button", { type: "button", class: "botao suave", title: "Sai do plano e do " +
              "relatório, e não volta nas próximas auditorias deste projeto",
              onclick: function () { marcarSituacao(e, f, "falso", erro); } }, "Alarme falso")];
  }

  function botaoPrompt(texto, classe) {
    var rotulo = "Copiar prompt de correção";
    var b = h("button", { type: "button", class: "botao" + (classe || "") }, rotulo);
    b.addEventListener("click", function () { copiar(texto(), b, rotulo); });
    return b;
  }

  function detalheAchado(e, f) {
    var erro = h("p", { class: "erro", role: "alert" }), val = f.validation || {};
    var lista = visiveis(e), i = lista.map(function (x) { return x.id; }).indexOf(f.id);
    function seta(nome, ic, passo, tem) {
      return h("button", { type: "button", class: "seta", "aria-label": nome, disabled: !tem,
                           onclick: function () { andarAchado(e, passo); } }, icone(ic));
    }
    var situacao = f.triage === "corrigido" ? "marcado como corrigido"
      : (f.triage === "falso" ? "marcado como alarme falso"
        : (confirmado(f) ? "confirmado no código" : "indício a revisar"));
    var recs = (f.recommendations && f.recommendations.length) ? f.recommendations
      : (f.remediation ? [f.remediation] : []);
    recs = recs.map(function (r) {
      return r.replace(/^Recomenda-se (\w)/, function (_, c) { return c.toUpperCase(); }); });
    var raiz = h("div", { class: "cartao" },
      h("button", { type: "button", class: "link voltar-lista", onclick: function () {
        e.detalheAberto = false;
        e.dom.lado.classList.remove("com-detalhe");
        window.scrollTo(0, 0);
      } }, "Voltar para a lista"),
      h("div", { class: "detalhe-topo" },
        h("span", null, h("span", { class: "sev " + f.severity }, "Gravidade " +
          FEM[f.severity][0]), ", " + situacao),
        h("span", { class: "setas" }, seta("Achado anterior", "cima", -1, i > 0),
          seta("Próximo achado", "baixo", 1, i >= 0 && i < lista.length - 1))),
      h("h2", null, f.title),
      h("div", { class: "acoes" }, botaoPrompt(function () { return promptCorrecao(f); }),
        acoesSituacao(e, f, erro)), erro);
    if (f.evidence) {
      raiz.appendChild(blocoCodigo(f.evidence, f.evidence_line, f.line, f.line_end));
      raiz.appendChild(h("p", { class: "caminho" }, f.url || f.host));
    }
    if (!confirmado(f) && !f.triage) {
      raiz.appendChild(h("p", { class: "nota" }, val.verdict === "precisa_validar"
        ? "A validação não conseguiu confirmar só com o código lido. " +
          (val.pending ? "Falta conferir: " + val.pending : "")
        : "O trecho corresponde a um padrão de falha, mas a leitura do código ainda não " +
          "confirmou. A gravidade é a que a falha teria se for confirmada."));
    }
    raiz.appendChild(h("div", { class: "duas-col colunas" },
      h("section", null, h("h3", null, "O que acontece"), h("p", null, f.description)),
      h("section", null, h("h3", null, "Como corrigir"), recs.length > 1
        ? h("ol", null, recs.map(function (r) { return h("li", null, r); }))
        : h("p", null, recs[0] || ""), f.fix_effort && f.fix_effort !== "A estimar"
        ? h("p", { class: "fraco" }, "Leva de " + f.fix_effort.replace(/^(\d+) horas?$/, "$1 h") +
          ".") : null)));
    if (f.impact) {
      raiz.appendChild(h("section", null, h("h3", null, "O que um atacante consegue"),
        h("p", null, f.impact)));
    }
    if (f.beginner_note) {
      raiz.appendChild(h("section", null, h("h3", null, "Em palavras simples"),
        h("p", null, f.beginner_note)));
    }
    if ((f.locations || []).length) {
      var ul = h("ul", { class: "locais" });
      f.locations.slice(0, 30).forEach(function (l) { ul.appendChild(h("li", null, l)); });
      if (f.locations.length > 30) {
        ul.appendChild(h("li", { class: "fraco" }, "e mais " + num(f.locations.length - 30) +
          " (lista completa no findings.json)"));
      }
      raiz.appendChild(h("section", null, h("h3", null, "Também aparece em"), ul));
    }
    raiz.appendChild(h("details", { class: "dobra-linha" },
      h("summary", null, "Detalhes técnicos e validação"), fichaTecnica(f),
      f.explanation ? h("p", null, f.explanation) : null, blocoValidacao(f)));
    raiz.appendChild(h("details", { class: "dobra-linha" },
      h("summary", null, "Ver o texto do prompt"),
      h("pre", { class: "codigo solto" }, promptCorrecao(f))));
    if (e.terminou && !ESTATICO) {
      raiz.appendChild(h("p", { class: "perguntar" }, h("button", { type: "button", class: "link",
        onclick: function () {
          e.pergunta = "Como corrigir o achado " + (f.vid || "") + " (" + f.title + ")?";
          abrirSecao(e, "assistente");
        } }, "Perguntar ao assistente sobre este achado")));
    }
    return raiz;
  }

  function fichaTecnica(f) {
    var ficha = h("dl", { class: "pares" });
    function par(dt, dd) {
      if (dd) ficha.appendChild(h("div", null, h("dt", null, dt), h("dd", null, dd)));
    }
    par("Identificador", f.vid);
    par("CVSS 3.1", f.cvss !== null && f.cvss !== undefined
      ? Number(f.cvss).toFixed(1).replace(".", ",") + (f.cvss_vector ? ", " +
        f.cvss_vector.replace(/^CVSS:3\.1\//, "") : "") : "");
    par("CWE", f.cwe);
    par("OWASP", f.owasp);
    par("Categoria", f.category_name);
    par("CVE", f.cve ? f.cve + (f.kev ? ", com exploração ativa conhecida" : "") +
      (f.epss !== null && f.epss !== undefined ? ", EPSS " +
        (f.epss * 100).toFixed(1).replace(".", ",") + "%" : "") : "");
    par("Risco", f.risk_score ? Math.round(f.risk_score) + " de 100" : "");
    return ficha;
  }

  // ---- bibliotecas: uma tabela, porque a correção costuma ser uma só

  function dadosBiblioteca(f) {
    var m = /^Dependência (\S+) (\S+) com (?:(\d+) )?vulnerabilidade/.exec(f.title) || [];
    var alvo = /para a versão (\S+) ou superior/.exec((f.recommendations || []).join(" "));
    return { nome: m[1] || f.title, versao: m[2] || "", avisos: Number(m[3] || 1),
             destino: alvo ? alvo[1] : "" };
  }

  function listaBibliotecas(e, caixa) {
    var d = e.dom;
    if (d.achadosDe !== "dependencias") {
      d.achadosDe = "dependencias";
      d.corpoLibs = h("tbody");
      d.filtroLibs = h("div");
      d.topoLibs = h("div", { class: "cartao-topo" });
      limpar(caixa).appendChild(h("section", { class: "cartao" }, d.topoLibs,
        campoBusca(e, "Buscar biblioteca", function () { preencherLibs(e); }), d.filtroLibs,
        h("div", { class: "rolavel" }, h("table", { class: "lista libs" },
          h("thead", null, h("tr", null, h("th", null, "Biblioteca"), h("th", null, "Versão atual"),
            h("th", null, "Atualizar para"), h("th", null, "Gravidade"),
            h("th", null, "Falhas publicadas"))), d.corpoLibs))));
    }
    var abertas = ordenar(e.findings.filter(function (f) { return ehDependencia(f) && emAberto(f); }));
    limpar(d.topoLibs);
    d.topoLibs.appendChild(h("div", null, h("h2", null, abertas.length
      ? plural(abertas.length, "biblioteca para atualizar", "bibliotecas para atualizar")
      : "Nenhuma biblioteca em aberto"),
      h("p", { class: "cartao-sub" }, abertas.length > 1
        ? "Um prompt só pede a correção de todas." : "")));
    if (abertas.length) {
      d.topoLibs.appendChild(botaoPrompt(function () { return promptBibliotecas(abertas); }));
    }
    preencherLibs(e);
  }

  function preencherLibs(e) {
    var d = e.dom, corpo = limpar(d.corpoLibs);
    var lista = ordenar(e.findings.filter(function (f) { return passaFiltro(e, f); }));
    acrescentar(limpar(d.filtroLibs), filtroAtivo(e, function () { preencherLibs(e); }));
    lista.forEach(function (f) {
      var b = dadosBiblioteca(f), aberta = e.aberto === f.id, erro = h("p", { class: "erro" });
      corpo.appendChild(h("tr", { class: f.triage ? "resolvido" : "" },
        h("td", null, h("button", { type: "button", class: "link-seco", "aria-expanded":
          aberta ? "true" : "false", onclick: function () {
            e.aberto = aberta ? "" : f.id; preencherLibs(e); } }, b.nome)),
        h("td", { class: "mono" }, b.versao),
        h("td", null, b.destino ? [h("span", { class: "mono" }, b.destino), " ou superior"]
          : "mais recente"),
        h("td", null, f.triage ? (f.triage === "falso" ? "Alarme falso" : "Corrigida")
          : h("span", { class: "sev " + f.severity }, SEVF[f.severity])),
        h("td", null, num(b.avisos))));
      if (!aberta) return;
      corpo.appendChild(h("tr", { class: "linha-detalhe" }, h("td", { colspan: "5" },
        h("p", null, f.description), h("p", { class: "caminho" }, f.url),
        h("div", { class: "acoes" }, acoesSituacao(e, f, erro)), erro)));
    });
    if (!lista.length) {
      corpo.appendChild(h("tr", null, h("td", { colspan: "5", class: "fraco" },
        "Nenhuma biblioteca com este filtro.")));
    }
  }

  // ---- comparação com a auditoria anterior do mesmo projeto

  function novaDesdeAnterior(e, f) {
    var c = e.scan && e.scan.comparison;
    return !!(c && c.previous_id && (c.new || []).indexOf(f.id) >= 0);
  }

  function comparacao(e) {
    var c = e.scan && e.scan.comparison;
    if (!c || !c.previous_id) return null;
    var fixed = c.fixed || [], novas = (c.new || []).length;
    var numeros = h("div", { class: "comparacao-numeros" },
      h("div", { class: "corrigidas" }, h("b", null, num(fixed.length)),
        h("span", null, fixed.length === 1 ? "corrigida" : "corrigidas")),
      h("div", { class: "novas" }, h("b", null, num(novas)),
        h("span", null, novas === 1 ? "nova" : "novas")),
      h("div", null, h("b", null, num(c.kept || 0)),
        h("span", null, (c.kept || 0) === 1 ? "continua" : "continuam")));
    var lista = null;
    if (fixed.length) {
      lista = h("ul", { class: "linhas corrigidas-lista" });
      fixed.slice(0, 8).forEach(function (x) {
        lista.appendChild(h("li", null, h("span", { class: "sev " + x.severity },
          SEV[x.severity]), " ", h("span", { class: "titulo-corrigido" }, x.title),
          x.file ? h("span", { class: "mono fraco" }, "  " + x.file) : null));
      });
      if (fixed.length > 8) {
        lista.appendChild(h("li", { class: "fraco" }, "e mais " + (fixed.length - 8)));
      }
    }
    var verNovas = novas ? h("button", { class: "link", type: "button", onclick: function () {
      verAchados(e, { modo: "novas" });
    } }, "Ver as novas") : null;
    var ant = ESTATICO ? null : h("a", { class: "link", href: rota("execucao", c.previous_id) },
      "Abrir a auditoria anterior");
    return cartao("Desde a auditoria anterior",
      "Comparado com a auditoria de " + quando(c.previous_at) + ", que tinha " +
        plural(c.previous_total || 0, "falha", "falhas") + ".",
      numeros, lista, h("p", { class: "acoes-linha" }, verNovas, ant));
  }

  // ---- prompt de correção
  //
  // Texto pronto para colar no Lovable, Cursor, v0, Bolt, Claude ou ChatGPT. Leva só o que
  // a ferramenta de IA precisa para corrigir: arquivo, linha, o trecho (já censurado),
  // o problema e a correção recomendada. Valores de segredos nunca entram.

  var REGRAS_PROMPT = [
    "Altere só o necessário para corrigir esta falha, sem mudar o comportamento do " +
      "restante da aplicação.",
    "Se a correção exigir mudança no banco de dados (por exemplo, políticas de RLS no " +
      "Supabase), crie a migração correspondente.",
    "Não coloque chaves, senhas ou tokens no código. Use variáveis de ambiente que só o " +
      "servidor lê.",
    "Ao terminar, explique em poucas linhas o que foi alterado e como testar."];

  function cercaCodigo(texto) {
    var cerca = "```";
    while (String(texto).indexOf(cerca) >= 0) cerca += "`";
    return cerca + "\n" + texto + "\n" + cerca;
  }

  function blocoFalha(f, n) {
    var L = [];
    var titulo = (n ? n + ". " : "") + f.title;
    L.push((n ? "## " : "Falha: ") + titulo);
    L.push("Gravidade: " + SEV[f.severity] + (f.cwe ? " (" + f.cwe + ")" : ""));
    if (f.file) L.push("Arquivo: " + f.file + (f.line ? ", linha " + f.line : ""));
    if ((f.locations || []).length) {
      L.push("A mesma falha também aparece em: " + f.locations.slice(0, 15).join(", ") +
        (f.locations.length > 15 ? " e outros " + (f.locations.length - 15) : ""));
    }
    if (f.evidence && f.category !== 1) {
      L.push("", "Trecho atual:", cercaCodigo(f.evidence));
    }
    if (f.description) L.push("", "O problema: " + f.description);
    var recs = (f.recommendations && f.recommendations.length) ? f.recommendations
      : (f.remediation ? [f.remediation] : []);
    if (recs.length) {
      L.push("", "Como corrigir:");
      recs.forEach(function (r) { L.push("- " + r); });
    }
    if (f.category === 1) {
      L.push("- Depois de tirar o valor do código, gere uma nova chave no serviço de " +
        "origem: a chave que esteve no código deve ser considerada exposta.");
    }
    if (!confirmado(f)) {
      L.push("", "Atenção: este item é um indício, ainda não confirmado. Antes de alterar, " +
        "confirme se o trecho é de fato explorável. Se não for, explique por quê e não " +
        "altere nada.");
    }
    return L.join("\n");
  }

  function promptCorrecao(f) {
    return "Corrija esta falha de segurança no meu projeto. Ela foi encontrada por uma " +
      "auditoria de código do OpenKlock.\n\n" + blocoFalha(f) + "\n\nRegras:\n" +
      REGRAS_PROMPT.map(function (r) { return "- " + r; }).join("\n") + "\n";
  }

  function promptVarias(lista) {
    return "Corrija as falhas de segurança abaixo no meu projeto. Elas foram encontradas " +
      "por uma auditoria de código do OpenKlock e estão em ordem de prioridade: corrija " +
      "uma de cada vez, começando pela primeira.\n\n" +
      lista.map(function (f, i) { return blocoFalha(f, i + 1); }).join("\n\n") +
      "\n\nRegras:\n" + REGRAS_PROMPT.map(function (r) { return "- " + r; }).join("\n") +
      "\n- Ao final, liste o que foi corrigido em cada item.\n";
  }

  // Bibliotecas entram em uma lista curta: nome, versão atual e para onde ir.
  function linhasBibliotecas(lista) {
    return lista.map(function (f) {
      var b = dadosBiblioteca(f);
      return "- " + b.nome + ": de " + b.versao + " para " + (b.destino
        ? b.destino + " ou superior" : "a versão mais recente sem falha conhecida") +
        " (" + (f.file || "") + ", gravidade " + SEVF[f.severity].toLowerCase() + ")";
    }).join("\n");
  }

  var REGRAS_BIBLIOTECAS = [
    "Use o gerenciador de pacotes do projeto e atualize também o lockfile.",
    "Se a biblioteca for indireta, atualize a dependência que a traz ou force a versão " +
      "corrigida.",
    "Se a atualização mudar a versão principal, ajuste o código que usa a biblioteca.",
    "Se não houver versão corrigida, sugira uma alternativa mantida e explique a troca antes " +
      "de fazer.",
    "Rode os testes e o build depois de atualizar e diga o que mudou."];

  function regras(lista) { return lista.map(function (r) { return "- " + r; }).join("\n"); }

  function promptBibliotecas(lista) {
    return "Atualize as bibliotecas abaixo no meu projeto. Elas têm vulnerabilidade " +
      "publicada e foram encontradas por uma auditoria de código do OpenKlock.\n\n" +
      linhasBibliotecas(lista) + "\n\nRegras:\n" + regras(REGRAS_BIBLIOTECAS) + "\n";
  }

  function promptTarefa(t, fs) {
    if (t.kind === "bibliotecas") return promptBibliotecas(fs);
    return fs.length === 1 ? promptCorrecao(fs[0]) : promptVarias(fs);
  }

  // O plano inteiro em um texto só, na ordem das tarefas. O limite de trechos evita um
  // prompt grande demais para a ferramenta de IA.
  function promptPlano(e, plano) {
    var limite = 25, usados = 0, fora = 0, temLibs = false;
    var partes = plano.tasks.map(function (t, i) {
      var fs = achadosDaTarefa(e, t), cab = "# Tarefa " + (i + 1) + ": " + t.title;
      if (t.kind === "bibliotecas") {
        temLibs = true;
        return cab + "\n\n" + linhasBibliotecas(fs);
      }
      var cabem = fs.slice(0, Math.max(0, limite - usados));
      usados += cabem.length;
      fora += fs.length - cabem.length;
      return cab + "\n\n" + cabem.map(function (f, k) { return blocoFalha(f, k + 1); }).join("\n\n");
    });
    return "Execute o plano de correção de segurança abaixo no meu projeto. Ele foi montado " +
      "por uma auditoria de código do OpenKlock. Faça uma tarefa de cada vez, na ordem.\n\n" +
      partes.join("\n\n") + (fora ? "\n\nHá mais " + fora + " itens na auditoria, fora deste " +
      "texto." : "") + "\n\nRegras:\n" + regras(REGRAS_PROMPT) +
      (temLibs ? "\n\nPara as bibliotecas:\n" + regras(REGRAS_BIBLIOTECAS) : "") +
      "\n\nAo final, liste o que foi corrigido em cada tarefa.\n";
  }

  // Copia para a área de transferência. Em página local (localhost) o navegador libera a
  // API moderna; o caminho antigo fica de reserva.
  function copiar(texto, botao, rotulo) {
    function feito(ok) {
      botao.textContent = ok ? "Copiado" : "Não foi possível copiar";
      setTimeout(function () { botao.textContent = rotulo; }, 2200);
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(texto).then(function () { feito(true); },
                                                function () { feito(false); });
      return;
    }
    var area = h("textarea", { style: "position:fixed;left:-9999px" });
    area.value = texto;
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (x) { ok = false; }
    document.body.removeChild(area);
    feito(ok);
  }

  function blocoCodigo(texto, primeira, alvoIni, alvoFim) {
    var pre = h("div", { class: "codigo", role: "figure" });
    String(texto || "").split("\n").forEach(function (linha, i) {
      var n = primeira ? primeira + i : null;
      var marcada = n !== null && alvoIni && n >= alvoIni && n <= (alvoFim || alvoIni);
      pre.appendChild(h("div", { class: "ln" + (marcada ? " alvo" : "") },
        h("span", { class: "n" }, n === null ? "" : String(n)),
        h("span", { class: "c" }, linha || " ")));
    });
    return pre;
  }

  function blocoValidacao(f) {
    var ol = h("ol", { class: "validacao" });
    var fontes = (f.sources || []).filter(function (x) { return x !== "segunda leitura"; });
    ol.appendChild(h("li", null, h("b", null, "Encontrado por "),
      fontes.length ? fontes.join(", ") : "verificação automatizada", "."));
    var c = f.checks || {};
    if (c.arquivo) {
      ol.appendChild(h("li", { class: c.trecho ? "" : "atencao" },
        h("b", null, "Conferência automática: "),
        c.trecho ? "o arquivo, a linha e o trecho exibido conferem com o código."
          : "o arquivo e a linha existem, mas o trecho não confere. Vale abrir o arquivo " +
            "e conferir."));
    }
    var v = f.validation || {};
    var texto;
    if (v.by === "segunda leitura" && v.verdict === "confirmado") {
      texto = [h("b", null, "Segunda leitura: "), "uma leitura independente tentou " +
        "derrubar o achado e não conseguiu. " + (v.reason || "")];
    } else if (v.by === "segunda leitura" && v.verdict === "precisa_validar") {
      texto = [h("b", null, "Segunda leitura: "), "não foi possível confirmar só com o " +
        "código lido. " + (v.reason || "") + (v.pending ? " Falta conferir: " + v.pending : "")];
    } else if (v.verdict === "nao_contestado") {
      texto = [h("b", null, "Segunda leitura: "), "não pôde ser feita para este achado."];
    } else if (ehDependencia(f)) {
      texto = [h("b", null, "Base pública: "), "a versão usada consta em aviso publicado; " +
        "não depende de leitura do código."];
    } else if (confirmado(f)) {
      texto = [h("b", null, "Regra de precisão alta: "), "o padrão encontrado caracteriza a " +
        "falha por si só."];
    } else {
      texto = [h("b", null, "Segunda leitura: "), S.saude && S.saude.ai && S.saude.ai.configured
        ? "não realizada nesta auditoria." : "disponível com IA conectada, em Configurações."];
    }
    var li = h("li", { class: v.verdict === "precisa_validar" ? "atencao" : "" });
    acrescentar(li, texto);
    ol.appendChild(li);
    return ol;
  }

  function dadoExec(e, chave) {
    return e[chave] || (e.scan && e.scan[chave]) || null;
  }

  // ---- aba: mapa e cobertura

  function abaMapa(e, caixa) {
    limpar(caixa);
    var m = dadoExec(e, "project_map"), cob = dadoExec(e, "coverage");
    var guias = dadoExec(e, "guides") || [];
    if (!m) {
      caixa.appendChild(h("p", { class: "vazio" }, e.terminou
        ? "Esta auditoria não tem mapa do projeto."
        : "O mapa do projeto aparece aqui logo depois da identificação da stack."));
      return;
    }
    var r = m.resumo || {};
    var numeros = h("div", { class: "numeros quatro" });
    [[r.entradas, "Pontos de entrada"], [r.sem_sinal_de_login, "Sem sinal de login"],
     [r.componentes, "Componentes sensíveis"], [(m.fronteiras || []).length,
      "Fronteiras de confiança"]].forEach(function (x) {
      numeros.appendChild(h("div", { class: x[0] ? "" : "zero" },
        h("span", { class: "n" }, num(x[0] || 0)), h("span", { class: "l" }, x[1])));
    });
    caixa.appendChild(h("p", { class: "sub" }, "Antes de procurar falhas, o OpenKlock " +
      "mapeia por onde os dados entram, onde ficam login, banco e chamadas a terceiros, e " +
      "o que foi revisado por qual camada. O mapa sai da leitura dos arquivos; nada é " +
      "executado."));
    caixa.appendChild(numeros);

    if ((m.fronteiras || []).length) {
      var tf = h("tbody");
      m.fronteiras.forEach(function (fr) {
        tf.appendChild(h("tr", null, h("td", null, fr.de), h("td", null, fr.para),
          h("td", { class: "pequeno sub" }, fr.por)));
      });
      caixa.appendChild(h("section", { class: "cartao" }, h("h2", null, "Fronteiras de confiança"),
        h("p", { class: "sub pequeno" }, "Onde um lado precisa desconfiar do outro: é nessas " +
          "passagens que as falhas costumam aparecer."),
        h("div", { class: "rolavel" }, h("table", { class: "lista" },
          h("thead", null, h("tr", null, h("th", null, "De"), h("th", null, "Para"),
            h("th", null, "Por onde"))), tf))));
    }

    if ((m.entradas || []).length) {
      var te = h("tbody");
      var limiteEnt = e.todasEntradas ? 300 : 20;
      m.entradas.slice(0, limiteEnt).forEach(function (en) {
        var lido = cob && (cob.unidades || []).some(function (u) {
          return u.tipo === "entrada" && u.arquivo === en.arquivo && u.leitura === "lido pela IA";
        });
        te.appendChild(h("tr", { class: "clicavel", tabindex: "0", onclick: function () {
            verAchados(e, { arquivo: en.arquivo }); } },
          h("td", { class: "mono" }, en.metodo + " " + en.caminho),
          h("td", { class: "mono pequeno sub" }, en.arquivo + ":" + en.linha),
          h("td", { class: "pequeno " + (en.protecao === "nenhum sinal de login" ? "alerta" : "sub") },
            en.protecao),
          h("td", { class: "pequeno " + (lido ? "sub" : "fraco") },
            lido ? "lido pela IA" : "regras e ferramentas")));
      });
      caixa.appendChild(h("section", { class: "cartao" }, h("h2", null, "Pontos de entrada (" +
          num(m.entradas.length) + ")"),
        h("p", { class: "sub pequeno" }, "A coluna de proteção é um indício de leitura: " +
          "um middleware de login citado na rota, por exemplo. Clique para ver os achados " +
          "do arquivo."),
        h("div", { class: "rolavel" }, h("table", { class: "lista" },
          h("thead", null, h("tr", null, h("th", null, "Entrada"), h("th", null, "Local"),
            h("th", null, "Proteção"), h("th", null, "Análise"))), te)),
        m.entradas.length > 20 ? h("button", { class: "link", type: "button",
          onclick: function () { e.todasEntradas = !e.todasEntradas; marcar("mapa"); } },
          e.todasEntradas ? "Mostrar só as primeiras" : "Mostrar todas (" +
            num(m.entradas.length) + ")") : null));
    }

    if ((m.componentes || []).length) {
      var tc = h("tbody");
      m.componentes.forEach(function (c) {
        tc.appendChild(h("tr", null, h("td", null, c.nome),
          h("td", { class: "pequeno sub" }, plural(c.total, "arquivo", "arquivos") +
            (c.no_navegador ? ", " + c.no_navegador + " no navegador" : "")),
          h("td", { class: "mono pequeno fraco" }, c.arquivos.slice(0, 3).join(", ") +
            (c.total > 3 ? " e outros" : ""))));
      });
      caixa.appendChild(h("section", { class: "cartao" }, h("h2", null, "Componentes sensíveis"),
        h("table", { class: "lista" }, tc)));
    }

    if (cob) {
      var tcam = h("tbody");
      (cob.camadas || []).forEach(function (c) {
        tcam.appendChild(h("tr", null, h("td", null, c.camada),
          h("td", { class: "pequeno " + (c.rodou ? "sub" : "fraco") },
            c.rodou ? "executada" : "não executada"),
          h("td", { class: "pequeno sub" }, c.arquivos === null || c.arquivos === undefined
            ? "" : plural(c.arquivos, "arquivo", "arquivos"))));
      });
      var bloco = h("section", { class: "cartao" }, h("h2", null, "Cobertura da auditoria"),
        h("p", { class: "sub pequeno" }, num(cob.analisados) + " arquivos analisados, " +
          num(cob.arquivos_codigo) + " de código, " + num(cob.lidos_ia) +
          " lidos por inteiro pela IA" + (cob.fora ? "; " + num(cob.fora) +
          " fora (binários, grandes ou ignorados)" : "") + "."),
        h("table", { class: "lista" }, tcam));
      if ((cob.lacunas || []).length) {
        var ul = h("ul", { class: "lacunas" });
        cob.lacunas.forEach(function (l) { ul.appendChild(h("li", null, l)); });
        bloco.appendChild(h("h4", null, "O que ficou de fora ou merece atenção"));
        bloco.appendChild(ul);
      }
      caixa.appendChild(bloco);
    }

    if (guias.length) {
      var lg = h("div", { class: "guias" });
      guias.forEach(function (g) {
        var ulg = h("ul");
        g.pontos.forEach(function (p) { ulg.appendChild(h("li", null, p)); });
        lg.appendChild(h("details", null, h("summary", null, g.titulo + " (" + g.itens +
          " pontos)"), ulg));
      });
      caixa.appendChild(h("section", { class: "cartao" }, h("h2", null, "Guias aplicados à stack"),
        h("p", { class: "sub pequeno" }, "Com IA conectada, a leitura e a segunda leitura " +
          "consideram estes pontos, além do catálogo das 14 categorias."), lg));
    }
  }

  // ---- aba: modelo de ameaças

  function abaAmeacas(e, caixa) {
    limpar(caixa);
    var t = dadoExec(e, "threat_model");
    if (!t) {
      caixa.appendChild(h("p", { class: "vazio" }, e.terminou
        ? "Esta auditoria não tem modelo de ameaças."
        : "O rascunho do modelo de ameaças aparece aqui no fim da auditoria."));
      return;
    }
    caixa.appendChild(h("p", { class: "sub" }, "Rascunho no formato STRIDE, montado a partir " +
      "do mapa do projeto e dos achados desta auditoria. É um ponto de partida para a " +
      "equipe revisar e completar, útil também como evidência em ISO 27001 e em " +
      "questionários de segurança de clientes."));
    if (e.terminou && e.status === "done" && !ESTATICO) {
      caixa.appendChild(h("p", null, h("a", { class: "botao sec menor",
        href: "/api/scan/" + e.id + "/report?format=ameacas" }, "Baixar em Markdown")));
    }
    caixa.appendChild(h("div", { class: "cartoes duas-col" },
      cartao("Ativos", null, listaSimples(t.ativos)),
      cartao("Atores", null, listaSimples(t.atores))));
    var lista = h("div", { class: "ameacas" });
    (t.ameacas || []).forEach(function (a) {
      var classe = a.situacao === "falha encontrada" ? "falha"
        : (a.situacao === "indício a revisar" ? "indicio" : "");
      var achados = h("span");
      (a.achados || []).forEach(function (vid, i) {
        if (i) achados.appendChild(document.createTextNode(", "));
        var f = e.findings.filter(function (x) { return x.vid === vid; })[0];
        achados.appendChild(f ? h("button", { class: "link", type: "button",
          onclick: function () { abrirAchado(e, f.id); } }, vid) : document.createTextNode(vid));
      });
      lista.appendChild(h("section", { class: "ameaca " + classe },
        h("p", { class: "tipo" }, a.tipo),
        h("h4", null, a.ameaca),
        h("dl", { class: "ficha" },
          h("div", null, h("dt", null, "Onde"), h("dd", null, a.onde)),
          h("div", null, h("dt", null, "Situação"), h("dd", null, a.situacao,
            (a.achados || []).length ? h("span", null, ": ", achados) : null)),
          h("div", null, h("dt", null, "O que conferir"), h("dd", null, a.verificar)))));
    });
    caixa.appendChild(lista);
  }

  function listaSimples(itens) {
    var ul = h("ul", { class: "simples" });
    (itens || []).forEach(function (x) { ul.appendChild(h("li", null, x)); });
    return ul;
  }

  // ---- aba: arquivos ou hosts

  function abaArquivos(e, caixa) {
    limpar(caixa);
    var corpo = h("tbody");
    function filtrar(chave) {
      verAchados(e, { arquivo: chave });
    }
    if (e.mode === "review") {
      var mapa = {};
      (e.files || []).forEach(function (a) { mapa[a.path] = a; });
      e.findings.forEach(function (f) {
        if (f.file && !mapa[f.file]) mapa[f.file] = { path: f.file, side: "", lines: 0,
                                                       reviewed: false };
      });
      var linhas = Object.keys(mapa).map(function (k) {
        var meus = e.findings.filter(function (f) { return f.file === k; });
        var c = {};
        meus.forEach(function (f) { c[f.severity] = (c[f.severity] || 0) + 1; });
        return { a: mapa[k], total: meus.length, c: c,
                 pior: meus.reduce(function (m, f) { return Math.max(m, PESO[f.severity]); }, 0) };
      }).sort(function (x, y) { return (y.pior - x.pior) || (y.total - x.total) ||
                                       x.a.path.localeCompare(y.a.path); });
      if (!linhas.length) {
        caixa.appendChild(h("p", { class: "vazio" }, "Os arquivos com achados aparecem aqui."));
        return;
      }
      linhas.forEach(function (l) {
        corpo.appendChild(h("tr", { class: l.total ? "clicavel" : "", tabindex: l.total ? "0" : null,
          onclick: l.total ? function () { filtrar(l.a.path); } : null },
          h("td", { class: "mono" }, l.a.path),
          h("td", { class: "pequeno sub" }, l.a.side + (l.a.route ? ", rota" : "")),
          h("td", null, l.total ? resumoSeveridades(l.c) : h("span", { class: "fraco" }, "nenhum")),
          h("td", { class: "pequeno " + (l.a.reviewed ? "sub" : "fraco") },
            l.a.reviewed ? "lido pela IA" : "busca por padrões")));
      });
      caixa.appendChild(h("div", { class: "cartao rolavel" }, h("table", { class: "lista" },
        h("thead", null, h("tr", null, h("th", null, "Arquivo"), h("th", null, "Lado"),
          h("th", null, "Achados"), h("th", null, "Análise"))), corpo)));
      return;
    }
    var hosts = {};
    e.findings.forEach(function (f) {
      var k = f.host || "(sem host)";
      (hosts[k] = hosts[k] || []).push(f);
    });
    var nomes = Object.keys(hosts).sort(function (a, b) {
      return hosts[b].length - hosts[a].length;
    });
    if (!nomes.length) {
      caixa.appendChild(h("p", { class: "vazio" }, "Os hosts com achados aparecem aqui."));
      return;
    }
    nomes.forEach(function (n) {
      var c = {};
      hosts[n].forEach(function (f) { c[f.severity] = (c[f.severity] || 0) + 1; });
      corpo.appendChild(h("tr", { class: "clicavel", tabindex: "0",
        onclick: function () { filtrar(n); } },
        h("td", { class: "mono" }, n), h("td", null, resumoSeveridades(c)),
        h("td", { class: "pequeno sub" }, hosts[n].slice(0, 2).map(function (f) {
          return f.title; }).join("; "))));
    });
    caixa.appendChild(h("div", { class: "rolavel" }, h("table", { class: "lista" },
      h("thead", null, h("tr", null, h("th", null, "Host"), h("th", null, "Achados"),
        h("th", null, "Principais"))), corpo)));
  }

  // ---- aba: linha do tempo

  function abaTempo(e, caixa, primeira) {
    if (primeira || !e.dom.tempo || !caixa.contains(e.dom.tempo)) {
      limpar(caixa);
      e.filtroTempo = e.filtroTempo || "tudo";
      var filtros = h("div", { class: "modos" });
      [["tudo", "Tudo"], ["etapa", "Etapas"], ["achado", "Achados"], ["msg", "Mensagens"]]
        .forEach(function (o) {
          filtros.appendChild(h("button", { type: "button", 
            "aria-pressed": e.filtroTempo === o[0] ? "true" : "false", onclick: function () {
              e.filtroTempo = o[0]; e.dom.tempo = null; marcar("registro");
            } }, o[1]));
        });
      e.dom.tempo = h("ol", { class: "tempo" });
      e.tempoDesenhado = 0;
      caixa.appendChild(filtros);
      caixa.appendChild(e.dom.tempo);
    }
    var ol = e.dom.tempo;
    for (var i = e.tempoDesenhado; i < e.tempo.length; i++) {
      var x = e.tempo[i];
      if (e.filtroTempo !== "tudo" && x.tipo !== e.filtroTempo) continue;
      var classe = x.tipo === "etapa" ? "etapa" : (x.tipo === "achado" ? "achado-ev" : "msg");
      ol.appendChild(h("li", { class: classe + (x.hit ? " hit" : "") },
        h("span", { class: "t" }, relogio(x.t)),
        x.tipo === "achado" ? h("span", { class: "q sev " + x.sev }, x.quem)
          : h("span", { class: "q" }, x.quem),
        h("span", { class: "m" }, x.texto)));
    }
    e.tempoDesenhado = e.tempo.length;
    if (!ol.children.length && !ol.nextSibling) {
      caixa.appendChild(h("p", { class: "vazio" }, "Nada registrado ainda."));
    } else if (ol.children.length && ol.nextSibling) {
      caixa.removeChild(ol.nextSibling);
    }
  }

  // ---- aba: atividade

  function abaAtividade(e, caixa, primeira) {
    if (primeira || !e.dom.registro || !caixa.contains(e.dom.registro)) {
      limpar(caixa);
      e.dom.registro = h("div", { class: "registro", role: "log", "aria-live": "off" });
      e.logsDesenhados = 0;
      caixa.appendChild(e.dom.registro);
    }
    var r = e.dom.registro;
    var noFim = r.scrollTop + r.clientHeight >= r.scrollHeight - 30;
    for (var i = e.logsDesenhados; i < e.logs.length; i++) {
      var l = e.logs[i];
      r.appendChild(h("div", { class: l.kind === "hit" ? "hit" : (l.kind === "erro" ? "erro" : "") },
        h("span", { class: "f" }, relogio(l.t) + "  " + l.tool + "  "), l.message));
    }
    e.logsDesenhados = e.logs.length;
    if (noFim) r.scrollTop = r.scrollHeight;
  }

  // ---- aba: assistente

  function abaAssistente(e, caixa) {
    limpar(caixa);
    var ia = S.saude.ai || {};
    caixa.appendChild(h("p", { class: "sub" }, ia.configured
      ? "Pergunte sobre o resultado. As respostas usam os achados desta execução e o " +
        "modelo " + ia.model + "."
      : "Sem IA conectada, as respostas são montadas a partir dos próprios achados."));
    var conversa = h("div", { class: "conversa", "aria-live": "polite" });
    function pintar() {
      limpar(conversa);
      e.conversa.forEach(function (c) {
        conversa.appendChild(h("div", { class: "fala " + (c.de === "voce" ? "voce" : "") },
          h("div", { class: "quem" }, c.de === "voce" ? "Pergunta" : "Resposta"),
          h("div", { class: "txt" }, c.texto)));
      });
    }
    var campo = h("input", { type: "text", placeholder: "Escreva a pergunta",
                             "aria-label": "Pergunta", value: e.pergunta || "" });
    e.pergunta = "";
    var botao = h("button", { class: "botao", type: "submit" }, "Perguntar");
    function perguntar(texto) {
      texto = (texto || "").trim();
      if (!texto) return;
      e.conversa.push({ de: "voce", texto: texto });
      campo.value = "";
      botao.disabled = true;
      pintar();
      api("/api/ai/chat", { method: "POST", body: { scan_id: e.id, question: texto } })
        .then(function (r) { e.conversa.push({ de: "ia", texto: r.answer }); },
              function (er) { e.conversa.push({ de: "ia", texto: er.message }); })
        .then(function () { botao.disabled = false; pintar(); campo.focus(); });
    }
    var sugestoes = h("div", { class: "sugestoes" });
    ["O que corrigir primeiro?", "Quais achados expõem dados pessoais?",
     "Explique o achado mais grave para quem não é da área."].forEach(function (s) {
      sugestoes.appendChild(h("button", { class: "link", type: "button",
        onclick: function () { perguntar(s); } }, s));
    });
    pintar();
    caixa.appendChild(conversa);
    caixa.appendChild(sugestoes);
    caixa.appendChild(h("form", { class: "pergunta", onsubmit: function (ev) {
      ev.preventDefault(); perguntar(campo.value); } }, campo, botao));
  }

  // ---- relatório

  var FORMATOS = [
    ["html", "Página HTML", "Abre no navegador e funciona no celular.", "HTML", "Abrir"],
    ["docx", "Word", "Editável no Word e no Google Docs.", "DOCX", "Baixar"],
    ["md", "Markdown", "Para issue, wiki ou pull request.", "Markdown", "Baixar"],
    ["csv", "Planilha CSV", "Um achado por linha.", "CSV", "Baixar"],
    ["sarif", "SARIF", "Para o GitHub code scanning e pipelines de CI.", "SARIF", "Baixar"],
    ["json", "findings.json", "Todos os dados, para alimentar outras ferramentas.",
     "findings.json", "Abrir"]];

  function abaRelatorio(e, caixa) {
    limpar(caixa);
    if (!e.terminou || e.status !== "done") {
      caixa.appendChild(h("p", { class: "vazio" }, e.terminou
        ? "A auditoria não foi concluída, então não há relatório."
        : "O relatório fica disponível quando a auditoria terminar."));
      return;
    }
    var formatos = (S.saude.review && S.saude.review.formats) || [], scan = e.scan || {};
    var pdf = formatos.indexOf("PDF") >= 0;
    function endereco(f) { return "/api/scan/" + e.id + "/report?format=" + f; }
    function grande(titulo, texto, itens, formato) {
      var acao;
      if (ESTATICO) acao = h("p", { class: "fraco" }, "Disponível ao rodar no seu computador.");
      else if (pdf) {
        acao = h("div", { class: "acoes" },
          h("a", { class: "botao", target: "_blank", rel: "noopener", href: endereco(formato) },
            "Abrir PDF"),
          h("a", { class: "botao suave", href: endereco(formato) + "&download=1" }, "Baixar"));
      } else {
        acao = h("p", { class: "fraco" }, "O PDF exige um Chromium instalado (a versão em " +
          "Docker já traz). Abra a página HTML e use Imprimir, Salvar como PDF.");
      }
      return h("section", { class: "cartao entrega" }, h("h2", null, titulo),
        h("p", null, texto), listaSimples(itens), acao);
    }
    caixa.appendChild(h("div", { class: "cartoes duas-col" },
      grande("Relatório completo", "Para quem corrige e para guardar como evidência.",
        ["Capa, sumário e plano de correção", "Cada falha com trecho, impacto e correção",
         "Escopo, metodologia, cobertura e modelo de ameaças"], "pdf"),
      grande("Resumo executivo", "Para enviar a quem decide. Uma ou duas páginas.",
        ["Nível de risco em uma nota", "Plano em ordem, com horas de trabalho",
         "O que a auditoria não cobre"], "executivo")));

    var ul = h("ul", { class: "formatos" });
    FORMATOS.forEach(function (f) {
      var tem = formatos.indexOf(f[3]) >= 0 && !ESTATICO;
      ul.appendChild(h("li", null, h("b", null, f[1]), h("span", null, f[2]), tem
        ? h("a", { class: "link", target: f[4] === "Abrir" ? "_blank" : null, rel: "noopener",
                   href: endereco(f[0]) }, f[4])
        : h("span", { class: "fraco" }, ESTATICO ? "ao rodar localmente" : "indisponível")));
    });
    if (scan.threat_model && (scan.threat_model.ameacas || []).length && !ESTATICO) {
      ul.appendChild(h("li", null, h("b", null, "Modelo de ameaças"),
        h("span", null, "Rascunho STRIDE em Markdown, para revisar com a equipe."),
        h("a", { class: "link", href: endereco("ameacas") }, "Baixar")));
    }
    caixa.appendChild(cartao("Outros formatos", null, ul));

    if ((scan.attack_chain || []).length) {
      var cadeia = h("ol", { class: "cadeia" });
      scan.attack_chain.forEach(function (c) {
        cadeia.appendChild(h("li", null, h("b", null, c.passo), h("p", null, c.descricao)));
      });
      caixa.appendChild(cartao("Cadeia de ataque", null, cadeia));
    }
    if ((scan.not_found || []).length) {
      var tb = h("tbody");
      scan.not_found.forEach(function (n) {
        tb.appendChild(h("tr", null, h("td", null, n.vetor), h("td", null, n.motivo)));
      });
      caixa.appendChild(h("details", { class: "cartao dobra" }, h("summary", null,
        "Verificações sem achado (" + num(scan.not_found.length) + ")"),
        h("div", { class: "rolavel" }, h("table", { class: "lista" }, tb))));
    }
    if ((scan.discarded || []).length) {
      var td = h("tbody");
      scan.discarded.slice(0, 60).forEach(function (x) {
        td.appendChild(h("tr", null, h("td", null, x.titulo, h("br"),
          h("span", { class: "mono fraco" }, x.arquivo + ":" + x.linha)), h("td", null, x.motivo)));
      });
      caixa.appendChild(h("details", { class: "cartao dobra" }, h("summary", null,
        "Descartados na validação (" + num(scan.discarded.length) + ")"),
        h("div", { class: "rolavel" }, h("table", { class: "lista" }, td))));
    }
  }

  // ------------------------------------------------------------------ partida

  function carregarBase() {
    return Promise.all([api("/api/health"), api("/api/meta").catch(function () { return null; })])
      .then(function (r) {
        S.saude = r[0];
        S.meta = r[1];
        if (S.saude && S.saude.auth_required && !S.saude.authenticated) {
          S.precisaToken = true;
          S.saude = null;
        }
      });
  }

  window.addEventListener("hashchange", aoMudarRota);
  // Um arquivo solto fora da área de envio não deve fazer o navegador sair da página.
  ["dragover", "drop"].forEach(function (t) {
    window.addEventListener(t, function (ev) {
      if (!(ev.target && ev.target.closest && ev.target.closest(".soltar"))) ev.preventDefault();
    });
  });
  S.rota = lerRota();
  carregarBase().then(desenhar, function (e) {
    desenharTopo();
    limpar(document.getElementById("conteudo")).appendChild(
      h("p", { class: "aviso erro" }, e.message));
  });
})();
