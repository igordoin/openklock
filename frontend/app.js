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

  function duracao(seg) {
    seg = Math.max(0, Math.round(seg));
    if (seg < 60) return seg + " s";
    var m = Math.floor(seg / 60), s = seg % 60;
    return m + " min" + (s ? " " + s + " s" : "");
  }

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
    var d = ESTATICO, metodo = o.method || "GET";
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

  var ROTAS = [["inicio", "Nova auditoria", "nova"],
               ["execucoes", "Histórico", "lista"],
               ["ia", "Configurações", "ajustes"],
               ["sobre", "Sobre", "sobre"]];

  // Endereço de uma tela. A interface local usa "#/tela/id". A página gravada usa
  // "#tela-id", o único formato que alguns serviços de hospedagem repassam à página.
  function rota(nome, arg) {
    if (ESTATICO) return "#" + nome + (arg ? "-" + arg : "");
    return "#/" + (nome === "inicio" ? "" : nome) + (arg ? "/" + arg : "");
  }

  function lerRota() {
    var partes = (location.hash || "#/").replace(/^#\/?/, "").split(/[\/-]/);
    var nome = partes[0] || "inicio";
    if (["inicio", "auditar", "execucoes", "execucao", "ia", "sobre"].indexOf(nome) < 0) {
      nome = "inicio";
    }
    return { nome: nome, arg: (partes[1] || "").replace(/[^a-z0-9]/gi, "") };
  }

  function ir(nome, arg) {
    var hash = rota(nome, arg);
    if (location.hash === hash) aoMudarRota(); else location.hash = hash;
  }

  function aoMudarRota() {
    // O atalho "Ir para o conteúdo" muda a âncora, mas não é uma troca de tela.
    if (location.hash === "#conteudo") return;
    var nova = lerRota();
    if (S.rota.nome === "execucao" && (nova.nome !== "execucao" || nova.arg !== S.rota.arg)) {
      encerrarExecucao();
    }
    S.rota = nova;
    desenhar();
    window.scrollTo(0, 0);
  }

  function desenharTopo() {
    var nav = limpar(document.getElementById("nav"));
    // Na tela de uma auditoria nenhum item do menu fica aceso: o caminho de volta ao
    // histórico aparece acima do título da auditoria.
    var atual = S.rota.nome === "auditar" ? "inicio"
      : (S.rota.nome === "execucao" ? "" : S.rota.nome);
    ROTAS.forEach(function (r) {
      nav.appendChild(h("a", { href: rota(r[0]),
                               "aria-current": r[0] === atual ? "page" : null },
                        icone(r[2]), r[1]));
    });
    var marca = document.querySelector(".marca");
    if (marca) marca.setAttribute("href", rota("inicio"));
    var ia = limpar(document.getElementById("topo-ia"));
    if (S.saude && S.saude.ai) {
      var txt = S.saude.ai.configured
        ? "IA ligada: " + (S.saude.ai.model || S.saude.ai.provider) : "IA desligada";
      ia.appendChild(h("a", { href: rota("ia"),
                              class: "link" + (S.saude.ai.configured ? " ligada" : "") }, txt));
    }
    var ver = document.getElementById("versao");
    if (ver) ver.textContent = S.saude && S.saude.version ? "v" + S.saude.version : "";
    var pe = limpar(document.getElementById("rodape"));
    var v = S.saude ? S.saude.version : "";
    pe.appendChild(h("span", null, "OpenKlock" + (v ? " " + v : "") +
                     ", criado por Igor Doin, pesquisador de cibersegurança."));
    if (S.meta && /^https:\/\/github\.com\//.test(S.meta.repo || "")) {
      pe.appendChild(h("a", { href: S.meta.repo, rel: "noopener noreferrer",
                              target: "_blank" }, "Código no GitHub"));
    }
    pe.appendChild(h("span", null, "Use apenas em código e sistemas próprios ou com " +
                     "autorização."));
  }

  function desenhar() {
    desenharTopo();
    var main = document.getElementById("conteudo");
    if (S.precisaToken) { limpar(main).appendChild(telaToken()); return; }
    if (!S.saude) { limpar(main).appendChild(h("p", { class: "sub" }, "Carregando.")); return; }
    var r = S.rota.nome;
    if (r === "execucao") { telaExecucao(main); return; }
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
      return x === "findings.json" ? "JSON" : (x === "markdown" ? "Markdown" : x.toUpperCase());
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

  function rotuloModo() { return "Auditoria de código"; }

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

  function avisar(mensagem) {
    var main = document.getElementById("conteudo");
    var antigo = main.querySelector(".aviso-topo");
    if (antigo) main.removeChild(antigo);
    main.insertBefore(h("p", { class: "aviso erro aviso-topo", role: "alert" }, mensagem),
                      main.firstChild);
    window.scrollTo(0, 0);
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
    sobre: ["c12 12 9", "M12 11v5.5", "M12 7.6h.01"]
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

  // Lista de auditorias em cartões: alvo, achados por severidade, estado e data.
  function listaAuditorias(itens) {
    if (!itens || !itens.length) {
      return h("p", { class: "vazio sub" }, "Nenhuma auditoria ainda. As auditorias feitas " +
               "neste computador aparecem aqui.");
    }
    var lista = h("div", { class: "recentes-lista" });
    itens.forEach(function (x) {
      lista.appendChild(h("a", { class: "recente", href: rota("execucao", x.id) },
        h("span", null, h("b", null, x.target),
          h("small", null, rotuloEstado(x.status) + ", " + quando(x.created_at))),
        resumoSeveridades(x.counts),
        h("span", { class: "botao sec menor" }, "Ver resultado")));
    });
    return lista;
  }

  // ------------------------------------------------------------- nova auditoria

  // A tela inicial é a própria ferramenta: escolher como enviar o código, confirmar e
  // iniciar. As opções técnicas ficam guardadas em "Opções avançadas".
  function telaNova() {
    var f = { kind: "upload", depth: "completa", alvo: "tudo", upload: null };
    var ia = S.saude.ai || {}, rev = S.saude.review || {}, prof = S.saude.depths || {};
    var erro = h("p", { class: "erro", role: "alert" });
    var url = h("input", { type: "url", placeholder: "https://github.com/empresa/projeto",
                           spellcheck: "false", "aria-label": "Endereço do repositório" });
    var ref = h("input", { type: "text", placeholder: "padrão do repositório",
                           spellcheck: "false" });
    var token = h("input", { type: "password", autocomplete: "off", spellcheck: "false",
                             placeholder: "somente para repositório privado" });
    var pasta = h("select", { "aria-label": "Pasta do projeto" },
                  h("option", { value: "" }, "Carregando."));
    var arquivo = h("input", { type: "file", accept: ".zip,application/zip" });
    var base = h("input", { type: "text", value: "main", spellcheck: "false" });
    var dono = h("input", { type: "text", placeholder: "Ex.: Minha Empresa Ltda." });
    var autorizo = h("input", { type: "checkbox" });
    var motor = h("input", { type: "checkbox", checked: true });
    var historico = h("input", { type: "checkbox" });
    var previa = h("div", { class: "previa" });
    var botao = h("button", { class: "botao grande", type: "submit" },
                  icone("escudo"), "Iniciar auditoria");
    var botaoPrevia = h("button", { class: "link", type: "button" },
                        "Ver o que será lido, sem gastar tokens");

    // Área de soltar o .zip
    var soltarTitulo = h("b", null, "Arraste o arquivo .zip do projeto para cá");
    var soltarTexto = h("span", null, "ou clique para escolher no seu computador");
    var soltarIcone = icone("enviar");
    var soltar = h("label", { class: "soltar" }, soltarIcone, soltarTitulo, soltarTexto,
      h("span", { class: "botao" }, "Escolher arquivo"), arquivo);

    function mostrarEnvio(estado, titulo, texto) {
      soltar.classList.toggle("pronto", estado === "pronto");
      soltar.classList.toggle("falhou", estado === "erro");
      soltar.replaceChild(icone(estado === "pronto" ? "ok" : "enviar"), soltar.firstChild);
      soltarTitulo.textContent = titulo;
      soltarTexto.textContent = texto;
    }

    function enviar(a, ehPasta) {
      f.upload = null;
      if (!a) return;
      if (ehPasta) {
        mostrarEnvio("erro", "Você arrastou uma pasta", "Compacte a pasta do projeto em .zip " +
                     "(botão direito na pasta, Compactar) e arraste o arquivo .zip.");
        return;
      }
      if (!/\.zip$/i.test(a.name)) {
        mostrarEnvio("erro", "Esse arquivo não é .zip", "Compacte a pasta do projeto em .zip " +
                     "(botão direito na pasta, Compactar) e envie de novo.");
        return;
      }
      var maxMb = rev.upload_max_mb || 100;
      if (a.size > maxMb * 1024 * 1024) {
        mostrarEnvio("erro", "Arquivo grande demais", "O limite é de " + num(maxMb) + " MB. " +
                     "Antes de compactar, apague pastas que não são código, como " +
                     "node_modules, dist, build e .git.");
        return;
      }
      if (a.size === 0) {
        mostrarEnvio("erro", "Arquivo vazio", "Esse .zip não tem conteúdo. Gere o arquivo de " +
                     "novo e envie outra vez.");
        return;
      }
      mostrarEnvio("", "Enviando " + a.name, "Aguarde, isso leva poucos segundos.");
      api("/api/review/upload", { method: "POST", bruto: a, cabecalhos: {
        "Content-Type": "application/zip", "X-Filename": encodeURIComponent(a.name) } })
        .then(function (r) {
          f.upload = r.upload_id;
          mostrarEnvio("pronto", a.name + " recebido",
            plural(r.files, "arquivo pronto", "arquivos prontos") + " para a auditoria" +
            (r.skipped ? " (" + num(r.skipped) + " ignorados: bibliotecas e imagens)" : "") +
            ". Clique para trocar o arquivo.");
        }, function (e) { mostrarEnvio("erro", "Não foi possível enviar", e.message); });
    }

    arquivo.addEventListener("change", function () { enviar(arquivo.files && arquivo.files[0]); });
    ["dragenter", "dragover"].forEach(function (t) {
      soltar.addEventListener(t, function (ev) { ev.preventDefault(); soltar.classList.add("sobre"); });
    });
    ["dragleave", "drop"].forEach(function (t) {
      soltar.addEventListener(t, function () { soltar.classList.remove("sobre"); });
    });
    soltar.addEventListener("drop", function (ev) {
      ev.preventDefault();
      var dt = ev.dataTransfer, item = dt && dt.items && dt.items[0], ehPasta = false;
      try {
        var ent = item && item.webkitGetAsEntry && item.webkitGetAsEntry();
        ehPasta = !!(ent && ent.isDirectory);
      } catch (e) {}
      enviar(dt && dt.files && dt.files[0], ehPasta);
    });

    var blocos = {
      upload: h("div", null, soltar,
        h("details", { class: "ajuda-zip" },
          h("summary", null, "Como gerar o .zip do meu projeto?"),
          h("ol", null,
            h("li", null, "Se o código está no GitHub: abra o repositório, clique no botão " +
              "verde “Code” e depois em “Download ZIP”."),
            h("li", null, "Se o código está no seu computador: clique com o botão direito " +
              "na pasta do projeto e escolha “Compactar” (Mac) ou “Enviar " +
              "para, Pasta compactada” (Windows)."),
            h("li", null, "Pastas de bibliotecas, como node_modules, podem ficar de fora: " +
              "o OpenKlock ignora essas pastas.")))),
      git: h("div", null,
        h("label", { class: "campo campo-grande" },
          h("span", null, "Endereço do repositório (GitHub, GitLab ou Bitbucket)"), url),
        h("details", { class: "avancado" },
          h("summary", null, "Repositório privado ou versão específica"),
          h("label", { class: "campo" }, h("span", null, "Token de acesso"), token,
            h("span", { class: "dica" }, "Usado só para baixar o código. Não é gravado nem " +
              "aparece no relatório.")),
          h("label", { class: "campo" }, h("span", null, "Branch, tag ou commit"), ref))),
      local: h("div", null,
        h("label", { class: "campo campo-grande" }, h("span", null, "Pasta do projeto"), pasta,
          h("span", { class: "dica" }, "Pastas dentro de " + (rev.workspace || "workspace") +
            (S.saude.docker ? ", a pasta indicada em OPENKLOCK_CODE_DIR."
              : ". Para usar outra pasta, defina OPENKLOCK_WORKSPACE."))))
    };

    var ORIGENS = [
      ["upload", "enviar", "Enviar arquivo .zip", "O jeito mais simples. Funciona com " +
        "qualquer projeto."],
      ["git", "link", "Link do GitHub", "Cole o endereço do repositório."],
      ["local", "pasta", "Pasta deste computador", "Um projeto que já está na pasta de " +
        "trabalho."]];
    var origens = h("div", { class: "origens", role: "group",
                             "aria-label": "Como enviar o código" });
    ORIGENS.forEach(function (o) {
      origens.appendChild(h("button", { type: "button", class: "origem", "data-kind": o[0],
        "aria-pressed": o[0] === f.kind ? "true" : "false",
        onclick: function () { f.kind = o[0]; ajustar(); } },
        icone(o[1]), h("b", null, o[2]), h("small", null, o[3])));
    });

    function origem() {
      if (f.kind === "git") {
        return { kind: "git", url: url.value.trim(), ref: ref.value.trim(),
                 token: token.value.trim() };
      }
      if (f.kind === "local") return { kind: "local", path: pasta.value };
      return { kind: "upload", upload_id: f.upload || "" };
    }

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

    function ajustar() {
      Array.prototype.forEach.call(origens.children, function (b) {
        b.setAttribute("aria-pressed", b.getAttribute("data-kind") === f.kind ? "true" : "false");
      });
      Object.keys(blocos).forEach(function (k) { blocos[k].hidden = k !== f.kind; });
      blocoBase.hidden = f.alvo !== "diff";
      opDiff.hidden = f.kind === "upload";
      if (opDiff.hidden && f.alvo === "diff") {
        f.alvo = "tudo";
        form.querySelector("input[name=alvo][value=tudo]").checked = true;
        blocoBase.hidden = true;
      }
      botaoPrevia.hidden = f.kind === "git";
      limpar(previa);
      linhaHistorico.hidden = f.kind !== "git";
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
      h("summary", null, "Opções avançadas (opcional)"),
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
      linhaHistorico,
      h("p", null, botaoPrevia), previa);

    var form = h("form", { novalidate: true, onsubmit: function (ev) {
      ev.preventDefault();
      erro.textContent = "";
      if (f.kind === "upload" && !f.upload) {
        erro.textContent = "Envie o arquivo .zip do projeto no passo 1 e aguarde a " +
          "confirmação de recebimento.";
        return;
      }
      if (f.kind === "git" && !url.value.trim()) {
        erro.textContent = "Cole o endereço do repositório no passo 1.";
        url.focus();
        return;
      }
      if (!autorizo.checked) {
        erro.textContent = "Marque a confirmação de que o código é seu ou de que você tem " +
          "autorização para auditá-lo.";
        return;
      }
      botao.disabled = true;
      api("/api/review", { method: "POST", body: {
        source: origem(), diff_base: f.alvo === "diff" ? base.value.trim() : "",
        owner: dono.value.trim(), authorized: true, depth: f.depth,
        engine: motor.checked ? "auto" : "off", history: historico.checked } })
        .then(function (r) { token.value = ""; ir("execucao", r.scan_id); },
              function (e) { erro.textContent = e.message; botao.disabled = false; });
    } },
      h("section", { class: "painel passo" },
        h("div", { class: "passo-titulo" }, h("span", { class: "n" }, "1"),
          h("h2", null, "Envie o código do projeto")),
        origens, blocos.upload, blocos.git, blocos.local),
      h("section", { class: "painel passo" },
        h("div", { class: "passo-titulo" }, h("span", { class: "n" }, "2"),
          h("h2", null, "Confirme e inicie")),
        h("label", { class: "campo" },
          h("span", null, "Nome da empresa ou do projeto (opcional)"), dono,
          h("span", { class: "dica" }, "Aparece na capa do relatório como proprietário do código.")),
        h("label", { class: "marcar" }, autorizo,
          h("span", null, "O código é meu ou tenho autorização do responsável para " +
            "auditá-lo.",
            h("span", { class: "dica" }, "Os limites da ferramenta e a responsabilidade " +
              "de cada parte estão na aba ", h("a", { class: "link", href: rota("sobre") },
              "Sobre"), "."))),
        avancado,
        erro,
        h("div", { class: "iniciar" }, botao,
          h("span", { class: "pequeno fraco" }, "Leva de segundos a poucos minutos. " +
            "O seu código não é alterado."))));

    // Coluna lateral: como funciona, IA e limites da ferramenta
    var lado = h("aside", { class: "lado" },
      h("section", { class: "painel" },
        h("h3", null, "Como funciona"),
        h("ol", null,
          h("li", null, "Você envia o código do projeto."),
          h("li", null, "O OpenKlock procura falhas de segurança em 14 categorias, além de " +
            "senhas esquecidas e bibliotecas vulneráveis."),
          h("li", null, "Você recebe a lista de falhas explicada em português, com o que " +
            "fazer para corrigir, e o relatório em PDF."))),
      h("section", { class: "painel" },
        h("p", { class: "estado-ia" + (ia.configured ? " ligada" : "") }, h("i"),
          ia.configured ? "IA ligada" : "IA desligada (opcional)"),
        h("p", null, ia.configured
          ? (ia.provider_label + ", modelo " + (ia.model || "padrão") + ". Cada indício é " +
             "confirmado ou descartado pela leitura do código.")
          : "A auditoria funciona sem IA. Com IA, cada indício é confirmado pela leitura " +
            "do código e o resultado fica mais preciso."),
        h("a", { class: "botao sec menor", href: rota("ia") },
          ia.configured ? "Trocar a IA" : "Conectar a IA")),
      );

    var recentes = h("div");
    api("/api/scans").then(function (itens) {
      itens = (itens || []).filter(function (x) { return x.mode === "review"; });
      if (!itens.length) return;
      recentes.appendChild(h("div", { class: "passo-titulo" },
        h("h2", null, "Auditorias recentes")));
      recentes.appendChild(listaAuditorias(itens.slice(0, 4)));
      if (itens.length > 4) {
        recentes.appendChild(h("p", { class: "pequeno" },
          h("a", { class: "link", href: rota("execucoes") }, "Ver todas as auditorias")));
      }
    }, function () {});

    var raiz = h("div", null,
      h("div", { class: "boas-vindas" },
        h("h1", null, "Auditar o código do seu projeto"),
        h("p", null, "Encontre falhas de segurança antes de publicar. Envie o código e " +
          "receba a lista do que corrigir, explicada em português simples.")),
      h("div", { class: "nova" }, h("div", null, form, recentes), lado));
    ajustar();
    return raiz;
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
             aba: (S.exec && S.exec.id === id && S.exec.aba) || "visao",
             filtro: (S.exec && S.exec.id === id && S.exec.filtro) ||
               { sev: {}, soConfirmados: false, busca: "", arquivo: "" },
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
          if (scan.created_at && scan.finished_at) {
            e.duracaoReal = scan.finished_at - scan.created_at;
          }
          marcar("topo", "visao", "relatorio", "mapa", "ameacas", "achados");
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

  function telaExecucao(main) {
    var id = S.rota.arg;
    if (!id) { ir("execucoes"); return; }
    if (!S.exec || S.exec.id !== id) conectar(id);
    montarExec();
  }

  function montarExec() {
    var e = S.exec, main = limpar(document.getElementById("conteudo"));
    var dom = e.dom = {
      rotulo: h("span", { class: "rotulo acento" }),
      titulo: h("h1"), estado: h("div", { class: "exec-estado" }),
      barra: h("i"), etapas: h("aside", { class: "etapas", "aria-label": "Etapas" }),
      abas: h("div", { class: "abas", role: "tablist" }), painel: h("div")
    };
    if (ESTATICO) {
      main.appendChild(h("p", { class: "aviso" }, "Auditoria real, gravada: os eventos " +
        "abaixo são reproduzidos na ordem em que aconteceram."));
    }
    var voltar = ESTATICO ? null : h("a", { class: "voltar", href: rota("execucoes") },
      "\u2190 Histórico");
    main.appendChild(h("div", { class: "exec-topo" }, voltar, dom.rotulo, dom.titulo, dom.estado,
      h("div", { class: "progresso" }, dom.barra)));
    main.appendChild(h("div", { class: "exec" }, dom.etapas,
      h("div", null, dom.abas, dom.painel)));
    e.tempoDesenhado = 0;
    e.logsDesenhados = 0;
    e.painelDe = "";
    ["topo", "etapas", "abas", "visao", "achados", "arquivos", "tempo", "atividade",
     "relatorio", "assistente", "mapa", "ameacas"].forEach(function (k) { e.sujo[k] = true; });
    atualizarExec();
    if (S.relogio) clearInterval(S.relogio);
    S.relogio = setInterval(function () {
      if (S.exec && !S.exec.terminou) { S.exec.sujo.topo = true; atualizarExec(); }
    }, 1000);
  }

  function atualizarExec() {
    var e = S.exec;
    if (!e || !e.dom) return;
    var sujo = e.sujo;
    e.sujo = {};
    if (sujo.topo) desenharTopoExec(e);
    if (sujo.etapas) desenharEtapas(e);
    if (sujo.abas) desenharAbas(e);
    var mudouAba = e.painelDe !== e.aba;
    if (mudouAba) {
      limpar(e.dom.painel);
      e.painelDe = e.aba;
      e.tempoDesenhado = 0;
      e.logsDesenhados = 0;
    }
    if (mudouAba || sujo[e.aba]) {
      ({ visao: abaVisao, achados: abaAchados, arquivos: abaArquivos, tempo: abaTempo,
         atividade: abaAtividade, relatorio: abaRelatorio, assistente: abaAssistente,
         mapa: abaMapa, ameacas: abaAmeacas
       })[e.aba](e, e.dom.painel, mudouAba);
    }
  }

  function desenharTopoExec(e) {
    var d = e.dom;
    d.rotulo.textContent = rotuloModo();
    d.titulo.textContent = e.target ||
      (e.terminou ? "Auditoria não encontrada" : "Carregando.");
    document.title = (e.target ? e.target + " | " : "") + "OpenKlock";
    limpar(d.estado);
    var seg = e.duracaoReal !== undefined ? e.duracaoReal
      : ((e.fim || Date.now()) - e.inicio) / 1000;
    if (e.status === "running" && !e.terminou) {
      var atual = e.stages.filter(function (s) { return s.state === "start"; })[0];
      d.estado.appendChild(h("span", null, h("b", null, "Em andamento"), " há " + relogio(seg)));
      if (atual) d.estado.appendChild(h("span", null, atual.name));
      d.estado.appendChild(h("button", { class: "botao sec menor", type: "button",
        onclick: function () {
          api("/api/scan/" + e.id + "/cancel", { method: "POST" }).then(null, function () {});
        } }, "Cancelar"));
    } else if (e.status === "done") {
      d.estado.appendChild(h("span", null, h("b", null, "Concluída"),
        e.duracaoReal !== undefined ? " em " + duracao(seg) : ""));
      d.estado.appendChild(h("button", { class: "botao menor", type: "button",
        onclick: function () { e.aba = "relatorio"; marcar("abas"); } },
        "Baixar o relatório"));
    } else if (e.status === "cancelled") {
      d.estado.appendChild(h("span", null, h("b", null, "Cancelada")));
    } else {
      d.estado.appendChild(h("span", { class: "erro" }, h("b", null, "Não concluída. "),
        e.error || "Ocorreu um erro."));
    }
    if (e.terminou) {
      d.estado.appendChild(h("a", { class: "botao sec menor",
        href: rota("inicio") },
        e.mode === "review" ? "Nova auditoria" : "Novo scan"));
    }
    d.barra.style.width = Math.max(0, Math.min(100, e.progress)) + "%";
  }

  function desenharEtapas(e) {
    var caixa = limpar(e.dom.etapas);
    // Os grupos vêm do servidor junto com a lista de etapas: [[índice, título], ...].
    var grupos = e.grupos || [];
    // No scan, o primeiro grupo é o reconhecimento, que mapeia o alvo e não gera achados.
    var fimDoReconhecimento = grupos.length > 1 ? grupos[1][0] : 0;
    var feitas = e.stages.filter(function (s) {
      return s.state === "done" || s.state === "skipped"; }).length;
    // Ao terminar, as etapas se recolhem e o painel ocupa a largura toda. Durante a
    // execução elas ficam à vista, porque mostram o progresso.
    var recolhida = e.terminou && !e.etapasAbertas;
    caixa.className = "etapas" + (e.etapasAbertas ? " aberta" : "") +
      (e.terminou ? " concluida" : "");
    if (caixa.parentNode) caixa.parentNode.classList.toggle("recolhida", recolhida);
    caixa.appendChild(h("button", { class: "link etapas-alternar", type: "button",
      "aria-expanded": e.etapasAbertas ? "true" : "false", onclick: function () {
        e.etapasAbertas = !e.etapasAbertas; marcar("etapas");
      } }, (e.terminou ? "Etapas da auditoria: " + feitas + " de " + e.stages.length +
            " concluídas" : "Etapas: " + feitas + " de " + e.stages.length) +
           (e.etapasAbertas ? " (ocultar)" : " (mostrar)")));
    var ol = h("ol");
    e.stages.forEach(function (s, i) {
      grupos.forEach(function (g) {
        if (g[0] === i) ol.appendChild(h("li", { class: "grupo-li" },
          h("span", { class: "grupo" }, g[1])));
      });
      // Nas categorias do catálogo, o número é o de achados daquela categoria, venham da
      // busca por padrões, da varredura de segredos ou da análise de dependências.
      var cat = /^(\d+)\. /.exec(s.name);
      var contagem = s.count;
      if (cat && s.state === "done") {
        var n = Number(cat[1]);
        contagem = e.findings.filter(function (f) { return f.category === n; }).length;
      }
      var achou = s.state === "done" && contagem > 0 && (e.mode === "review"
        ? (cat || /ind[ií]cios|achados|segredos|vulner|apontamentos/.test(s.unit || ""))
        : i >= fimDoReconhecimento);
      var pedeIA = s.state === "skipped" && /\bIA\b|motor/.test(s.name);
      var qtd = s.state === "skipped" ? (pedeIA ? "com IA" : "pulada")
        : (s.state === "start" ? "agora" : (contagem !== null ? num(contagem) : ""));
      ol.appendChild(h("li", { class: (s.state || "") + (achou ? " achou" : "") +
          (pedeIA ? " pede-ia" : ""), title: pedeIA ? "Etapa disponível com IA conectada " +
          "(aba Configurações)." : null },
        h("span", null, s.name), h("span", { class: "qtd" }, qtd)));
    });
    caixa.appendChild(ol);
  }

  function desenharAbas(e) {
    var abas = [["visao", "Visão geral"], ["achados", "Achados", e.findings.length],
      ["arquivos", e.mode === "review" ? "Arquivos" : "Hosts"]];
    if (e.mode === "review") {
      abas.push(["mapa", "Mapa e cobertura"], ["ameacas", "Modelo de ameaças"]);
    }
    abas.push(["tempo", "Linha do tempo"], ["assistente", "Assistente"],
              ["atividade", "Atividade"], ["relatorio", "Relatório"]);
    var caixa = limpar(e.dom.abas);
    abas.forEach(function (a) {
      var b = h("button", { type: "button", role: "tab",
        "aria-selected": e.aba === a[0] ? "true" : "false",
        onclick: function () { e.aba = a[0]; marcar("abas"); } }, a[1]);
      if (a[2] !== undefined) {
        b.appendChild(h("span", { class: "cont" }, " " + num(a[2])));
      }
      caixa.appendChild(b);
    });
  }

  function ordenar(lista) {
    return lista.slice().sort(function (a, b) {
      return (PESO[b.severity] - PESO[a.severity]) || (b.risk_score - a.risk_score);
    });
  }

  // Achado de biblioteca de terceiros (categoria 10 do catálogo), e não do código do projeto.
  function ehDependencia(f) { return f.category === 10; }
  function confirmado(f) { return f.confidence === "confirmed"; }

  function confianca(f) {
    if (f.kind === "review") {
      if (ehDependencia(f) && confirmado(f)) return "vulnerabilidade publicada";
      return f.confidence === "confirmed" ? "confirmado no código" : "indício a revisar";
    }
    return f.confidence === "confirmed" ? "confirmado" : "a revisar";
  }

  function abrirAchado(e, id) {
    e.aberto = id;
    e.aba = "achados";
    e.filtro = { sev: {}, soConfirmados: false, busca: "", arquivo: "" };
    marcar("abas", "achados");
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
  function pct(n, total) { return total ? Math.round(n * 100 / total) : 0; }
  function contar(lista) {
    var c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    lista.forEach(function (f) { c[f.severity] = (c[f.severity] || 0) + 1; });
    return c;
  }
  function faixaRisco(v) {
    return v >= 90 ? "critical" : (v >= 70 ? "high" : (v >= 40 ? "medium" : (v > 0 ? "low" : "info")));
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

  function legenda(cont, descricoes) {
    var total = SEVS.reduce(function (a, s) { return a + cont[s]; }, 0);
    var ul = h("ul", { class: "legenda" });
    SEVS.forEach(function (s) {
      if (!cont[s] && s === "info") return;
      ul.appendChild(h("li", { class: cont[s] ? "" : "zero" },
        h("span", { class: "sev " + s }, SEV[s]),
        h("b", null, num(cont[s])),
        h("span", { class: "fraco" }, pct(cont[s], total) + "%"),
        descricoes ? h("small", null, descricoes[s]) : null));
    });
    return ul;
  }

  // Medidor semicircular de 0 a 100.
  function medidor(valor, rotulo) {
    var faixa = faixaRisco(valor);
    var r = 80, cx = 100, cy = 96, comp = Math.PI * r;
    function arco() { return "M " + (cx - r) + " " + cy + " A " + r + " " + r + " 0 0 1 " + (cx + r) + " " + cy; }
    var fundo = svg("path", { d: arco(), class: "med-fundo", fill: "none" });
    var valorArco = svg("path", { d: arco(), class: "med-valor " + faixa, fill: "none",
      "stroke-dasharray": comp, "stroke-dashoffset": comp * (1 - Math.min(valor, 100) / 100) });
    var marcas = [0, 40, 70, 90].map(function (m) {
      var ang = Math.PI * (1 - m / 100);
      return svg("line", { x1: cx + (r - 15) * Math.cos(ang), y1: cy - (r - 15) * Math.sin(ang),
                           x2: cx + (r - 22) * Math.cos(ang), y2: cy - (r - 22) * Math.sin(ang),
                           class: "med-marca" });
    });
    var g = svg("svg", { viewBox: "0 0 200 112", class: "medidor", role: "img",
                         "aria-label": rotulo + ": " + Math.round(valor) + " de 100" },
      svg("title", {}, rotulo + ": " + Math.round(valor) + " de 100"), fundo, valorArco);
    marcas.forEach(function (m) { g.appendChild(m); });
    g.appendChild(svg("text", { x: cx, y: cy - 14, class: "med-num", "text-anchor": "middle" },
                      String(Math.round(valor))));
    g.appendChild(svg("text", { x: cx, y: cy + 2, class: "med-sub", "text-anchor": "middle" },
                      "de 100"));
    return g;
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

  // Esforço de correção somado a partir das estimativas de cada achado.
  function horas(txt) {
    var m = /(\d+(?:[.,]\d+)?)\s*(?:a\s*(\d+(?:[.,]\d+)?))?\s*(min|hora|h\b|dia)/i.exec(txt || "");
    if (!m) return null;
    var a = parseFloat(m[1].replace(",", ".")), b = m[2] ? parseFloat(m[2].replace(",", ".")) : a;
    var mult = /^min/i.test(m[3]) ? 1 / 60 : (/^dia/i.test(m[3]) ? 8 : 1);
    return [a * mult, b * mult];
  }
  function esforco(lista) {
    var r = { min: 0, max: 0, estimar: 0, por: {} };
    lista.forEach(function (f) {
      var x = horas(f.fix_effort);
      var pr = f.fix_priority || "A definir";
      var p = r.por[pr] || (r.por[pr] = { n: 0, min: 0, max: 0 });
      p.n++;
      if (!x) { r.estimar++; return; }
      r.min += x[0]; r.max += x[1]; p.min += x[0]; p.max += x[1];
    });
    return r;
  }
  function faixaHoras(a, b) {
    a = Math.round(a); b = Math.round(b);
    if (!b) return "menos de 1 hora";
    return a === b ? plural(a, "hora", "horas") : num(a) + " a " + num(b) + " horas";
  }

  var EXPLICA = {
    critical: "Pode permitir acesso a dados ou contas sem login.",
    high: "Falha séria, explorável em condição realista.",
    medium: "Impacto limitado ou depende de outra falha.",
    low: "Boa prática ou defesa adicional.",
    info: "Observação, sem impacto direto."
  };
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
    var c = h("section", { class: "cartao" }, h("h3", null, titulo));
    if (sub) c.appendChild(h("p", { class: "cartao-sub" }, sub));
    for (var i = 2; i < arguments.length; i++) acrescentar(c, arguments[i]);
    return c;
  }

  function lerVisao() {
    try { return localStorage.getItem("openklock.visao") === "tecnica" ? "tecnica" : "executiva"; }
    catch (x) { return "executiva"; }
  }

  // ---- aba: visão geral

  function abaVisao(e, caixa) {
    limpar(caixa);
    if (!S.visao) S.visao = lerVisao();
    var cont = contar(e.findings);
    // O nível de risco considera só o que foi confirmado. Indício não vira alarme: sem
    // nenhum confirmado, o medidor mostra o maior indício, marcado como "a confirmar".
    var base = e.findings.filter(confirmado);
    if (!base.length) base = e.findings;
    var maior = 0;
    base.forEach(function (f) { maior = Math.max(maior, f.risk_score || 0); });

    var seletor = h("div", { class: "visoes", role: "group", "aria-label": "Tipo de leitura" });
    [["executiva", "Visão executiva", "para gestão: risco, prioridade e esforço"],
     ["tecnica", "Visão técnica", "para quem corrige: categorias, CVSS, OWASP e CWE"]]
      .forEach(function (v) {
        seletor.appendChild(h("button", { type: "button",
          "aria-pressed": S.visao === v[0] ? "true" : "false",
          onclick: function () {
            S.visao = v[0];
            try { localStorage.setItem("openklock.visao", v[0]); } catch (x) { /* sem armazenamento */ }
            abaVisao(e, caixa);
          } }, h("b", null, v[1]), h("small", null, v[2])));
      });
    caixa.appendChild(seletor);

    if (e.status === "error" && e.error) {
      caixa.appendChild(h("p", { class: "aviso erro" }, e.error));
    }
    if (S.visao === "tecnica") visaoTecnica(e, caixa, cont, maior);
    else visaoExecutiva(e, caixa, cont, maior);

    var lim = e.scan && e.scan.limitations;
    if (lim && lim.length) {
      var ul = h("ul", { class: "linhas" });
      lim.forEach(function (x) { ul.appendChild(h("li", null, x)); });
      caixa.appendChild(h("div", { class: "bloco" },
        h("h3", null, "Limitações desta execução"), ul));
    }
  }

  function visaoExecutiva(e, caixa, cont, maior) {
    var total = e.findings.length;
    var confirmados = e.findings.filter(confirmado);
    var soIndicios = total > 0 && !confirmados.length;
    var contConf = contar(confirmados.length ? confirmados : e.findings);
    var pior = SEVS.filter(function (s) { return contConf[s]; })[0] || "info";
    var nivel = soIndicios ? ["Indícios a revisar", "Nenhuma falha foi confirmada ainda. " +
      "Os itens encontrados são indícios da busca por padrões e precisam de revisão. Com " +
      "IA conectada, cada um é lido e confirmado ou descartado."] : NIVEL[pior];
    if (soIndicios) pior = "indicio";
    var emAndamento = !e.terminou;
    var nIndicios = total - confirmados.length;

    var risco = cartao("Nível de risco", null,
      h("div", { class: "nivel" },
        medidor(maior, "Maior risco"),
        h("div", null,
          h("p", { class: "nivel-nome " + pior }, emAndamento && !total ? "Em análise" : nivel[0]),
          h("p", { class: "nivel-texto" }, emAndamento && !total
            ? "O resultado aparece aqui conforme as verificações terminam."
            : nivel[1]),
          h("p", { class: "nivel-rodape" }, (soIndicios
            ? "O medidor mostra a nota do indício mais grave, ainda a confirmar, "
            : "O medidor mostra a nota da falha confirmada mais grave, ") +
            "de 0 a 100, combinando gravidade técnica e facilidade de exploração." +
            (!soIndicios && nIndicios ? " " + plural(nIndicios, "indício a revisar não entra",
              "indícios a revisar não entram") + " nessa conta." : "")))));

    var dist = cartao("Falhas por gravidade",
      total ? plural(total, "falha encontrada", "falhas encontradas") : "Nenhuma falha até agora",
      total ? h("div", { class: "pilha" }, trilho(cont, total)) : null,
      legenda(cont, EXPLICA));
    caixa.appendChild(h("div", { class: "cartoes duas-col" }, risco, dist));
    var comp = comparacao(e);
    if (comp) caixa.appendChild(comp);

    if (total) {
      var esf = esforco(e.findings);
      var ordemPr = ["Alta", "Média", "Baixa"].concat(Object.keys(esf.por).filter(function (k) {
        return ["Alta", "Média", "Baixa"].indexOf(k) < 0; }));
      var linhasPr = h("ul", { class: "prioridade" });
      var maxN = Math.max.apply(null, ordemPr.map(function (k) { return esf.por[k] ? esf.por[k].n : 0; }));
      ordemPr.forEach(function (k) {
        var p = esf.por[k];
        if (!p) return;
        linhasPr.appendChild(h("li", null,
          h("span", { class: "rot" }, "Prioridade " + k.toLowerCase()),
          h("span", { class: "tot" }, plural(p.n, "item", "itens")),
          h("span", { class: "hrs" }, p.max ? faixaHoras(p.min, p.max) : "a estimar"),
          h("div", { class: "trilho" }, largura(h("i", { class: "seg pr-" + (k === "Alta" ? "alta" : (k === "Média" ? "media" : "baixa")) }), p.n * 100 / maxN))));
      });
      var esforcoCard = cartao("Esforço estimado de correção", null,
        h("p", { class: "grande" }, faixaHoras(esf.min, esf.max)),
        h("p", { class: "cartao-sub" }, "de trabalho de desenvolvimento, somando as " +
          "estimativas de cada achado" + (esf.estimar ? " (" + plural(esf.estimar,
          "item ainda sem estimativa", "itens ainda sem estimativa") + ")" : "") + "."),
        linhasPr);

      var conf = e.findings.filter(function (f) { return f.confidence === "confirmed"; }).length;
      var rev = total - conf;
      var trConf = h("div", { class: "trilho" });
      if (conf) trConf.appendChild(largura(h("i", { class: "seg confirmado", title: "Confirmados: " + conf }), conf * 100 / total));
      if (rev) trConf.appendChild(largura(h("i", { class: "seg revisar", title: "A revisar: " + rev }), rev * 100 / total));
      var confCard = cartao("Quanto já está confirmado", null,
        h("div", { class: "pilha" }, trConf),
        h("ul", { class: "legenda" },
          h("li", null, h("span", { class: "marca confirmado" }), h("b", null, num(conf)),
            h("span", { class: "fraco" }, pct(conf, total) + "%"),
            h("small", null, e.mode === "review" ? "Confirmados no código: o trecho caracteriza a falha."
              : "Confirmados pela ferramenta ou por mais de uma fonte.")),
          h("li", null, h("span", { class: "marca revisar" }), h("b", null, num(rev)),
            h("span", { class: "fraco" }, pct(rev, total) + "%"),
            h("small", null, "Indícios: precisam de revisão antes de virar tarefa."))),
        e.mode === "review" && rev && !(e.scan && e.scan.ai_provider && e.scan.ai_provider !== "rules")
          ? h("p", { class: "cartao-sub" }, "Com IA conectada, cada indício é lido e " +
              "confirmado ou descartado automaticamente.") : null);
      caixa.appendChild(h("div", { class: "cartoes duas-col" }, esforcoCard, confCard));
    }

    var ordenados = ordenar(e.findings).sort(function (a, b) {
      return (confirmado(b) ? 1 : 0) - (confirmado(a) ? 1 : 0); });
    var top = [], depsNoTopo = 0;
    ordenados.forEach(function (f) {
      if (top.length >= 5) return;
      if (ehDependencia(f)) { if (depsNoTopo >= 2) return; depsNoTopo++; }
      top.push(f);
    });
    var depsFora = e.findings.filter(ehDependencia).length - depsNoTopo;
    if (top.length) {
      var corpo = h("tbody");
      top.forEach(function (f, i) {
        corpo.appendChild(h("tr", { class: "clicavel", tabindex: "0",
          onclick: function () { abrirAchado(e, f.id); },
          onkeydown: function (ev) { if (ev.key === "Enter") abrirAchado(e, f.id); } },
          h("td", { class: "ordem" }, String(i + 1)),
          h("td", null, h("b", null, f.title), h("br"),
            h("span", { class: "sev " + f.severity }, SEV[f.severity]),
            confirmado(f) ? null : h("span", { class: "fraco" }, "  indício a revisar, "),
            h("span", { class: "mono fraco" }, "  " + (f.url || f.host))),
          h("td", { class: "pequeno sub esforco" }, f.fix_effort || "")));
      });
      if (depsFora > 0) {
        var verDeps = function () {
          abrirAchado(e, ""); e.filtro.origem = "dependencias"; marcar("abas", "achados"); };
        corpo.appendChild(h("tr", { class: "clicavel agrupado", tabindex: "0", onclick: verDeps,
          onkeydown: function (ev) { if (ev.key === "Enter") verDeps(); } },
          h("td", { class: "ordem" }, "+"),
          h("td", null, h("b", null, "Atualizar mais " + plural(depsFora, "biblioteca",
            "bibliotecas") + " com vulnerabilidade conhecida"), h("br"),
            h("span", { class: "fraco" }, "Em geral resolvido de uma vez, atualizando as " +
              "versões no gerenciador de pacotes (por exemplo, npm audit fix).")),
          h("td", { class: "pequeno sub esforco" }, "ver lista")));
      }
      caixa.appendChild(h("div", { class: "bloco" },
        h("h3", null, e.final ? "Corrigir primeiro" : "Mais graves até agora"),
        h("div", { class: "rolavel" }, h("table", { class: "lista prioridades" },
          h("thead", null, h("tr", null, h("th", null, ""), h("th", null, "Falha"),
            h("th", null, "Esforço"))), corpo))));
    }

    if (e.summary) {
      var res = h("div", { class: "bloco resumo" }, h("h3", null, "Sumário"));
      e.summary.split(/\n\n+/).forEach(function (p) { res.appendChild(h("p", null, p)); });
      caixa.appendChild(res);
    }
    if (!total && e.terminou && e.status === "done") {
      caixa.appendChild(h("p", { class: "vazio" }, "Nenhum achado nas verificações executadas."));
    }
  }

  function visaoTecnica(e, caixa, cont, maior) {
    var numeros = h("div", { class: "numeros" });
    SEVS.forEach(function (s) {
      numeros.appendChild(h("div", { class: s + (cont[s] ? "" : " zero") },
        h("span", { class: "n" }, num(cont[s])), h("span", { class: "l" }, SEV[s])));
    });
    numeros.appendChild(h("div", { class: maior ? "" : "zero" },
      h("span", { class: "n" }, num(Math.round(maior))),
      h("span", { class: "l" }, "Maior risco (0 a 100)")));
    caixa.appendChild(numeros);

    function filtrarArquivo(nome) {
      return function () {
        e.aba = "achados";
        e.filtro = { sev: {}, soConfirmados: false, busca: "", arquivo: nome };
        marcar("abas", "achados");
      };
    }
    function filtrarBusca(txt) {
      return function () {
        e.aba = "achados";
        e.filtro = { sev: {}, soConfirmados: false, busca: txt, arquivo: "" };
        marcar("abas", "achados");
      };
    }

    // Por categoria (auditoria) ou por host (scan)
    var principal;
    if (e.mode === "review") {
      var porCat = {};
      e.findings.forEach(function (f) {
        var k = f.category || 0;
        (porCat[k] = porCat[k] || { nome: f.category_name || "Outros", lista: [] }).lista.push(f);
      });
      var linhasCat = [];
      (S.meta && S.meta.categories ? S.meta.categories : []).forEach(function (c) {
        var x = porCat[c.number];
        linhasCat.push({ rotulo: (c.number < 10 ? "0" : "") + c.number + " " + c.name,
          dica: c.name, cont: contar(x ? x.lista : []),
          acao: x ? filtrarBusca(c.name) : null });
      });
      if (!linhasCat.length) {
        Object.keys(porCat).forEach(function (k) {
          linhasCat.push({ rotulo: porCat[k].nome, cont: contar(porCat[k].lista),
                           acao: filtrarBusca(porCat[k].nome) });
        });
      }
      principal = cartao("Achados por categoria", "As 14 categorias do catálogo. Clique para filtrar.",
        barras(linhasCat));
    } else {
      var porHost = {};
      e.findings.forEach(function (f) { (porHost[f.host || "alvo"] = porHost[f.host || "alvo"] || []).push(f); });
      var hosts = Object.keys(porHost).sort(function (a, b) { return porHost[b].length - porHost[a].length; });
      principal = cartao("Achados por host", "Hosts com mais achados. Clique para filtrar.",
        barras(hosts.slice(0, 12).map(function (k) {
          return { rotulo: k, cont: contar(porHost[k]), acao: filtrarArquivo(k) };
        }), "Nenhum achado até agora."));
    }
    var cvss = cartao("Distribuição do CVSS", "Quantos achados em cada faixa de nota.",
      histogramaCvss(e.findings));
    caixa.appendChild(h("div", { class: "cartoes" }, principal));

    // OWASP Top 10
    var porOwasp = {};
    e.findings.forEach(function (f) {
      var m = /A(\d{2}):20\d\d/.exec(f.owasp || "");
      if (m) (porOwasp["A" + m[1]] = porOwasp["A" + m[1]] || []).push(f);
    });
    var owasp = cartao("OWASP Top 10 (2021)", "Onde os achados se encaixam na referência mais usada do mercado.",
      barras(Object.keys(OWASP_NOMES).map(function (k) {
        return { rotulo: k + " " + OWASP_NOMES[k], cont: contar(porOwasp[k] || []),
                 acao: porOwasp[k] ? filtrarBusca(k) : null };
      }), null, "rot-largo"));

    // CWE mais frequentes
    var porCwe = {};
    e.findings.forEach(function (f) {
      if (!f.cwe) return;
      var id = f.cwe.split(":")[0];
      (porCwe[id] = porCwe[id] || { nome: f.cwe, lista: [] }).lista.push(f);
    });
    var cwes = Object.keys(porCwe).sort(function (a, b) {
      return porCwe[b].lista.length - porCwe[a].lista.length; }).slice(0, 8);
    var cwe = cartao("CWE mais frequentes", "Tipos de fraqueza, pela classificação do MITRE.",
      barras(cwes.map(function (k) {
        return { rotulo: porCwe[k].nome, cont: contar(porCwe[k].lista), acao: filtrarBusca(k) };
      }), "Nenhum achado com CWE."));
    caixa.appendChild(h("div", { class: "cartoes duas-col" }, cvss, owasp));
    caixa.appendChild(h("div", { class: "cartoes" }, cwe));

    if (e.mode === "review") {
      var porArq = {};
      e.findings.forEach(function (f) { if (f.file) (porArq[f.file] = porArq[f.file] || []).push(f); });
      var arqs = Object.keys(porArq).sort(function (a, b) {
        return porArq[b].length - porArq[a].length; }).slice(0, 10);
      if (arqs.length) {
        caixa.appendChild(h("div", { class: "cartoes" }, cartao("Arquivos com mais achados",
          "Onde concentrar a revisão. Clique para ver os achados do arquivo.",
          barras(arqs.map(function (k) {
            return { rotulo: k, cont: contar(porArq[k]), acao: filtrarArquivo(k) };
          })))));
      }
    }

    if (e.mode === "review") {
      var cats = e.stages.filter(function (s) { return /^\d+\. /.test(s.name); });
      if (cats.length) {
        var tb = h("tbody");
        cats.forEach(function (s) {
          var n = parseInt(s.name, 10);
          var meus = e.findings.filter(function (f) { return f.category === n; });
          var c = {};
          meus.forEach(function (f) { c[f.severity] = (c[f.severity] || 0) + 1; });
          var resultado = s.state === "start" ? h("span", { class: "sub" }, "verificando")
            : (s.state === "" ? h("span", { class: "fraco" }, "na fila")
              : (meus.length ? resumoSeveridades(c)
                : h("span", { class: "fraco" }, "sem achados")));
          tb.appendChild(h("tr", null,
            h("td", { class: "fraco estreita" }, (n < 10 ? "0" : "") + n),
            h("td", null, s.name.replace(/^\d+\. /, "")), h("td", null, resultado)));
        });
        caixa.appendChild(h("div", { class: "bloco" }, h("h3", null, "Categorias verificadas"),
          h("table", { class: "lista" }, tb)));
      }
    }

    var fatos = [];
    var su = e.surface || {};
    if (e.mode === "review") {
      fatos = [["files", "arquivos"], ["lines", "linhas"], ["routes", "rotas de servidor"],
               ["candidates", "indícios"], ["dependencies", "dependências"],
               ["reviewed", "lidos pela IA"]];
    } else {
      fatos = [["subdomains", "subdomínios"], ["live_hosts", "hosts ativos"],
               ["open_ports", "portas abertas"], ["technologies", "tecnologias"],
               ["urls", "URLs"], ["parameters", "parâmetros"],
               ["sensitive_files", "arquivos sensíveis"], ["secrets_js", "segredos em JS"],
               ["s3_buckets", "buckets"], ["supabase_endpoints", "endpoints Supabase"]];
    }
    var grade = h("div", { class: "fatos" });
    fatos.forEach(function (f) {
      if (su[f[0]] !== undefined) {
        grade.appendChild(h("div", null, h("b", null, num(su[f[0]])), h("span", null, f[1])));
      }
    });
    if (grade.children.length) {
      caixa.appendChild(h("div", { class: "bloco" },
        h("h3", null, e.mode === "review" ? "Código analisado" : "Superfície mapeada"), grade));
    }

    if (e.stack) {
      var dl = h("dl", { class: "pares" });
      [["linguagens", "Linguagens"], ["frameworks", "Frameworks"],
       ["baas", "Backend como serviço"], ["auth", "Autenticação"], ["dados", "Dados"],
       ["ia", "Recursos de IA"], ["pagamentos", "Pagamentos"],
       ["plataforma", "Plataforma de desenvolvimento"], ["deploy", "Deploy"]]
        .forEach(function (p) {
          var v = e.stack[p[0]] || [];
          if (!v.length) return;
          var txt = p[0] === "linguagens"
            ? v.map(function (l) { return l.nome + " (" + l.arquivos + ")"; }).join(", ")
            : v.join(", ");
          dl.appendChild(h("div", null, h("dt", null, p[1]), h("dd", null, txt)));
        });
      if (dl.children.length) {
        caixa.appendChild(h("div", { class: "bloco" }, h("h3", null, "Stack identificada"), dl));
      }
    }

    var u = e.usage || {};
    if (u.calls || u.engine_tokens) {
      caixa.appendChild(h("div", { class: "bloco" }, h("h3", null, "Uso da IA"),
        h("p", { class: "sub" },
          plural(u.calls || 0, "chamada", "chamadas") + ", " +
          num(u.input_tokens) + " tokens de entrada" +
          (u.cached_tokens ? " (mais " + num(u.cached_tokens) + " lidos do cache)" : "") +
          " e " + num(u.output_tokens) + " de saída" +
          (u.engine_tokens ? "; o motor usou " + num(u.engine_tokens) + " tokens" : "") + ".")));
    }

    if (e.summary) {
      var res = h("div", { class: "bloco resumo" }, h("h3", null, "Sumário"));
      e.summary.split(/\n\n+/).forEach(function (p) { res.appendChild(h("p", null, p)); });
      caixa.appendChild(res);
    }
  }

  // ---- aba: achados

  function passaFiltro(e, f) {
    var fl = e.filtro;
    var algum = SEVS.some(function (s) { return fl.sev[s]; });
    if (algum && !fl.sev[f.severity]) return false;
    if (fl.soConfirmados && f.confidence !== "confirmed") return false;
    if (fl.soNovas && !novaDesdeAnterior(e, f)) return false;
    if (fl.origem === "codigo" && ehDependencia(f)) return false;
    if (fl.origem === "dependencias" && !ehDependencia(f)) return false;
    if (fl.arquivo && f.file !== fl.arquivo && f.host !== fl.arquivo) return false;
    if (fl.busca) {
      var alvo = (f.title + " " + f.url + " " + f.host + " " + (f.cwe || "") + " " +
                  (f.owasp || "") + " " + (f.category_name || "") + " " +
                  (f.vid || "")).toLowerCase();
      if (alvo.indexOf(fl.busca.toLowerCase()) < 0) return false;
    }
    return true;
  }

  function abaAchados(e, caixa, primeira) {
    var lista;
    if (primeira) {
      var filtros = h("div", { class: "filtros" });
      e.dom.filtros = filtros;
      e.dom.listaAchados = h("div", { class: "achados" });
      var busca = h("input", { type: "text", placeholder: "Buscar por título, arquivo ou CWE",
        "aria-label": "Buscar achados", value: e.filtro.busca,
        oninput: function () { e.filtro.busca = busca.value; preencherAchados(e); } });
      e.dom.busca = busca;
      caixa.appendChild(filtros);
      caixa.appendChild(e.dom.listaAchados);
    }
    lista = e.dom.filtros;
    var busca2 = e.dom.busca;
    limpar(lista);
    var contagem = {};
    e.findings.forEach(function (f) { contagem[f.severity] = (contagem[f.severity] || 0) + 1; });
    SEVS.forEach(function (s) {
      if (!contagem[s]) return;
      lista.appendChild(h("button", { type: "button", class: "tog " + s,
        "aria-pressed": e.filtro.sev[s] ? "true" : "false", onclick: function () {
          e.filtro.sev[s] = !e.filtro.sev[s]; marcar("achados");
        } }, SEV[s] + " " + contagem[s]));
    });
    // Origem: código do projeto ou bibliotecas de terceiros. Num projeto com muitas
    // dependências desatualizadas, elas tomam a lista; o filtro separa as duas leituras.
    var nDeps = e.findings.filter(ehDependencia).length;
    if (nDeps && nDeps < e.findings.length) {
      [["codigo", "No código", e.findings.length - nDeps],
       ["dependencias", "Bibliotecas", nDeps]].forEach(function (o) {
        lista.appendChild(h("button", { type: "button", class: "tog neutro",
          "aria-pressed": e.filtro.origem === o[0] ? "true" : "false", onclick: function () {
            e.filtro.origem = e.filtro.origem === o[0] ? "" : o[0]; marcar("achados");
          } }, o[1] + " " + num(o[2])));
      });
    }
    var nNovas = e.findings.filter(function (f) { return novaDesdeAnterior(e, f); }).length;
    if (nNovas) {
      lista.appendChild(h("button", { type: "button", class: "tog neutro",
        "aria-pressed": e.filtro.soNovas ? "true" : "false", onclick: function () {
          e.filtro.soNovas = !e.filtro.soNovas; marcar("achados");
        } }, "Novas " + num(nNovas)));
    }
    lista.appendChild(h("button", { type: "button", class: "tog neutro",
      "aria-pressed": e.filtro.soConfirmados ? "true" : "false", onclick: function () {
        e.filtro.soConfirmados = !e.filtro.soConfirmados; marcar("achados");
      } }, "Só confirmados"));
    if (e.filtro.arquivo) {
      lista.appendChild(h("button", { type: "button", class: "tog neutro",
        "aria-pressed": "true", onclick: function () {
          e.filtro.arquivo = ""; marcar("achados");
        } }, "Somente " + e.filtro.arquivo + " (limpar)"));
    }
    lista.appendChild(busca2);
    preencherAchados(e);
  }

  function preencherAchados(e) {
    var caixa = limpar(e.dom.listaAchados);
    var visiveis = ordenar(e.findings).filter(function (f) { return passaFiltro(e, f); });
    if (!e.findings.length) {
      caixa.appendChild(h("p", { class: "vazio" }, e.terminou
        ? "Nenhum achado nesta execução." : "Os achados aparecem aqui conforme são " +
          "encontrados."));
      return;
    }
    if (!visiveis.length) {
      caixa.appendChild(h("p", { class: "vazio" }, "Nenhum achado com este filtro."));
      return;
    }
    if (e.terminou && visiveis[0].kind === "review") {
      var lote = visiveis.slice(0, 25);
      caixa.appendChild(h("div", { class: "prompt-geral" },
        blocoPrompt(promptVarias(lote), "Copiar prompt para corrigir " +
          (lote.length === 1 ? "esta falha" : "estas " + lote.length + " falhas")),
        visiveis.length > 25 ? h("p", { class: "sub pequeno" }, "O prompt leva as 25 " +
          "primeiras da lista, para não ficar grande demais para a ferramenta de IA. Use " +
          "os filtros para escolher outras.") : null));
    }
    visiveis.forEach(function (f) {
      var aberto = e.aberto === f.id;
      var item = h("div", { class: "achado" + (aberto ? " aberto" : "") +
          (confirmado(f) ? "" : " indicio") },
        h("button", { type: "button", "aria-expanded": aberto ? "true" : "false",
          onclick: function () { e.aberto = aberto ? "" : f.id; preencherAchados(e); } },
          h("span", { class: "vid" }, f.vid || ""),
          h("span", { class: "sev " + f.severity }, SEV[f.severity],
            confirmado(f) ? null : h("small", { class: "provavel" }, "provável")),
          h("span", { class: "titulo" }, f.title,
            novaDesdeAnterior(e, f) ? h("span", { class: "nova" }, "nova") : null,
            h("span", { class: "onde" }, f.url || f.host)),
          h("span", { class: "conf " + f.confidence }, confianca(f))));
      if (aberto) item.appendChild(detalheAchado(e, f));
      caixa.appendChild(item);
    });
    if (e.aberto) {
      var alvo = caixa.querySelector(".achado.aberto");
      if (alvo && e.rolarParaAberto !== e.aberto) {
        e.rolarParaAberto = e.aberto;
        if (alvo.getBoundingClientRect().top < 0 ||
            alvo.getBoundingClientRect().top > window.innerHeight * 0.7) {
          alvo.scrollIntoView({ block: "start" });
        }
      }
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
      abrirAchado(e, ""); e.filtro.soNovas = true; marcar("abas", "achados");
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

  // Copia para a área de transferência. Em página local (localhost) o navegador libera a
  // API moderna; o caminho antigo fica de reserva.
  function copiar(texto, botao, rotulo) {
    function feito(ok) {
      botao.textContent = ok ? "Copiado. Agora é só colar na sua ferramenta de IA"
        : "Não foi possível copiar. Selecione o texto abaixo";
      setTimeout(function () { botao.textContent = rotulo; }, 3500);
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

  function blocoPrompt(texto, rotulo) {
    var botao = h("button", { class: "botao menor", type: "button" }, rotulo);
    botao.addEventListener("click", function () { copiar(texto, botao, rotulo); });
    var ver = h("details", { class: "prompt" },
      h("summary", null, "Ver o texto do prompt"),
      h("pre", { class: "codigo solto" }, texto));
    return h("div", { class: "prompt-correcao" },
      h("div", { class: "prompt-topo" }, botao,
        h("span", { class: "sub pequeno" }, "Cole no Lovable, Cursor, v0, Bolt, Claude ou " +
          "ChatGPT para corrigir.")), ver);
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
        ? "não realizada nesta auditoria." : "disponível com IA conectada (aba Configurações)."];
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
      caixa.appendChild(h("div", { class: "bloco" }, h("h3", null, "Fronteiras de confiança"),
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
            e.filtro = { sev: {}, soConfirmados: false, busca: "", arquivo: en.arquivo };
            e.aba = "achados"; marcar("abas", "achados"); } },
          h("td", { class: "mono" }, en.metodo + " " + en.caminho),
          h("td", { class: "mono pequeno sub" }, en.arquivo + ":" + en.linha),
          h("td", { class: "pequeno " + (en.protecao === "nenhum sinal de login" ? "alerta" : "sub") },
            en.protecao),
          h("td", { class: "pequeno " + (lido ? "sub" : "fraco") },
            lido ? "lido pela IA" : "regras e ferramentas")));
      });
      caixa.appendChild(h("div", { class: "bloco" }, h("h3", null, "Pontos de entrada (" +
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
      caixa.appendChild(h("div", { class: "bloco" }, h("h3", null, "Componentes sensíveis"),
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
      var bloco = h("div", { class: "bloco" }, h("h3", null, "Cobertura da auditoria"),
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
      caixa.appendChild(h("div", { class: "bloco" }, h("h3", null, "Guias aplicados à stack"),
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

  function detalheAchado(e, f) {
    var d = h("div", { class: "detalhe" });
    var val = f.validation || {};
    if (f.kind === "review" && !confirmado(f)) {
      d.appendChild(h("p", { class: "aviso-indicio" },
        h("b", null, "Indício a revisar. "),
        val.verdict === "precisa_validar"
          ? "A validação não conseguiu confirmar este achado só com o código lido. " +
            (val.pending ? "Falta conferir: " + val.pending : "")
          : "Este trecho corresponde a um padrão de falha, mas ainda não foi confirmado " +
            "pela leitura do código. A gravidade indicada é a que a falha teria se for " +
            "confirmada. " + (S.saude && S.saude.ai && S.saude.ai.configured ? ""
              : "Com IA conectada, o OpenKlock lê o arquivo e confirma ou descarta o indício.")));
    }
    var ficha = h("dl", { class: "ficha" });
    function par(dt, dd) {
      if (dd) ficha.appendChild(h("div", null, h("dt", null, dt), h("dd", null, dd)));
    }
    par("CVSS v3.1", f.cvss !== null && f.cvss !== undefined
      ? Number(f.cvss).toFixed(1) + (f.cvss_vector ? "  " + f.cvss_vector : "") : "");
    par("CWE", f.cwe);
    par("OWASP", f.owasp);
    par("Categoria", f.category ? f.category + ". " + f.category_name : "");
    par(f.kind === "review" ? "Arquivo" : "Local", f.url || f.host);
    par("CVE", f.cve ? f.cve + (f.kev ? ", com exploração ativa conhecida" : "") +
      (f.epss !== null && f.epss !== undefined ? ", EPSS " +
        (f.epss * 100).toFixed(1) + "%" : "") : "");
    par("Confiança", confianca(f) + ((f.sources || []).length
      ? " (" + f.sources.join(", ") + ")" : ""));
    par("Correção", (f.fix_priority ? "prioridade " + f.fix_priority.toLowerCase() : "") +
      (f.fix_effort && f.fix_effort !== "A estimar" ? ", " + f.fix_effort : ""));
    d.appendChild(ficha);

    if (f.description) acrescentar(d, [h("h4", null, "Descrição"), h("p", null, f.description)]);
    if (f.kind === "review") acrescentar(d, [h("h4", null, "Como este achado foi validado"),
                                             blocoValidacao(f)]);
    if (f.evidence) {
      d.appendChild(h("h4", null, f.kind === "review"
        ? (f.evidence_label || "Trecho de código") : "Evidência"));
      d.appendChild(f.kind === "review"
        ? blocoCodigo(f.evidence, f.evidence_line, f.line, f.line_end)
        : h("div", { class: "codigo solto" }, f.evidence));
    }
    if ((f.locations || []).length) {
      var ul = h("ul");
      f.locations.slice(0, 30).forEach(function (l) {
        ul.appendChild(h("li", { class: "mono" }, l)); });
      if (f.locations.length > 30) {
        ul.appendChild(h("li", { class: "fraco" }, "e mais " + (f.locations.length - 30) +
          " ocorrências (lista completa no findings.json)"));
      }
      acrescentar(d, [h("h4", null, "Demais ocorrências"), ul]);
    }
    if (f.explanation) {
      acrescentar(d, [h("h4", null, "O que isso significa"), h("p", null, f.explanation)]);
    }
    if (f.impact) acrescentar(d, [h("h4", null, "Impacto"), h("p", null, f.impact)]);
    var recs = (f.recommendations && f.recommendations.length) ? f.recommendations
      : (f.remediation ? [f.remediation] : []);
    if (recs.length) {
      var ol = h("ol");
      recs.forEach(function (r) { ol.appendChild(h("li", null, r)); });
      acrescentar(d, [h("h4", null, "Recomendação"), ol]);
    }
    if (f.beginner_note) {
      acrescentar(d, [h("h4", null, "Para quem está começando"),
                      h("p", { class: "iniciante" }, f.beginner_note)]);
    }
    if (f.kind === "review") {
      acrescentar(d, [h("h4", null, "Corrigir com IA"),
                      blocoPrompt(promptCorrecao(f), "Copiar prompt de correção")]);
    }
    var saida = h("div");
    var acoes = h("div", { class: "acoes folga" });
    if (e.terminou && !ESTATICO) {
      acoes.appendChild(h("button", { class: "botao sec menor", type: "button",
        onclick: function (ev) {
        ev.target.disabled = true;
        api("/api/scan/" + e.id + "/baseline", { method: "POST",
          body: { finding_id: f.id } }).then(function () {
          limpar(saida).appendChild(h("p", { class: "sub pequeno" },
            "Marcado. Este achado não aparece nas próximas auditorias deste projeto."));
        }, function (er) { limpar(saida).appendChild(h("p", { class: "erro" }, er.message)); });
      } }, "Marcar como falso positivo"));
      acoes.appendChild(h("button", { class: "botao menor", type: "button",
        onclick: function () {
        e.aba = "assistente";
        e.pergunta = "Como corrigir o achado " + (f.vid || "") + " (" + f.title + ")?";
        marcar("abas", "assistente");
      } }, "Perguntar ao assistente"));
    }
    acrescentar(d, [acoes, saida]);
    return d;
  }

  // ---- aba: arquivos ou hosts

  function abaArquivos(e, caixa) {
    limpar(caixa);
    var corpo = h("tbody");
    function filtrar(chave) {
      e.filtro = { sev: {}, soConfirmados: false, busca: "", arquivo: chave };
      e.aba = "achados";
      marcar("abas", "achados");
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
      caixa.appendChild(h("div", { class: "rolavel" }, h("table", { class: "lista" },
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
      var filtros = h("div", { class: "filtros" });
      [["tudo", "Tudo"], ["etapa", "Etapas"], ["achado", "Achados"], ["msg", "Mensagens"]]
        .forEach(function (o) {
          filtros.appendChild(h("button", { type: "button", class: "tog neutro",
            "aria-pressed": e.filtroTempo === o[0] ? "true" : "false", onclick: function () {
              e.filtroTempo = o[0]; e.dom.tempo = null; marcar("tempo");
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

  // ---- aba: relatório

  var FORMATOS = [
    ["html", "HTML", "Documento completo, abre no navegador e funciona no celular.", "HTML"],
    ["pdf", "PDF", "Pronto para enviar: capa, cabeçalho e páginas numeradas.", "PDF"],
    ["docx", "DOCX", "Editável no Word e no Google Docs.", "DOCX"],
    ["md", "Markdown", "Para colar em issue, wiki ou pull request.", "Markdown"],
    ["json", "findings.json", "Dados estruturados, na estrutura de um relatório de teste " +
      "de intrusão.", "findings.json"],
    ["sarif", "SARIF", "Para o GitHub code scanning e pipelines de CI.", "SARIF"],
    ["csv", "CSV", "Para abrir em planilha.", "CSV"]];

  function abaRelatorio(e, caixa) {
    limpar(caixa);
    if (!e.terminou || e.status !== "done") {
      caixa.appendChild(h("p", { class: "vazio" }, e.terminou
        ? "A execução não foi concluída, então não há relatório."
        : "O relatório fica disponível quando a execução terminar."));
      return;
    }
    var disponiveis = (S.saude.review && S.saude.review.formats) || [];
    var ul = h("ul", { class: "formatos" });
    FORMATOS.forEach(function (f) {
      var tem = disponiveis.indexOf(f[3]) >= 0 && !ESTATICO;
      var acao = tem
        ? h("a", { class: "link", target: "_blank", rel: "noopener",
            href: "/api/scan/" + e.id + "/report?format=" + f[0] },
            f[0] === "html" || f[0] === "pdf" || f[0] === "json" ? "Abrir" : "Baixar")
        : h("span", { class: "fraco pequeno" }, ESTATICO ? "ao rodar localmente"
            : (f[0] === "pdf" ? "exige Chromium" : "indisponível"));
      ul.appendChild(h("li", null, h("b", null, f[1]), h("span", null, f[2]), acao));
    });
    caixa.appendChild(h("p", { class: "sub" }, "Todos os formatos saem do mesmo conteúdo, " +
      "na ordem de seções de um relatório profissional de teste de intrusão."));
    var scan = e.scan || {};
    if (scan.threat_model && (scan.threat_model.ameacas || []).length && !ESTATICO) {
      ul.appendChild(h("li", null, h("b", null, "Modelo de ameaças"),
        h("span", null, "Rascunho STRIDE em Markdown, para revisar com a equipe."),
        h("a", { class: "link", href: "/api/scan/" + e.id + "/report?format=ameacas" },
          "Baixar")));
    }
    caixa.appendChild(ul);

    if ((scan.attack_chain || []).length) {
      var cadeia = h("ol", { class: "linhas" });
      scan.attack_chain.forEach(function (c) {
        cadeia.appendChild(h("li", null, h("b", null, c.passo), h("br"), c.descricao));
      });
      caixa.appendChild(h("div", { class: "bloco" }, h("h3", null, "Cadeia de ataque"), cadeia));
    }
    if ((scan.not_found || []).length) {
      var tb = h("tbody");
      scan.not_found.forEach(function (n) {
        tb.appendChild(h("tr", null, h("td", null, n.vetor),
          h("td", { class: "pequeno sub" }, n.motivo)));
      });
      caixa.appendChild(h("div", { class: "bloco" },
        h("h3", null, "Verificações sem achado"), h("table", { class: "lista" }, tb)));
    }
    if ((scan.discarded || []).length) {
      var td = h("tbody");
      scan.discarded.slice(0, 60).forEach(function (x) {
        td.appendChild(h("tr", null,
          h("td", null, x.titulo, h("br"),
            h("span", { class: "mono fraco" }, x.arquivo + ":" + x.linha)),
          h("td", { class: "pequeno sub" }, x.motivo)));
      });
      caixa.appendChild(h("div", { class: "bloco" },
        h("h3", null, "Descartados na validação (" + scan.discarded.length + ")"),
        h("p", { class: "sub pequeno" }, "O que foi apontado e não resistiu à leitura do " +
          "código, à conferência automática ou à segunda leitura."),
        h("table", { class: "lista" }, td)));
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
