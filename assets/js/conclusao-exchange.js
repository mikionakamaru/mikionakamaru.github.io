/* Gerador de conclusão pra verificação da mitigação da CVE-2026-145693 (Exchange SE).
   Sem biblioteca, sem fetch, nada sai do navegador. Só desenha se a div #exc-conclusao existir. */
(function () {
  "use strict";
  var PROVAS = [
    ["lista", "Lista de servidores tirada do Get-ExchangeServer"],
    ["status", "M2 em MitigationsApplied, MitigationsBlocked vazio"],
    ["regra", "Regra de saída encontrada no IIS (pelo nome)"],
    ["eventos", "Eventos 1005/1006 sem buracos, sem 1008"],
    ["rede", "Contato com a Microsoft observado no EDR"]
  ];
  var Q = [
    ["edr", "Todos os servidores Exchange aparecem no EDR?", [
      ["todos", "Sim, todos"], ["fora", "Não, tem servidor fora"], ["x", "Não verificado"]]],
    ["antigo", "Existe Exchange 2016 ou 2019 no ambiente?", [
      ["n", "Não"], ["s", "Sim"], ["x", "Não verificado"]]],
    ["ie", "Alguém abre o OWA pelo Internet Explorer ou Edge em modo IE?", [
      ["n", "Não, o cliente confirmou"], ["s", "Sim"], ["x", "Não verificado"]]]
  ];
  var STEPS = [
    ["O serviço roda", "MSExchangeMitigation", "#4BB1EA"],
    ["Consulta a Microsoft", "officeclient.microsoft.com", "#9C7AD2"],
    ["A regra entra no IIS", "M2 aplicada", "#71E4D1"],
    ["O navegador obedece", "só se infere", "#F97066"]
  ];
  var COR = { vermelho: "#F97066", amarelo: "#F6F183", azul: "#4BB1EA" };
  var PRESETS = [
    ["Exemplo: tudo verificado", {
      p: { lista: 1, status: 1, regra: 1, eventos: 1, rede: 1 }, edr: "todos", antigo: "n", ie: "n" }],
    ["Exemplo: o caso comum", {
      p: { lista: 1, status: 1, regra: 1, eventos: 1, rede: 1 }, edr: "fora", antigo: "x", ie: "x" }],
    ["Exemplo: só o status", {
      p: { lista: 0, status: 1, regra: 0, eventos: 0, rede: 0 }, edr: "x", antigo: "x", ie: "x" }]
  ];
  var VAZIO = { p: { lista: 0, status: 0, regra: 0, eventos: 0, rede: 0 }, edr: "x", antigo: "x", ie: "x" };

  function avaliar(s) {
    var p = s.p, frases = [], falta = [];

    if (p.status && p.regra) frases.push("Nos servidores verificados, a M2 consta como aplicada em MitigationsApplied e a regra de saída foi encontrada no IIS pelo nome.");
    else if (p.status) frases.push("Nos servidores verificados, a M2 consta como aplicada em MitigationsApplied, mas a regra de saída no IIS não foi conferida.");
    else if (p.regra) frases.push("Nos servidores verificados, a regra de saída foi encontrada no IIS pelo nome, mas o status da M2 não foi confirmado em MitigationsApplied.");
    else frases.push("Não foi verificado se a mitigação M2 está aplicada.");

    if (p.eventos && p.rede) frases.push("O serviço de mitigação não registrou falha no período e teve contato observado com a Microsoft.");
    else if (p.eventos) frases.push("Os eventos do serviço não mostram falha no período, mas o contato com a Microsoft não foi conferido pela rede.");
    else if (p.rede) frases.push("O contato do serviço com a Microsoft foi visto pela rede, mas os eventos do serviço não foram conferidos no servidor.");
    else frases.push("Não foi verificado se o serviço de mitigação está ativo e sem falhas.");

    frases.push(p.lista
      ? "A lista de servidores veio do próprio Exchange, mas esta conclusão não registra quais deles foram verificados um a um."
      : "A lista de servidores não veio do Get-ExchangeServer, então não dá pra saber se todo servidor Exchange entrou na verificação.");

    if (s.edr === "todos") frases.push("Todos os servidores Exchange aparecem no EDR.");
    else if (s.edr === "fora") frases.push("Há servidor Exchange que não aparece no EDR: a verificação dele vale só pelo que foi lido no próprio servidor, e a evidência de rede não se aplica a ele.");
    else frases.push("Não foi verificado se há servidor Exchange fora do EDR.");

    if (s.antigo === "s") frases.push("Existe Exchange 2016 ou 2019, que a Microsoft trata como permanentemente vulnerável por estar fora de suporte. Precisa de plano de migração ou desligamento.");
    else if (s.antigo === "x") frases.push("Não foi verificado se existe Exchange 2016 ou 2019.");

    if (s.ie === "n") frases.push("O cliente confirmou que o OWA não é acessado por Internet Explorer nem por Edge em modo IE.");
    else if (s.ie === "s") frases.push("Há acesso ao OWA por Internet Explorer ou Edge em modo IE, e a mitigação não protege esses acessos.");
    else frases.push("Não foi verificado com o cliente se alguém usa Internet Explorer ou Edge em modo IE no OWA.");

    frases.push("Não foi conferido se a regra está habilitada nem se o cabeçalho chega ao navegador. A busca não cobre a exploração no navegador. A correção definitiva da Microsoft segue pendente.");

    if (!p.lista) falta.push("Tirar a lista de servidores do Get-ExchangeServer");
    if (!p.status) falta.push("Conferir M2 em MitigationsApplied, com MitigationsBlocked vazio");
    if (!p.regra) falta.push("Procurar a regra de saída no IIS");
    if (!p.eventos) falta.push("Conferir os eventos 1005/1006 e a ausência de 1008 em 30 dias");
    if (!p.rede) falta.push("Rodar as consultas de contato com officeclient.microsoft.com (passo 5)");
    if (s.edr === "x") falta.push("Cruzar a lista do produto com o EDR (consulta do passo 6)");
    if (s.edr === "fora") falta.push("Verificar direto no servidor os que não aparecem no EDR");
    if (s.antigo === "x") falta.push("Perguntar ao time se existe Exchange 2016 ou 2019");
    if (s.antigo === "s") falta.push("Combinar migração ou desligamento do Exchange 2016 ou 2019");
    if (s.ie === "x") falta.push("Perguntar ao cliente sobre o uso de Internet Explorer e Edge em modo IE");
    if (s.ie === "s") falta.push("Avisar quem usa IE ou Edge em modo IE que a mitigação não protege, e decidir como tratar");

    var faixa, titulo, resumo;
    if (!p.status && !p.regra) {
      faixa = "vermelho"; titulo = "Não conclua ainda";
      resumo = "Nada marcado confirma que a M2 está aplicada. O texto abaixo mostra como a conclusão ficaria hoje, e ela não serve pra mandar ao cliente.";
    } else if (!falta.length) {
      faixa = "azul"; titulo = "Checklist completo, com limites";
      resumo = "Tudo o que esta lista cobre foi marcado. A conclusão vale só pros servidores verificados: confira se cada um da lista do Exchange entrou. Os limites da frase final não somem.";
    } else {
      faixa = "amarelo"; titulo = "Conclua só com ressalvas";
      resumo = "Dá pra responder, desde que a conclusão diga o que ainda não foi provado.";
    }
    return { faixa: faixa, titulo: titulo, resumo: resumo, texto: frases.join(" "), falta: falta };
  }

  function copiar(txt, done) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(done, function () { fallback(txt, done); });
    } else fallback(txt, done);
  }
  function fallback(txt, done) {
    var t = document.createElement("textarea");
    t.value = txt; t.setAttribute("readonly", ""); t.style.position = "fixed"; t.style.opacity = "0";
    document.body.appendChild(t); t.select();
    try { document.execCommand("copy"); } catch (e) { /* sem clipboard: o texto continua na tela */ }
    document.body.removeChild(t); done();
  }

  function init(root) {
    var sel = JSON.parse(JSON.stringify(VAZIO)), exemplo = false;
    function el(tag, cls, txt) { var e = document.createElement(tag); if (cls) e.className = cls; if (txt) e.textContent = txt; return e; }
    var chain = el("div", "ec-chain");
    STEPS.forEach(function (st, i) {
      var d = el("div", "ec-step"); d.style.setProperty("--c", st[2]);
      d.appendChild(el("strong", "", (i + 1) + ". " + st[0])); d.appendChild(document.createTextNode(st[1]));
      chain.appendChild(d);
    });
    root.appendChild(chain);

    var bProvas = el("div", "ec-bloco");
    bProvas.appendChild(el("div", "ec-label", "O que você verificou (tudo começa como não verificado; clique pra marcar)"));
    var oProvas = el("div", "ec-opts");
    PROVAS.forEach(function (pv) {
      var b = el("button", "", pv[1]); b.type = "button";
      b.setAttribute("data-prova", pv[0]);
      b.addEventListener("click", function () { sel.p[pv[0]] = sel.p[pv[0]] ? 0 : 1; render(true); });
      oProvas.appendChild(b);
    });
    bProvas.appendChild(oProvas); root.appendChild(bProvas);

    Q.forEach(function (q) {
      var bloco = el("div", "ec-bloco"); bloco.appendChild(el("div", "ec-label", q[1]));
      var opts = el("div", "ec-opts");
      q[2].forEach(function (o) {
        var b = el("button", "", o[1]); b.type = "button";
        b.setAttribute("data-q", q[0]); b.setAttribute("data-v", o[0]);
        b.addEventListener("click", function () { sel[q[0]] = o[0]; render(true); });
        opts.appendChild(b);
      });
      bloco.appendChild(opts); root.appendChild(bloco);
    });

    var out = el("div", "ec-out"); out.setAttribute("aria-live", "polite"); root.appendChild(out);
    var actions = el("div", "ec-actions");
    var bLimpar = el("button", "", "Limpar tudo"); bLimpar.type = "button";
    bLimpar.addEventListener("click", function () { sel = JSON.parse(JSON.stringify(VAZIO)); exemplo = false; render(true); });
    actions.appendChild(bLimpar);
    PRESETS.forEach(function (pr) {
      var b = el("button", "ec-preset", pr[0]); b.type = "button";
      b.addEventListener("click", function () { sel = JSON.parse(JSON.stringify(pr[1])); exemplo = true; render(true); });
      actions.appendChild(b);
    });
    var bCopiar = el("button", "ec-copiar", "Copiar a conclusão"); bCopiar.type = "button";
    actions.appendChild(bCopiar); root.appendChild(actions);

    var timers = [], atual = null;
    bCopiar.addEventListener("click", function () {
      if (!atual) return;
      copiar(atual.texto, function () {
        bCopiar.textContent = "Copiado";
        setTimeout(function () { bCopiar.textContent = "Copiar a conclusão"; }, 1500);
      });
    });

    function render(animar) {
      var r = avaliar(sel); atual = r;
      /* a marca de exemplo só sai no "Limpar tudo", pra exemplo editado não virar evidência */
      if (exemplo) r.texto = "[Cenário de exemplo, não é evidência real] " + r.texto;
      root.querySelectorAll("[data-prova]").forEach(function (b) {
        b.setAttribute("aria-pressed", sel.p[b.getAttribute("data-prova")] ? "true" : "false");
      });
      root.querySelectorAll("[data-q]").forEach(function (b) {
        b.setAttribute("aria-pressed", sel[b.getAttribute("data-q")] === b.getAttribute("data-v") ? "true" : "false");
      });
      var estados = [
        sel.p.eventos ? "on" : "",
        sel.p.rede ? "on" : "",
        (sel.p.status && sel.p.regra) ? "on" : ((sel.p.status || sel.p.regra) ? "maybe" : ""),
        "maybe"
      ];
      timers.forEach(clearTimeout); timers = [];
      var steps = root.querySelectorAll(".ec-step");
      steps.forEach(function (d) { d.classList.remove("on", "maybe"); });
      steps.forEach(function (d, i) {
        var liga = function () { if (estados[i]) d.classList.add(estados[i]); };
        if (animar) timers.push(setTimeout(liga, 180 * (i + 1))); else liga();
      });
      out.style.setProperty("--c", COR[r.faixa]);
      out.innerHTML = "";
      out.appendChild(el("div", "ec-faixa", r.titulo));
      out.appendChild(el("p", "ec-texto", r.resumo));
      if (exemplo) out.appendChild(el("p", "ec-aviso", "Cenário de exemplo carregado. Pra avaliar o seu ambiente, clique em \"Limpar tudo\" e comece do zero."));
      out.appendChild(el("div", "ec-sub", "Conclusão pra colar no relatório"));
      out.appendChild(el("p", "ec-texto", r.texto));
      out.appendChild(el("div", "ec-sub", "Falta verificar"));
      var ul = el("ul");
      if (r.falta.length) r.falta.forEach(function (f) { ul.appendChild(el("li", "", f)); });
      else ul.appendChild(el("li", "", "Nenhuma pendência neste checklist."));
      out.appendChild(ul);
    }
    render(true);
  }
  function boot() {
    var r = document.getElementById("exc-conclusao");
    if (r && !r.getAttribute("data-ready")) { r.setAttribute("data-ready", "1"); init(r); }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
