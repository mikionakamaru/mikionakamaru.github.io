/* Triador de prioridade pra servidor IIS frente a um over-read no HTTP.sys.
   Sem biblioteca, sem fetch. Só desenha se a div #iis-triador existir. */
(function () {
  "use strict";
  var Q = [
    ["serve", "O que o w3wp mostra nesse servidor?", [
      ["mail", "Exchange ou SharePoint"], ["app", "Aplicação ASP.NET própria"],
      ["prod", "Componente de produto (SCCM, WSUS)"], ["def", "Só DefaultAppPool"]]],
    ["h2", "HTTP/2 ou HTTP/3 ligado?", [["s", "Sim (é o padrão)"], ["n", "Não, desliguei"]]],
    ["pub", "Publicado na internet?", [["s", "Sim"], ["n", "Não"], ["x", "Não sei"]]],
    ["key", "machineKey fixa no web.config?", [["s", "Sim"], ["n", "Não"], ["x", "Não sei"]]],
    ["boot", "Dá pra reiniciar hoje?", [["s", "Sim"], ["n", "Não"]]],
    ["log", "O log do IIS chega no SIEM?", [["s", "Sim"], ["n", "Não"]]]
  ];
  var STEPS = [
    ["Request", "HTTP/2 sem login", "#4BB1EA"], ["Over-read", "lê além do arquivo", "#F6F183"],
    ["Vazamento", "web.config sai", "#F97066"], ["Execução", "comando no servidor", "#F97066"]
  ];
  var PRESETS = [
    ["Exemplo do texto", { serve: "mail", h2: "s", pub: "s", key: "x", boot: "s", log: "s" }],
    ["A pegadinha", { serve: "def", h2: "s", pub: "x", key: "x", boot: "n", log: "n" }],
    ["O caso tranquilo", { serve: "prod", h2: "s", pub: "n", key: "n", boot: "s", log: "n" }]
  ];
  var COR = { hoje: "#F97066", semana: "#F6F183", mes: "#71E4D1" };

  function avaliar(s) {
    var r = { alcance: 0, talvez: false, faixa: "mes", titulo: "", porque: "", acoes: [] };
    if (s.h2 === "n") {
      r.alcance = 1; r.faixa = "mes"; r.titulo = "Ciclo do mês";
      r.porque = "Com HTTP/2 e HTTP/3 desligados, o request não chega no trecho com o bug. O patch continua necessário, mas a pressa acabou.";
      r.acoes.push("Lembre que o HTTP/2 desligado é workaround. Religue depois do patch.");
    } else {
      var chave = s.key;
      if (chave === "x" && s.serve === "mail") chave = "s";
      if (chave === "s") r.alcance = 4;
      else if (chave === "x") { r.alcance = 3; r.talvez = true; }
      else r.alcance = 3;
      var exposto = s.pub !== "n";
      var rce = r.alcance === 4 || r.talvez;
      if (rce && exposto) {
        r.faixa = "hoje"; r.titulo = "Patch hoje";
        r.porque = "A cadeia pode ir até a execução de comando e o servidor é alcançável de fora (ou ninguém garante que não é).";
      } else if (rce || (exposto && s.serve !== "def")) {
        r.faixa = "semana"; r.titulo = "Janela curta";
        r.porque = rce ? "A cadeia pode chegar na execução, mas o atacante precisa estar na rede interna antes."
          : "Sem machineKey fixa a cadeia para no vazamento. Mesmo assim, connection string de servidor publicado vaza.";
      } else {
        r.faixa = "mes"; r.titulo = "Ciclo do mês";
        r.porque = "O over-read existe, mas a cadeia para cedo e o servidor não tem o que torna o vazamento caro.";
      }
      if (s.key === "x") r.acoes.push(s.serve === "mail"
        ? "Exchange e SharePoint guardam machineKey no web.config. Trate como \"sim\" até provarem o contrário."
        : "\"Não sei\" sobre a machineKey conta como risco. Pergunte ao dono da aplicação.");
      if (s.pub === "x") r.acoes.push("\"Não sei\" sobre a publicação conta como publicado. Confira o NAT no firewall.");
      if (s.boot === "n" && r.faixa !== "mes") r.acoes.push("Sem janela pra reiniciar o patch não entra. Combine a janela e, até lá, veja se dá pra desligar HTTP/2 e HTTP/3 (que também pede reboot e quebra gRPC).");
      if (r.alcance === 4 && s.pub !== "n") r.acoes.push("Depois do patch, troque a machineKey e as senhas das connection strings.");
    }
    r.acoes.push(s.log === "s"
      ? "Rode a busca de 404 em nome 8.3 seguido de 206. Aqui o resultado vazio vale alguma coisa."
      : "Sem log do IIS no SIEM, não dá pra dizer se alguém tentou. Escreva isso na conclusão.");
    return r;
  }

  function init(root) {
    var sel = JSON.parse(JSON.stringify(PRESETS[0][1]));
    function el(tag, cls, txt) { var e = document.createElement(tag); if (cls) e.className = cls; if (txt) e.textContent = txt; return e; }
    var chain = el("div", "it-chain");
    STEPS.forEach(function (st, i) {
      var d = el("div", "it-step"); d.style.setProperty("--c", st[2]);
      d.appendChild(el("strong", "", (i + 1) + ". " + st[0])); d.appendChild(document.createTextNode(st[1]));
      chain.appendChild(d);
    });
    root.appendChild(chain);
    Q.forEach(function (q) {
      var row = el("div", "it-row"); row.appendChild(el("div", "it-label", q[1]));
      var opts = el("div", "it-opts");
      q[2].forEach(function (o) {
        var b = el("button", "", o[1]); b.type = "button";
        b.setAttribute("data-q", q[0]); b.setAttribute("data-v", o[0]);
        b.addEventListener("click", function () { sel[q[0]] = o[0]; render(true); });
        opts.appendChild(b);
      });
      row.appendChild(opts); root.appendChild(row);
    });
    var out = el("div", "it-out"); out.setAttribute("aria-live", "polite"); root.appendChild(out);
    var actions = el("div", "it-actions");
    PRESETS.forEach(function (p) {
      var b = el("button", "it-preset", p[0]); b.type = "button";
      b.addEventListener("click", function () { sel = JSON.parse(JSON.stringify(p[1])); render(true); });
      actions.appendChild(b);
    });
    root.appendChild(actions);
    var timers = [];
    function render(animar) {
      var r = avaliar(sel);
      root.querySelectorAll(".it-opts button").forEach(function (b) {
        b.classList.toggle("on", sel[b.getAttribute("data-q")] === b.getAttribute("data-v"));
      });
      timers.forEach(clearTimeout); timers = [];
      var steps = root.querySelectorAll(".it-step");
      steps.forEach(function (d) { d.classList.remove("on", "maybe"); });
      steps.forEach(function (d, i) {
        var liga = function () {
          if (i < r.alcance) d.classList.add("on");
          else if (i === 3 && r.talvez) d.classList.add("maybe");
        };
        if (animar) timers.push(setTimeout(liga, 180 * (i + 1))); else liga();
      });
      out.style.setProperty("--c", COR[r.faixa]);
      out.innerHTML = "";
      out.appendChild(el("div", "it-faixa", r.titulo));
      out.appendChild(el("p", "", r.porque));
      var ul = el("ul"); r.acoes.forEach(function (a) { ul.appendChild(el("li", "", a)); });
      out.appendChild(ul);
    }
    render(true);
  }
  function boot() { var r = document.getElementById("iis-triador"); if (r && !r.getAttribute("data-ready")) { r.setAttribute("data-ready", "1"); init(r); } }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
