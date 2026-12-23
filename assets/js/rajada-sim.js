/* Simulador: alerta por comando x alerta por rajada de técnicas de Descoberta.
   Mesma lógica de sessão da consulta do post. Sem biblioteca, sem fetch. */
(function () {
  "use strict";
  var CMDS = [
    ["whoami /all", "T1033"], ["ipconfig /all", "T1016"], ["net user /domain", "T1087"],
    ['net group "Domain Admins" /domain', "T1069"], ["nltest /dclist:empresa.local", "T1018"],
    ["nltest /domain_trusts", "T1482"], ["net view \\\\SRV-ARQ01", "T1135"],
    ["tasklist", "T1057"], ["netstat -ano", "T1049"], ["systeminfo", "T1082"],
    ["net localgroup administradores maria /add", ""], ["ipconfig /flushdns", ""]
  ];
  var MAX_SESSAO = 240;
  var PRESETS = [
    ["Invasor com pressa", [[0, 0], [1, 1], [2, 2], [3, 3], [4, 4], [5, 5], [6, 7]],
      ["É o caso do infográfico. Aqui o limite de {min} técnicas é atingido no comando {k} de 7.", ""]],
    ["Admin num dia comum", [[0, 0], [1, 60], [2, 150], [4, 300], [1, 410], [0, 480]],
      ["", "Regra por comando enche a fila. A rajada fica quieta, porque os comandos estão espalhados."]],
    ["Agente de IA", [[7, 0], [8, 0], [9, 1], [0, 1], [1, 2]],
      ["Falso positivo clássico: o agente faz as mesmas perguntas, no mesmo ritmo do invasor. Aqui quem resolve é olhar o processo pai.", "Com limite {min} o agente não incomoda. Só que um invasor com {max} técnicas também passaria."]],
    ["Invasor paciente", [[0, 0], [1, 30], [2, 60], [3, 90], [4, 120], [5, 150], [6, 180]],
      ["Com pausa de {pausa} minutos, os comandos voltam pra mesma sessão e o limite é atingido. O preço é juntar mais atividade normal.", "O ponto cego. Um comando a cada 30 minutos quebra a sessão e a rajada não vê. Suba a pausa pra 60 minutos e olhe de novo."]],
    ["Caso real de 2026", [[2, 0], [4, 0], [5, 0], [3, 0]],
      ["Os quatro comandos que a Huntress viu rodar em um segundo. Com limite {min}, a simulação atinge o limiar.", "Os quatro comandos que a Huntress viu rodar em um segundo. Com limite {min}, nada acontece. Troque pra 4."]]
  ];
  function init(root) {
    var st = { ev: [], min: 5, pausa: 15, passo: 1, msg: null };
    function el(t, c, x) { var e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; }
    function hora(m) { m += 540; return ("0" + Math.floor(m / 60) % 24).slice(-2) + ":" + ("0" + m % 60).slice(-2); }
    function grupo(nome, itens, classe, clique, ativo) {
      root.appendChild(el("div", "rs-label", nome));
      var g = el("div", "rs-opts");
      itens.forEach(function (it) {
        var b = el("button", classe, it[0]); b.type = "button";
        b.addEventListener("click", function () { clique(it[1]); desenha(); });
        if (ativo) { b._on = function () { return ativo() === it[1]; }; }
        g.appendChild(b);
      });
      root.appendChild(g);
    }
    function carrega(i) {
      st.ev = PRESETS[i][1].map(function (e) { return { c: e[0], t: e[1] }; }); st.msg = PRESETS[i][2];
    }
    grupo("Comece por um exemplo", PRESETS.map(function (p, i) { return [p[0], i]; }).concat([["Limpar", -1]]), "rs-preset", function (i) {
      if (i < 0) { st.ev = []; st.msg = null; } else carrega(i);
    });
    grupo("Ou monte o seu: tempo até o próximo comando", [["1 min", 1], ["10 min", 10], ["30 min", 30], ["2 h", 120]], "", function (v) { st.passo = v; }, function () { return st.passo; });
    grupo("Clique pra executar", CMDS.map(function (c, i) { return [c[0], i]; }), "rs-cmd", function (i) {
      var u = st.ev[st.ev.length - 1]; st.ev.push({ c: i, t: u ? u.t + st.passo : 0 }); st.msg = null;
    });
    grupo("Técnicas diferentes pra alertar", [["3", 3], ["4", 4], ["5", 5], ["6", 6], ["7", 7]], "", function (v) { st.min = v; }, function () { return st.min; });
    grupo("Pausa que encerra a sessão", [["5 min", 5], ["15 min", 15], ["60 min", 60]], "", function (v) { st.pausa = v; }, function () { return st.pausa; });
    var linha = el("div", "rs-line"), cards = el("div", "rs-cards"), msg = el("p", "rs-msg");
    cards.setAttribute("aria-live", "polite");
    root.appendChild(linha); root.appendChild(cards); root.appendChild(msg);
    function card(n, v, c) { var d = el("div", "rs-card"); d.style.setProperty("--c", c); d.appendChild(el("span", "", n)); d.appendChild(el("strong", "", v)); cards.appendChild(d); }
    function desenha() {
      root.querySelectorAll("button").forEach(function (b) { if (b._on) { var a = b._on(); b.classList.toggle("on", a); b.setAttribute("aria-pressed", a); } });
      linha.textContent = ""; cards.textContent = "";
      var ini = null, ant = null, vistas = {}, n = 0, porCmd = 0, raj = 0, maior = 0, k = 0;
      if (!st.ev.length) linha.appendChild(el("div", "rs-hora", "Nenhum comando ainda."));
      st.ev.forEach(function (e, idx) {
        var tec = CMDS[e.c][1], hit = false;
        if (tec) {
          porCmd++;
          if (ini === null || e.t - ant >= st.pausa || e.t - ini >= MAX_SESSAO) {
            if (ini !== null) linha.appendChild(el("div", "rs-corte", "nova sessão, a contagem recomeça"));
            ini = e.t; vistas = {}; n = 0;
          }
          ant = e.t;
          if (!vistas[tec]) { vistas[tec] = 1; n++; if (n === st.min) { raj++; hit = true; if (!k) k = idx + 1; } }
          if (n > maior) maior = n;
        }
        var r = el("div", "rs-ev" + (hit ? " hit" : ""));
        r.appendChild(el("span", "rs-hora", hora(e.t))); r.appendChild(el("code", "", CMDS[e.c][0]));
        r.appendChild(el("span", "rs-tec" + (tec ? "" : " nada"), tec ? tec + " (" + n + ")" + (hit ? " limiar atingido" : "") : "não conta"));
        linha.appendChild(r);
      });
      card("Uma regra por comando (simulado)", porCmd + (porCmd === 1 ? " alerta" : " alertas"), porCmd > 3 ? "#F97066" : "#F6F183");
      card("Regra de rajada (simulado)", raj ? raj + (raj === 1 ? " alerta" : " alertas") : "0 alertas (máx. " + maior + " de " + st.min + ")", raj ? "#F97066" : "#71E4D1");
      msg.textContent = !st.msg ? "" : (st.msg[raj ? 0 : 1] || "")
        .replace("{min}", st.min).replace("{k}", k).replace("{max}", maior).replace("{pausa}", st.pausa);
    }
    carrega(0); desenha();
  }
  function boot() { var r = document.getElementById("rajada-sim"); if (r && !r.getAttribute("data-ready")) { r.setAttribute("data-ready", "1"); init(r); } }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
