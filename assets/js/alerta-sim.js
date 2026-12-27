/* Simulador: alerta por evento x incidente por problema, numa regra agendada de 1 hora.
   Conta simplificada pra ensinar a ideia. Sem biblioteca, sem fetch. */
(function () {
  "use strict";
  var TETO = 150;
  var DUR = [[20, "20 min"], [120, "2 h"], [480, "8 h"], [1440, "24 h"], [2880, "48 h"]];
  var REP = [[2, "2 min"], [10, "10 min"], [15, "15 min"], [30, "30 min"]];
  var NOS = [[1, "1 nó"], [2, "2 nós"], [5, "5 nós"]];
  var JAN = [[300, "5 horas"], [1440, "1 dia"], [10080, "7 dias"]];
  var PRESETS = [
    ["Oscilação curta", { dur: 20, rep: 10, nos: 2, jan: 1440 }, "Vinte minutos de link ruim não deveriam acordar ninguém. A regra por evento alerta do mesmo jeito."],
    ["Queda de uma noite", { dur: 480, rep: 10, nos: 2, jan: 1440 }, "Um problema, uma noite. Compare os três números de incidente."],
    ["Queda de dois dias", { dur: 2880, rep: 10, nos: 2, jan: 1440 }, "Queda mais longa que a janela de agrupamento. Mesmo a regra nova abre mais de um incidente. Troque a janela pra 7 dias e olhe de novo."],
    ["Equipamento tagarela", { dur: 480, rep: 2, nos: 5, jan: 300 }, "Cinco nós repetindo o aviso a cada 2 minutos dão 150 eventos por hora."]
  ];
  function conta(s) {
    var eventos = Math.max(1, Math.floor(s.dur / s.rep)) * s.nos;
    var execucoes = Math.max(1, Math.ceil(s.dur / 60));
    var porExec = Math.ceil(eventos / execucoes);
    var alertasEvento = Math.min(eventos, execucoes * TETO);
    var janelas = Math.max(1, Math.ceil(s.dur / s.jan));
    var agrupado = Math.max(janelas, Math.ceil(alertasEvento / TETO));
    var curta = s.dur < 30;
    return {
      eventos: eventos, execucoes: execucoes, porExec: porExec, teto: porExec >= TETO,
      a: { alertas: alertasEvento, incidentes: alertasEvento },
      b: { alertas: alertasEvento, incidentes: agrupado },
      c: { alertas: curta ? 0 : execucoes, incidentes: curta ? 0 : janelas }
    };
  }
  function el(tag, cls, txt) { var e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; }
  function init(root) {
    var st = { dur: 480, rep: 10, nos: 2, jan: 1440, msg: PRESETS[1][2] };
    var grupos = [];
    function grupo(titulo, chave, opts) {
      root.appendChild(el("div", "as-label", titulo));
      var box = el("div", "as-opts");
      opts.forEach(function (o) {
        var b = el("button", "", o[1]); b.type = "button"; b.setAttribute("data-k", chave); b.setAttribute("data-v", o[0]);
        b.addEventListener("click", function () { st[chave] = o[0]; st.msg = ""; desenha(); });
        box.appendChild(b);
      });
      root.appendChild(box); grupos.push(box);
    }
    root.appendChild(el("div", "as-label", "Comece por um exemplo"));
    var pre = el("div", "as-opts");
    PRESETS.forEach(function (p) {
      var b = el("button", "as-preset", p[0]); b.type = "button";
      b.addEventListener("click", function () { st.dur = p[1].dur; st.rep = p[1].rep; st.nos = p[1].nos; st.jan = p[1].jan; st.msg = p[2]; desenha(); });
      pre.appendChild(b);
    });
    root.appendChild(pre);
    grupo("Quanto tempo o problema durou", "dur", DUR);
    grupo("O equipamento repete o aviso a cada", "rep", REP);
    grupo("Quantos nós reportam o mesmo problema", "nos", NOS);
    grupo("Janela de agrupamento do incidente", "jan", JAN);
    var resumo = el("p", "as-resumo"); root.appendChild(resumo);
    var cards = el("div", "as-cards"); root.appendChild(cards);
    var msg = el("p", "as-msg"); root.appendChild(msg);
    root.appendChild(el("p", "as-nota", "Conta simplificada: regra rodando de hora em hora, avisos em ritmo constante. Na regra nova, problema com menos de 30 minutos fica de fora."));
    function card(titulo, sub, r, cor) {
      var c = el("div", "as-card"); c.style.setProperty("--c", cor);
      c.appendChild(el("span", "", titulo));
      var n = el("strong", "", String(r.incidentes)); n.setAttribute("data-inc", titulo); c.appendChild(n);
      c.appendChild(el("span", "", r.incidentes === 1 ? "incidente" : "incidentes"));
      c.appendChild(el("span", "as-sub", r.alertas + (r.alertas === 1 ? " alerta. " : " alertas. ") + sub));
      return c;
    }
    function desenha() {
      grupos.forEach(function (g) {
        Array.prototype.forEach.call(g.children, function (b) {
          var on = String(st[b.getAttribute("data-k")]) === b.getAttribute("data-v");
          b.className = on ? "on" : ""; b.setAttribute("aria-pressed", on ? "true" : "false");
        });
      });
      var r = conta(st);
      resumo.textContent = r.eventos + " eventos no log, em " + r.execucoes + (r.execucoes === 1 ? " execução" : " execuções") + " da regra (cerca de " + r.porExec + " por execução).";
      cards.textContent = "";
      cards.appendChild(card("Um alerta por evento, sem agrupar", "Cada alerta abre um incidente.", r.a, "#F97066"));
      cards.appendChild(card("Um alerta por evento, agrupado", "O incidente junta até 150 alertas.", r.b, "#F6F183"));
      cards.appendChild(card("Uma linha por problema, agrupada", "Um alerta por execução enquanto durar.", r.c, "#71E4D1"));
      var extra = r.teto ? " Atenção: essa combinação chega ao teto de 150 alertas por execução. Passou disso, o excedente vem resumido num alerta só." : "";
      if (r.c.incidentes === 0) extra = " Com menos de 30 minutos, a regra nova não alerta. Se essa oscilação importa no seu ambiente, baixe o corte.";
      msg.textContent = (st.msg || "") + extra;
    }
    desenha();
  }
  function boot() { var r = document.getElementById("alerta-sim"); if (r && !r.getAttribute("data-ready")) { r.setAttribute("data-ready", "1"); init(r); } }
  if (typeof module !== "undefined" && module.exports) module.exports = { conta: conta };
  if (typeof document === "undefined") return;
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot); else boot();
})();
