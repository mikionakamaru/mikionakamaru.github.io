/* Simulador: o mesmo ataque de senha visto por três jeitos de contar.
   Modelo simplificado (médias por janela). Sem biblioteca, sem fetch. */
(function () {
  "use strict";
  var IPS = [1, 5, 20, 64, 200];
  var CONTAS = [1, 9, 50, 140, 500];
  var RITMOS = [["1 a cada 3 h", 1 / 3], ["1 por hora", 1], ["10 por hora", 10], ["60 por hora", 60], ["900 por hora", 900]];
  var ORIGENS = [["Fora do país", "fora"], ["Dentro do país", "dentro"]];
  var LIM = { conta: 6, ip: 10, conjunto: 10, bloqueio: 5 };
  var PRESETS = [
    ["Força bruta clássica", { ips: 1, contas: 1, ritmo: 60, origem: "fora" },
      "Um IP martelando uma conta. É o ataque que toda regra de força bruta foi feita pra pegar, e ela pega."],
    ["A rajada do post", { ips: 1, contas: 9, ritmo: 900, origem: "fora" },
      "A fase 1 do caso fictício. Barulho de sobra: a regra por conta dispara e as contas começam a bloquear. Repare que a regra por IP fica quieta, porque são só 9 contas."],
    ["Spray de um IP só", { ips: 1, contas: 140, ritmo: 60, origem: "fora" },
      "Um IP testando uma senha em muitas contas. Cada conta recebe quase nada, então a regra por conta não vê. A regra por IP vê."],
    ["O spray silencioso do post", { ips: 64, contas: 140, ritmo: 1 / 3, origem: "fora" },
      "A fase 3 do caso fictício. Cada IP tenta uma vez a cada três horas. Por conta e por IP, tudo parece normal. Só quem conta o conjunto enxerga."],
    ["Abaixo do radar", { ips: 5, contas: 140, ritmo: 1, origem: "fora" },
      "Cinco IPs, bem devagar. Nenhuma das três regras vê. Baixar o limite até pegar isso enche a fila de falso positivo. Aqui quem segura é o segundo fator, não a regra."],
    ["De dentro do país", { ips: 64, contas: 140, ritmo: 1 / 3, origem: "dentro" },
      "O mesmo spray silencioso, saindo de IPs do mesmo país dos usuários. A regra do conjunto ignora origem local pra não alertar com gente errando senha de manhã, e por isso fica cega aqui. Ponto cego assumido."]
  ];
  function init(root) {
    var st = { ips: 64, contas: 140, ritmo: 1 / 3, origem: "fora", msg: PRESETS[3][2] };
    function el(t, c, x) { var e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; }
    function qt(v, um, varios) { if (v < 1) return "menos de 1 " + um; var n = Math.round(v); return n + " " + (n === 1 ? um : varios); }
    function calc() {
      var tph = st.ips * st.ritmo;
      return {
        tph: tph,
        porConta15: tph / 4 / st.contas,
        contasPorIp30: Math.min(st.contas, st.ritmo / 2),
        ipsHora: Math.min(st.ips, tph),
        contasHora: Math.min(st.contas, tph),
        porConta30: tph / 2 / st.contas
      };
    }
    function grupo(nome, itens, chave, classe) {
      root.appendChild(el("div", "ss-label", nome));
      var g = el("div", "ss-opts");
      itens.forEach(function (it) {
        var rot = Array.isArray(it) ? it[0] : String(it), val = Array.isArray(it) ? it[1] : it;
        var b = el("button", classe || "", rot); b.type = "button";
        if (chave) {
          if (st[chave] === val) b.className = "on";
          b.setAttribute("aria-pressed", st[chave] === val ? "true" : "false");
          b.addEventListener("click", function () { st[chave] = val; st.msg = null; desenha(); });
        } else {
          b.addEventListener("click", function () { var p = val; st.ips = p.ips; st.contas = p.contas; st.ritmo = p.ritmo; st.origem = p.origem; st.msg = it[2]; desenha(); });
        }
        g.appendChild(b);
      });
      root.appendChild(g);
    }
    function card(nome, conta, valor, limite, texto, dispara, classe, rotOn, rotOff) {
      var c = el("div", "ss-card" + (dispara ? " " + classe : ""));
      c.appendChild(el("span", "ss-nome", nome));
      c.appendChild(el("span", "ss-conta", conta));
      var b = el("div", "ss-barra"), i = el("i");
      i.style.width = Math.max(2, Math.min(100, valor / limite * 100)) + "%";
      b.appendChild(i); c.appendChild(b);
      c.appendChild(el("span", "ss-val", texto));
      c.appendChild(el("span", "ss-status", dispara ? rotOn : rotOff));
      return c;
    }
    function desenha() {
      root.textContent = "";
      grupo("Exemplos prontos", PRESETS.map(function (p) { return [p[0], p[1], p[2]]; }), null, "ss-preset");
      grupo("IPs do atacante", IPS, "ips");
      grupo("Contas na mira", CONTAS, "contas");
      grupo("Tentativas de cada IP", RITMOS, "ritmo");
      grupo("De onde vêm os IPs", ORIGENS, "origem");
      var r = calc();
      var a = r.porConta15 >= LIM.conta;
      var b = r.contasPorIp30 >= LIM.ip;
      var c = r.ipsHora >= LIM.conjunto && r.contasHora >= LIM.conjunto && st.origem === "fora";
      var d = r.porConta30 >= LIM.bloqueio;
      var res = el("div", "ss-resumo");
      res.appendChild(document.createTextNode("O portal recebe "));
      res.appendChild(el("strong", "", qt(r.tph, "tentativa por hora", "tentativas por hora")));
      res.appendChild(document.createTextNode(". Cada conta leva " + qt(r.tph / st.contas, "tentativa", "tentativas") + " por hora."));
      root.appendChild(res);
      var cards = el("div", "ss-cards");
      cards.appendChild(card("Regra 1: por conta", "falhas na mesma conta em 15 min, limite " + LIM.conta,
        r.porConta15, LIM.conta, qt(r.porConta15, "falha", "falhas") + " por conta", a, "fogo", "DISPARA", "fica quieta"));
      cards.appendChild(card("Regra 2: por IP", "contas diferentes no mesmo IP em 30 min, limite " + LIM.ip,
        r.contasPorIp30, LIM.ip, qt(r.contasPorIp30, "conta", "contas") + " por IP", b, "fogo", "DISPARA", "fica quieta"));
      cards.appendChild(card("Regra 3: o conjunto", "IPs e contas diferentes em 1 hora, de fora do país, limite " + LIM.conjunto + " e " + LIM.conjunto,
        Math.min(r.ipsHora, r.contasHora), LIM.conjunto, qt(r.ipsHora, "IP", "IPs") + " e " + qt(r.contasHora, "conta", "contas") + (st.origem === "dentro" ? " (origem local, fora do filtro)" : ""), c, "fogo", "DISPARA", "fica quieta"));
      cards.appendChild(card("Sintoma: conta bloqueada", "senhas erradas na mesma conta em 30 min, limite " + LIM.bloqueio,
        r.porConta30, LIM.bloqueio, qt(r.porConta30, "senha errada", "senhas erradas") + " por conta", d, "aviso", "usuários começam a ligar", "ninguém percebe"));
      root.appendChild(cards);
      var n = (a ? 1 : 0) + (b ? 1 : 0) + (c ? 1 : 0);
      var msg = st.msg;
      if (!msg) {
        if (n === 0) msg = d ? "Nenhuma regra vê, mas as contas bloqueiam. O ataque aparece pelo telefone do suporte, não pelo SOC."
          : "Nenhuma regra vê e ninguém percebe. É assim que um spray passa semanas rodando.";
        else if (n === 3) msg = "As três regras disparam. Ataque barulhento, do tipo que termina rápido.";
        else msg = n + " de 3 regras " + (n === 1 ? "dispara" : "disparam") + ". Cada uma conta um lado do ataque, e por isso uma não substitui a outra.";
      }
      root.appendChild(el("p", "ss-msg", msg));
      root.appendChild(el("p", "ss-nota", "Modelo simplificado: usa médias por janela e tentativas espalhadas por igual. Os limites são do exemplo do texto, não uma recomendação."));
    }
    desenha();
  }
  function start() { var r = document.getElementById("spray-sim"); if (r) init(r); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
