(function () {
  var raiz = document.getElementById('defender-versoes');
  if (!raiz) return;

  var ref = {
    intelligence: raiz.dataset.intelligence || '',
    engine: raiz.dataset.engine || '',
    platform: raiz.dataset.platform || '',
    publicada: raiz.dataset.publicada || '',
    fonte: raiz.dataset.fonte || 'https://www.microsoft.com/en-us/wdsi/defenderupdates'
  };

  function dataBR(d) {
    function z(n) { return (n < 10 ? '0' : '') + n; }
    return z(d.getDate()) + '/' + z(d.getMonth() + 1) + '/' + d.getFullYear() + ' ' + z(d.getHours()) + ':' + z(d.getMinutes());
  }
  function dataUS(d) {
    var h = d.getHours(), ap = h >= 12 ? 'PM' : 'AM';
    h = h % 12 || 12;
    function z(n) { return (n < 10 ? '0' : '') + n; }
    return (d.getMonth() + 1) + '/' + d.getDate() + '/' + d.getFullYear() + ' ' + h + ':' + z(d.getMinutes()) + ':00 ' + ap;
  }
  function diasAtras(n) { var d = new Date(); d.setDate(d.getDate() - n); return d; }

  var publicadaTxt = '';
  var mp = (ref.publicada || '').match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/);
  if (mp) publicadaTxt = mp[3] + '/' + mp[2] + '/' + mp[1] + ' ' + mp[4] + ':' + mp[5];

  raiz.innerHTML =
    '<div class="dv-selo">Ferramenta interativa</div>' +
    '<div class="dv-tit">Decodificador de versões do Defender</div>' +
    '<div class="dv-sub">Cole a saída do Get-MpComputerStatus (ou digite as versões e a data). Nada sai do seu navegador.</div>' +
    '<div class="dv-label">Saída do PowerShell</div>' +
    '<textarea id="dv-saida" spellcheck="false" placeholder="AntivirusSignatureVersion     : 1.463.606.0&#10;AntivirusSignatureLastUpdated : 12/4/2026 12:30:19 PM&#10;AMEngineVersion               : 1.1.26100.4&#10;AMProductVersion              : 4.18.26100.4"></textarea>' +
    '<div class="dv-linha">' +
      '<button type="button" data-ex="emdia">Exemplo: máquina em dia</button>' +
      '<button type="button" data-ex="velha">Exemplo: vacina de 2023</button>' +
      '<button type="button" data-ex="pegadinha">Pegadinha: verde no relatório, vermelho na empresa</button>' +
    '</div>' +
    '<div class="dv-linha">' +
      '<label>Data no formato <select id="dv-formato"><option value="auto">automático</option><option value="dm">dia/mês</option><option value="md">mês/dia</option></select></label>' +
      '<label>Limite da sua empresa <input id="dv-limite" type="number" min="1" max="30" value="3"> dias</label>' +
    '</div>' +
    '<div class="dv-bloco"><div class="dv-label">Referência: versões mais recentes publicadas pela Microsoft' +
      (publicadaTxt ? ' (vacina publicada em ' + publicadaTxt + ', no horário que a página da Microsoft informa)' : '') +
      '. Dá pra editar. <a href="' + ref.fonte + '" target="_blank" rel="noopener">Conferir na Microsoft</a></div>' +
      '<div class="dv-ref">' +
        '<label class="dv-label">Security intelligence<input id="dv-r-intel"></label>' +
        '<label class="dv-label">Engine<input id="dv-r-engine"></label>' +
        '<label class="dv-label">Platform<input id="dv-r-plat"></label>' +
      '</div></div>' +
    '<div class="dv-bloco" id="dv-res" aria-live="polite"></div>';

  var el = {
    saida: raiz.querySelector('#dv-saida'),
    formato: raiz.querySelector('#dv-formato'),
    limite: raiz.querySelector('#dv-limite'),
    rIntel: raiz.querySelector('#dv-r-intel'),
    rEngine: raiz.querySelector('#dv-r-engine'),
    rPlat: raiz.querySelector('#dv-r-plat'),
    res: raiz.querySelector('#dv-res')
  };
  el.rIntel.value = ref.intelligence;
  el.rEngine.value = ref.engine;
  el.rPlat.value = ref.platform;

  function classificar(texto) {
    var achado = { intelligence: '', engine: '', platform: '', data: null, dataTexto: '' };
    var vers = texto.match(/\b\d+\.\d+\.\d+\.\d+\b/g) || [];
    vers.forEach(function (v) {
      if (/^4\.18\./.test(v)) { if (!achado.platform) achado.platform = v; }
      else if (/^1\.1\.\d{4,}\./.test(v)) { if (!achado.engine) achado.engine = v; }
      else if (/^1\.\d{3}\.\d+\.\d+$/.test(v)) { if (!achado.intelligence) achado.intelligence = v; }
    });
    var linhaData = (texto.match(/AntivirusSignatureLastUpdated\s*:\s*([^\r\n]+)/i) || [])[1] ||
      (texto.match(/\b\d{1,2}\/\d{1,2}\/\d{4}[^\r\n]*/) || [])[0] || '';
    achado.dataTexto = linhaData.trim();
    achado.data = lerData(achado.dataTexto);
    return achado;
  }

  function lerData(t) {
    var m = t.match(/(\d{1,2})\/(\d{1,2})\/(\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(AM|PM)?)?/i);
    if (!m) return null;
    var a = +m[1], b = +m[2], ano = +m[3], h = +(m[4] || 0), mi = +(m[5] || 0), s = +(m[6] || 0), ap = (m[7] || '').toUpperCase();
    var formato = el.formato.value;
    if (formato === 'auto') {
      if (ap) formato = 'md';
      else if (a > 12) formato = 'dm';
      else if (b > 12) formato = 'md';
      else formato = 'dm';
    }
    var dia = formato === 'dm' ? a : b, mes = formato === 'dm' ? b : a;
    if (ap === 'PM' && h < 12) h += 12;
    if (ap === 'AM' && h === 12) h = 0;
    var d = new Date(ano, mes - 1, dia, h, mi, s);
    if (isNaN(d) || d.getMonth() !== mes - 1) return null;
    return d;
  }

  function comparar(a, b) {
    var x = a.split('.').map(Number), y = b.split('.').map(Number);
    for (var i = 0; i < Math.max(x.length, y.length); i++) {
      var d = (x[i] || 0) - (y[i] || 0);
      if (d) return d > 0 ? 1 : -1;
    }
    return 0;
  }

  function situacaoVersao(peca, valor, referencia, dias) {
    if (!valor) return '<span class="nd">Não encontrei na saída</span>';
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(referencia)) return '<span class="nd">Sem referência pra comparar</span>';
    var c = comparar(valor, referencia);
    if (c >= 0) return '<span class="ok">Em dia</span>' + (c > 0 ? ' <span class="nd">(mais nova que a referência)</span>' : '');
    if (peca === 'intelligence') return '<span class="atencao">Mais antiga que a referência</span>' + (dias !== null && dias <= 1 ? ' <span class="nd">(normal por algumas horas, a vacina sai várias vezes por dia)</span>' : ' <span class="nd">(veja a idade abaixo)</span>');
    return '<span class="ruim">Abaixo da versão mensal atual</span> <span class="nd">(o relatório dá 3 dias de carência depois da liberação)</span>';
  }

  function calcular() {
    var a = classificar(el.saida.value);
    var limite = Math.max(1, parseInt(el.limite.value, 10) || 3);
    var diasIdade = a.data ? Math.max(0, Math.floor((Date.now() - a.data.getTime()) / 86400000)) : null;
    var linhas = [
      ['Security intelligence (vacina)', a.intelligence, el.rIntel.value.trim(), 'intelligence'],
      ['Engine', a.engine, el.rEngine.value.trim(), 'engine'],
      ['Platform', a.platform, el.rPlat.value.trim(), 'platform']
    ];
    var html = '<div class="dv-label">Resultado</div><table><thead><tr><th>Peça</th><th>Na máquina</th><th>Referência</th><th>Situação</th></tr></thead><tbody>';
    linhas.forEach(function (l) {
      html += '<tr><td>' + l[0] + '</td><td>' + (l[1] || '-') + '</td><td>' + (l[2] || '-') + '</td><td>' + situacaoVersao(l[3], l[1], l[2], diasIdade) + '</td></tr>';
    });
    html += '</tbody></table>';

    if (a.data) {
      var dias = diasIdade;
      var ms = dias > 7 ? '<b class="ruim">Desatualizada</b>' : '<b class="ok">Em dia</b>';
      var emp = dias > limite ? '<b class="ruim">Desatualizada</b>' : '<b class="ok">Em dia</b>';
      html += '<div class="dv-label" style="margin-top:12px">Vacina atualizada nessa máquina em ' + dataBR(a.data) + ': há ' + dias + (dias === 1 ? ' dia' : ' dias') + '</div>' +
        '<div class="dv-reguas">' +
          '<div class="dv-regua">Régua do relatório da Microsoft (7 dias)' + ms + '</div>' +
          '<div class="dv-regua">Régua da sua empresa (' + limite + (limite === 1 ? ' dia' : ' dias') + ')' + emp + '</div>' +
        '</div>' +
        '<div class="dv-sub" style="margin-top:8px">A idade aqui sai da data em que a máquina atualizou. O relatório da Microsoft usa a data em que a versão foi publicada, então os dois podem diferir em algumas horas.</div>';
      if (dias <= 7 && dias > limite) {
        html += '<div class="dv-sub"><span class="atencao">Pegadinha:</span> o painel da Microsoft mostra essa máquina como em dia, mas pela régua da sua empresa ela já tá atrasada.</div>';
      }
    } else if (el.saida.value.trim()) {
      html += '<div class="dv-sub" style="margin-top:12px">Não achei a data da vacina. Inclua a linha AntivirusSignatureLastUpdated pra ver a idade.</div>';
    }
    el.res.innerHTML = el.saida.value.trim() ? html : '<div class="dv-sub">Cole uma saída ou clique num exemplo.</div>';
  }

  function saida(intel, data, engine, plat) {
    return 'AntivirusSignatureVersion     : ' + intel + '\n' +
      'AntivirusSignatureLastUpdated : ' + data + '\n' +
      'AMEngineVersion               : ' + engine + '\n' +
      'AMProductVersion              : ' + plat;
  }

  var exemplos = {
    emdia: function () { el.limite.value = 3; return saida(el.rIntel.value || '1.463.593.0', dataUS(new Date()), el.rEngine.value || '1.1.26100.4', el.rPlat.value || '4.18.26100.4'); },
    velha: function () { el.limite.value = 3; return saida('1.403.7.0', '12/5/2023 7:12:00 PM', '1.1.23110.2', '4.18.23110.3'); },
    pegadinha: function () { el.limite.value = 3; return saida(el.rIntel.value || '1.463.593.0', dataUS(diasAtras(5)), el.rEngine.value || '1.1.26100.4', el.rPlat.value || '4.18.26100.4'); }
  };

  raiz.addEventListener('click', function (ev) {
    var b = ev.target.closest('button[data-ex]');
    if (!b) return;
    el.formato.value = 'auto';
    el.saida.value = exemplos[b.dataset.ex]();
    calcular();
  });
  [el.saida, el.formato, el.limite, el.rIntel, el.rEngine, el.rPlat].forEach(function (c) {
    c.addEventListener('input', calcular);
    c.addEventListener('change', calcular);
  });
  calcular();
})();
