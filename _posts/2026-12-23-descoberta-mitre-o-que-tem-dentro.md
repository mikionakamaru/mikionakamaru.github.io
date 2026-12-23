---
title: "Descoberta no MITRE ATT&CK: quando comandos comuns começam a contar uma história"
description: "Por que aumentar a cobertura não significa detectar melhor, e como transformar comandos inofensivos em sinais úteis pro SOC."
date: 2026-12-23 08:00:00 -0300
categories: [Na prática, Threat Hunting]
tags: [mitre att&ck, sentinel, kql, defender for endpoint, detection engineering, threat hunting]
media_subpath: /assets/img/posts/descoberta-mitre-o-que-tem-dentro
image:
  path: capa.webp
  alt: "Ilustração de um pequeno invasor mascarado perdido num labirinto de escritórios, com um mapa cheio de interrogações, enquanto três trilhas diferentes se encontram nele e uma analista observa de uma torre iluminada (imagem ilustrativa gerada por IA)"
---

Volta e meia alguém me pede pra subir a cobertura MITRE na parte de Descoberta. Até aí tudo bem, qualquer IA faz isso. Você pede uma regra por técnica, ela entrega, o gráfico fica verde e todo mundo vai almoçar. Aí o primeiro admin da tarde digita `whoami` e o SOC ganha um incidente.

## O cenário

O pedido costuma vir com um percentual: "Descoberta está baixa, precisa subir". É justo querer medir. Só que o percentual conta técnica com regra. Ele não conta se a regra funciona, se alguém olha o alerta ou se a fila aguenta.

> **Se você só tem 30 segundos.** Dá pra ter um gráfico MITRE bonito e não perceber um invasor fazendo perguntas na rede. Antes de cobrar percentual, cobre três respostas: o log chega? A regra foi testada? Alguém investiga quando ela dispara?
{: .prompt-tip }

Este post mostra um método de investigação e teste, com consultas pra você adaptar. Não é uma regra homologada pra copiar e ligar em produção.

Pra quem está começando, o vocabulário cabe em poucas linhas:

- **MITRE ATT&CK:** catálogo público de como os invasores agem. *Tática* é o objetivo, *técnica* é o jeito de chegar nele.
- **SIEM:** onde os logs se juntam e viram alerta, como o Microsoft Sentinel.
- **SOC e N1:** o time que atende os alertas e quem olha primeiro.

## Como o ataque acontece

O invasor já entrou. Ele tem uma conta, uma máquina e nenhuma ideia de onde está. Então começa a fazer perguntas: quem sou eu, quem existe aqui, onde ficam os servidores? O MITRE chama essa fase de **Descoberta**.

O caso abaixo é inventado, mas a sequência aparece em relatórios de incidente de verdade, que mostro mais adiante.

![Caminho do ataque: phishing chega à estação EST-014 às 09:12, sete comandos de descoberta consultam o domínio entre 09:31 e 09:38, a regra alerta às 09:45, há tentativa de acesso ao servidor de arquivos às 09:52 e a estação é isolada às 10:05 (caso fictício)](cadeia.webp){: w="760" }
_Caso fictício. Nomes, horários e números foram inventados pra este post._

Olha a fase 3 de perto:

| Hora | Comando | O que ele quer saber | Técnica |
|---|---|---|---|
| 09:31 | `whoami /all` | Quem sou eu e que privilégio tenho? | T1033 |
| 09:32 | `ipconfig /all` | Em que rede e em que domínio caí? | T1016 |
| 09:33 | `net user /domain` | Que contas existem? | T1087 |
| 09:34 | `net group "Domain Admins" /domain` | Quem manda aqui? | T1069 |
| 09:35 | `nltest /dclist:empresa.local` | Onde estão os controladores de domínio? | T1018 |
| 09:36 | `nltest /domain_trusts` | Dá pra pular pra outro domínio? | T1482 |
| 09:38 | `net view \\SRV-ARQ01` | O que esse servidor compartilha? | T1135 |

Sete comandos, sete técnicas, sete minutos. Às 09:52 ele já sabe pra onde ir e tenta o servidor de arquivos.

É por isso que essa tática importa. **Descoberta é quando o invasor ainda está montando o mapa.** Ela pode aparecer em qualquer ponto do ataque e se repetir a cada máquina nova. Pegar cedo é melhor do que correr atrás de alguém que já sabe o caminho.

E repara numa coisa: cada comando daquela tabela, sozinho, pode ser só o suporte trabalhando.

## A virada: olhar o ritmo

![Linha do tempo com os comandos de um admin espalhados em oito horas e os de um invasor concentrados em sete minutos](ritmo.svg){: width="900" height="380" }
_Diagrama de referência._

O admin faz uma pergunta porque precisa de uma resposta. O invasor faz todas, em sequência, porque não sabe nada. A regra que funciona não procura um comando. Ela conta **quantas técnicas diferentes** a mesma conta usou, na mesma máquina, em pouco tempo.

Mexe aí embaixo pra sentir. É um simulador pra ensinar a ideia: os alertas dele são simulados, não vêm de uma regra rodando em ambiente nenhum.

{% include rajada-sim.html %}
_Comece pelo "Invasor com pressa", passe pelo "Agente de IA" e termine no "Caso real de 2026". Nesse último, troque o limite de 5 pra 4. Só comando que vira técnica conta pra pausa: um `ipconfig /flushdns` no meio não segura a sessão aberta._

## O que mais tem dentro de Descoberta

Aqueles sete comandos são só uma parte. A tática ([TA0007](https://attack.mitre.org/tactics/TA0007/)) tem 34 técnicas no ATT&CK v20, e eu gosto de agrupar pela pergunta (o agrupamento é meu, não do MITRE):

| Pergunta do invasor | Técnicas | Exemplo |
|---|---|---|
| Quem sou eu e quem existe aqui? | 4 | T1033, T1087, T1069, T1201 |
| O que tem nesta máquina? | 15 | T1082, T1057, T1007, T1518, T1673 |
| O que tem em volta? | 8 | T1016, T1018, T1046, T1135, T1482 |
| O que tem na nuvem e nos containers? | 5 | T1526, T1580, T1538, T1619, T1613 |
| Estou sendo analisado? | 2 | T1497 (sandbox), T1622 (depurador) |

Repara que boa parte se responde com comando que já vem no Windows. Não tem malware pra bloquear. O próprio MITRE diz, em técnicas como a [T1033](https://attack.mitre.org/techniques/T1033/), que não dá pra evitar isso facilmente com controle preventivo, porque é abuso de recurso do sistema. **Sobra detectar.**

## Isso acontece de verdade?

Acontece, e com esses mesmos comandos. Três relatórios publicados em 2026:

| Caso | Comandos de descoberta no relatório | Técnicas compatíveis com os comandos | Como terminou |
|---|---|---|---|
| [Falso CAPTCHA, setembro de 2026](https://www.huntress.com/blog/terminalfix-lure-hands-on-keyboard-intrusion) (Huntress) | `net user`, `nltest /dclist`, `nltest /domain_trusts` e `net group`, tudo em **um segundo** | 4 | credenciais roubadas em menos de duas horas e acesso a um servidor da rede; contido só depois disso |
| [Ransomware The Gentlemen, abril de 2026](https://thedfirreport.com/2026/05/11/flash-alert-etherrat-and-tuktuk-c2-end-in-the-gentleman-ransomware/) (The DFIR Report) | `whoami /all`, `net group`, `nltest /domain_trusts`, `nltest /dclist` | 4 | ransomware distribuído pelo domínio inteiro via GPO |
| [Ransomware Akira, julho de 2025](https://thedfirreport.com/2026/06/29/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira-3/) (The DFIR Report, publicado em junho de 2026) | `systeminfo`, `whoami /groups`, `quser`, `nltest /dclist`, `nltest /domain_trusts`, `net group` | 5 | ransomware cerca de 44 horas depois da entrada |

No caso do Akira, a descoberta começou umas cinco horas depois da entrada, e o ransomware veio perto de 39 horas depois disso.

A regra teria evitado esses ataques? **Não dá pra afirmar.** A coluna de técnicas é a minha leitura dos comandos publicados (no Akira, `whoami` e `quser` contam como uma só). Eu não rodei a consulta nesses ambientes, e os relatórios não trazem o horário de cada comando, a não ser a rajada de um segundo. Ter tempo também não garante nada: alguém precisa ver o alerta, entender e agir.

O que dá pra dizer é que os comandos estavam lá, antes do estrago.

## Por que é difícil logo no começo do SIEM

**Falta a fonte.** Sem log de criação de processo com a linha de comando, boa parte dessas perguntas é invisível. Na nuvem é pior: o log de atividades do Azure normalmente não captura operação de leitura ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log)). E listar recurso é leitura.

**Falta a linha de base.** `net user` é estranho no notebook do financeiro e rotina no servidor de backup. SIEM recém-ligado não sabe a diferença. Você também não, ainda.

**O sinal é fraco.** Um `whoami` sozinho não quer dizer nada. Se virar alerta, o N1 fecha os cem primeiros e para de ler o resto.

> Regra que ninguém lê conta como cobertura no gráfico e como zero no dia do ataque.
{: .prompt-danger }

## Como fazer

As consultas rodam no Advanced Hunting do Defender XDR, em cima da `DeviceProcessEvents`. No Sentinel, primeiro confira se a tabela chega no seu workspace e quais colunas ela tem. Se chegar, o horário fica em `TimeGenerated`, no lugar de `Timestamp`.

### 1. Descubra o que é normal

Antes de qualquer regra, veja quem já usa esses comandos e a partir de qual processo.

```kql
let Ferramentas = dynamic(["whoami.exe", "quser.exe", "net.exe", "net1.exe", "nltest.exe", "ipconfig.exe", "netstat.exe", "systeminfo.exe", "tasklist.exe"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ (Ferramentas)
| extend TipoConta = iff(AccountSid in ("S-1-5-18", "S-1-5-19", "S-1-5-20"), "Conta interna do Windows", "Usuário ou serviço")
| summarize Eventos = count(), Maquinas = dcount(DeviceId), Contas = dcount(AccountSid),
    Dias = dcount(bin(Timestamp, 1d)), Exemplo = take_any(ProcessCommandLine)
    by Comando = tolower(FileName), Pai = tolower(InitiatingProcessFileName), TipoConta
| order by Eventos desc
```

A consulta separa as contas internas do Windows pelo SID, e não pelo nome. No Windows em inglês a conta é `system`, em português é `sistema`. Filtro só pelo nome em inglês não funciona num parque misto.

Leia a coluna `Pai` com calma. Backup, inventário, agente de monitoramento e instalador costumam aparecer ali com volume alto e presença em quase todos os dias.

### 2. Traduza comando em técnica

```kql
let Ferramentas = dynamic(["whoami.exe", "quser.exe", "net.exe", "net1.exe", "nltest.exe", "ipconfig.exe", "netstat.exe", "systeminfo.exe", "tasklist.exe"]);
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ (Ferramentas)
| extend Cmd = tolower(ProcessCommandLine)
| extend NetSub = iff(FileName in~ ("net.exe", "net1.exe"), extract(@"\bnet1?(?:\.exe)?""?\s+([a-z]+)", 1, Cmd), "")
| extend Muda = Cmd matches regex @"\s/(add|del|delete)\b"
    or (NetSub in ("user", "accounts") and Cmd matches regex @"\s/[a-z]+:")
    or (NetSub == "user" and Cmd matches regex @"\suser\s+(?:""[^""]+""|[^\s""/][^\s""]*)\s+[^/\s]")
| extend Tecnica = case(
    Muda, "",
    FileName in~ ("whoami.exe", "quser.exe"), "T1033",
    NetSub == "user", "T1087",
    NetSub in ("group", "localgroup"), "T1069",
    NetSub == "accounts", "T1201",
    NetSub == "view" and Cmd contains @"\\", "T1135",
    NetSub == "view", "T1018",
    NetSub == "share" and Cmd !contains "=", "T1135",
    FileName =~ "nltest.exe" and Cmd contains "/dclist", "T1018",
    FileName =~ "nltest.exe" and Cmd contains "trusts", "T1482",
    FileName =~ "ipconfig.exe" and not(Cmd matches regex @"/(flushdns|renew|release|registerdns)"), "T1016",
    FileName =~ "netstat.exe", "T1049",
    FileName =~ "systeminfo.exe", "T1082",
    FileName =~ "tasklist.exe" and Cmd contains "/svc", "T1007",
    FileName =~ "tasklist.exe", "T1057",
    "")
| where isnotempty(Tecnica)
| summarize Eventos = count(), Maquinas = dcount(DeviceId), Contas = dcount(AccountSid), Exemplos = make_set(Cmd, 5) by Tecnica
| order by Eventos desc
```

Dois cuidados que estão aí dentro:

- **`net localgroup administradores maria /add` não é descoberta.** É mudança, e das graves. Por isso o `Muda` tira esses comandos da conta. Eles merecem uma regra só deles. Vale também pra `net user maria NovaSenha123`, que parece consulta e troca a senha.
- **O filtro olha o executável, não o texto.** Procurar "whoami" em qualquer linha de comando pega script, comentário e até alguém imprimindo a palavra na tela.

> Conte técnicas, não eventos. O `net.exe` costuma chamar o `net1.exe`, então um comando só pode virar dois eventos.
{: .prompt-info }

### 3. Teste sem esperar um atacante

Essa é a parte que mais me ajudou. Em vez de publicar e torcer, monte uma tabela com casos que devem contar e casos que não devem, e passe pela mesma lógica.

```kql
let Casos = datatable(FileName:string, ProcessCommandLine:string, Esperado:string) [
    "whoami.exe", "whoami /all", "T1033",
    "net.exe", "net user /domain", "T1087",
    "net1.exe", @"C:\Windows\system32\net1 group ""Domain Admins"" /domain", "T1069",
    "net.exe", "net localgroup administradores maria /add", "",
    "net.exe", "net user maria NovaSenha123", "",
    "net.exe", "net user maria /active:no", "",
    "net.exe", "net accounts /minpwlen:8", "",
    "net.exe", "net accounts", "T1201",
    "net.exe", "net user maria /domain", "T1087",
    "net.exe", @"net user ""maria silva""", "T1087",
    "net.exe", @"net share dados=D:\dados", "",
    "net.exe", @"net view \\SRV-ARQ01", "T1135",
    "nltest.exe", "nltest /dclist:empresa.local", "T1018",
    "ipconfig.exe", "ipconfig /all", "T1016",
    "ipconfig.exe", "ipconfig /flushdns", "",
    "powershell.exe", "powershell -Command \"Write-Output 'whoami'\"", ""
];
Casos
| extend Cmd = tolower(ProcessCommandLine)
| extend NetSub = iff(FileName in~ ("net.exe", "net1.exe"), extract(@"\bnet1?(?:\.exe)?""?\s+([a-z]+)", 1, Cmd), "")
| extend Muda = Cmd matches regex @"\s/(add|del|delete)\b"
    or (NetSub in ("user", "accounts") and Cmd matches regex @"\s/[a-z]+:")
    or (NetSub == "user" and Cmd matches regex @"\suser\s+(?:""[^""]+""|[^\s""/][^\s""]*)\s+[^/\s]")
| extend Tecnica = case(
    Muda, "",
    FileName in~ ("whoami.exe", "quser.exe"), "T1033",
    NetSub == "user", "T1087",
    NetSub in ("group", "localgroup"), "T1069",
    NetSub == "accounts", "T1201",
    NetSub == "view" and Cmd contains @"\\", "T1135",
    NetSub == "view", "T1018",
    NetSub == "share" and Cmd !contains "=", "T1135",
    FileName =~ "nltest.exe" and Cmd contains "/dclist", "T1018",
    FileName =~ "nltest.exe" and Cmd contains "trusts", "T1482",
    FileName =~ "ipconfig.exe" and not(Cmd matches regex @"/(flushdns|renew|release|registerdns)"), "T1016",
    FileName =~ "netstat.exe", "T1049",
    FileName =~ "systeminfo.exe", "T1082",
    FileName =~ "tasklist.exe" and Cmd contains "/svc", "T1007",
    FileName =~ "tasklist.exe", "T1057",
    "")
| extend Resultado = iff(Tecnica == Esperado, "OK", "ERRO")
| project Resultado, Esperado, Tecnica, ProcessCommandLine
```

Quase metade da tabela é de casos que **não** devem contar, e é ali que os erros aparecem. A primeira versão desta consulta deixava passar a troca de senha com `net user`. Foi uma revisão que pegou.

Tudo `OK`? Agora tente quebrar. Pedi pra uma segunda IA fazer o papel de chata e procurar furo na lógica da primeira. Ela achou texto impresso com `Write-Output` contando como comando executado. **Escrever a regra foi rápido. O trabalho mesmo foi provar que ela não mentia.**

> Todo falso positivo que você corrigir vira mais uma linha nessa tabela. Na próxima mudança, você descobre em segundos se quebrou algo antigo.
{: .prompt-tip }

### 4. Junte tudo numa rajada

```kql
let Ferramentas = dynamic(["whoami.exe", "quser.exe", "net.exe", "net1.exe", "nltest.exe", "ipconfig.exe", "netstat.exe", "systeminfo.exe", "tasklist.exe"]);
let Minimo = 5;
let Pausa = 15m;
let DuracaoMaxima = 4h;
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ (Ferramentas)
| where isnotempty(AccountSid)
| extend Cmd = tolower(ProcessCommandLine)
| extend NetSub = iff(FileName in~ ("net.exe", "net1.exe"), extract(@"\bnet1?(?:\.exe)?""?\s+([a-z]+)", 1, Cmd), "")
| extend Muda = Cmd matches regex @"\s/(add|del|delete)\b"
    or (NetSub in ("user", "accounts") and Cmd matches regex @"\s/[a-z]+:")
    or (NetSub == "user" and Cmd matches regex @"\suser\s+(?:""[^""]+""|[^\s""/][^\s""]*)\s+[^/\s]")
| extend Tecnica = case(
    Muda, "",
    FileName in~ ("whoami.exe", "quser.exe"), "T1033",
    NetSub == "user", "T1087",
    NetSub in ("group", "localgroup"), "T1069",
    NetSub == "accounts", "T1201",
    NetSub == "view" and Cmd contains @"\\", "T1135",
    NetSub == "view", "T1018",
    NetSub == "share" and Cmd !contains "=", "T1135",
    FileName =~ "nltest.exe" and Cmd contains "/dclist", "T1018",
    FileName =~ "nltest.exe" and Cmd contains "trusts", "T1482",
    FileName =~ "ipconfig.exe" and not(Cmd matches regex @"/(flushdns|renew|release|registerdns)"), "T1016",
    FileName =~ "netstat.exe", "T1049",
    FileName =~ "systeminfo.exe", "T1082",
    FileName =~ "tasklist.exe" and Cmd contains "/svc", "T1007",
    FileName =~ "tasklist.exe", "T1057",
    "")
| where isnotempty(Tecnica)
| sort by DeviceId asc, AccountSid asc, Timestamp asc
| extend InicioSessao = row_window_session(Timestamp, DuracaoMaxima, Pausa, DeviceId != prev(DeviceId) or AccountSid != prev(AccountSid))
| summarize Tecnicas = make_set(Tecnica), Quantidade = dcount(Tecnica), Fim = max(Timestamp),
    Pais = make_set(InitiatingProcessFileName, 10), Comandos = make_list(ProcessCommandLine, 20)
    by DeviceId, DeviceName, AccountName, AccountSid, InicioSessao
| where Quantidade >= Minimo
| order by InicioSessao desc
```

O `row_window_session()` abre uma sessão nova quando a pausa entre dois comandos chega no limite ([Microsoft Learn](https://learn.microsoft.com/en-us/kusto/query/row-window-session-function)). Prefiro isso a cortar o tempo com `bin()`. Com blocos fixos de uma hora, uma rajada que começa 10:56 e acaba 11:03 é partida em duas, e nenhuma das metades chega no limite.

Cinco técnicas e quinze minutos são **valores de partida**, e os casos reais lá de cima mostram por que você precisa calibrar. Com limite 5, a rajada de um segundo do falso CAPTCHA não alertaria sozinha, porque tem quatro técnicas. Com limite 4, ela passa do corte. A do The Gentlemen também tem quatro, e entraria se os comandos rodaram na mesma sessão.

Então por que não começar com 3? Porque aí entra muito mais admin e muito mais agente de IA. Rode com 3, 4, 5 e 6, veja quantas sessões aparecem em cada um e escolha o menor número que o seu time consegue investigar.

> Isto é uma consulta de hunting, não uma regra pronta. Pra agendar no Sentinel, trate o atraso de ingestão ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)) e evite que a mesma sessão alerte de novo a cada execução.
{: .prompt-warning }

## O alerta chegou. E agora?

Roteiro curto pra quem está no N1:

1. **Quem?** A conta é de usuário, de admin ou de serviço? Ela costuma usar esses comandos?
2. **Onde?** É estação, servidor ou controlador de domínio?
3. **Quem abriu?** Veja o processo pai. `explorer.exe` seguido de `cmd.exe` pode ser alguém digitando. Um executável desconhecido em `ProgramData` é outra conversa.
4. **Tem motivo?** Procure chamado, mudança ou manutenção no horário. Se perguntar pra pessoa, use telefone ou outro canal, porque a conta dela pode estar na mão do invasor.
5. **O que veio antes e depois?** Anexo aberto, ferramenta remota nova, login em outra máquina, arquivo compactado.
6. **Escalo?** Sem explicação confirmada, sim. Se achou sinal suspeito no passo 3 ou no 5, escale na hora e peça o isolamento conforme o procedimento do seu time.

Escreva no chamado o que você confirmou e o que só supôs. O N2 agradece.

## Falsos positivos comuns

- **Agente de IA de programação.** Ele também chega sem saber onde está e faz as mesmas perguntas, no mesmo ritmo. Já escrevi sobre [como tratar agente de IA sem cegar o SOC](/posts/agente-de-ia-e-a-regra-de-powershell-codificado/), e a receita vale aqui.
- **Backup e inventário**, que rodam `ipconfig` e `tasklist` em horário fixo.
- **O próprio EDR**, coletando dados numa investigação automática. Tem [um caso inteiro sobre isso](/posts/quando-o-alerta-vem-do-proprio-edr/).
- **Admin resolvendo problema**, principalmente logo depois de entrar num servidor.

Quando criar exceção, amarre processo pai, conta e comando exato. Exceção por um pedaço de texto na linha de comando é um convite: o invasor só precisa escrever aquele texto.

## A pergunta que muda tudo

Troque "quantas técnicas estão cobertas?" por **"se alguém rodar esses sete comandos hoje, numa estação qualquer, quem fica sabendo e em quanto tempo?"**.

Dá pra responder ainda hoje. Combine com o time, escolha uma máquina de teste e rode.

## O que essa consulta não vê

- **Invasor paciente.** Um comando a cada meia hora passa. O simulador mostra.
- **PowerShell por dentro.** `Get-ADUser` ou `Get-LocalGroup` numa sessão já aberta não cria processo novo.
- **Consulta LDAP direta**, como a do BloodHound. Isso se procura na telemetria de identidade.
- **Varredura de rede.** É outra tabela e outra lógica, que mostrei em [Quem varreu quem](/posts/quem-varreu-quem-hunting-no-sentinel/).
- **Nuvem e containers.** O endpoint pode mostrar que alguém rodou `az` ou `kubectl`. Pra saber se a operação funcionou, precisa do log da API.

Escreva essa lista junto com o percentual. Quem lê o gráfico precisa saber o que ele não cobre.

## Antes de dizer que Descoberta está coberta

- [ ] A linha de comando chega no SIEM, de estação e de servidor.
- [ ] Sei quais processos rodam esses comandos todo dia.
- [ ] A tabela de casos de teste passa inteira, com os casos que não devem contar.
- [ ] Rodei em 30 dias de histórico e sei explicar cada sessão que apareceu.
- [ ] O N1 tem um roteiro pra esse alerta.
- [ ] Rodei os sete comandos numa máquina de teste e o alerta chegou.
- [ ] Cada exceção tem dono, motivo e mais de um critério.
- [ ] O que ficou de fora está escrito.

## O que eu levo disso

A IA escreve a regra em minutos. O que ela não tem é a rotina do ambiente: qual processo é o backup, qual admin trabalha de madrugada, qual dev deixa um agente rodando. Isso se aprende olhando dado.

E prefiro uma regra que junta sete técnicas e alguém investiga a sete regras que ninguém abre.

## Referências

- [MITRE ATT&CK, tática Discovery (TA0007)](https://attack.mitre.org/tactics/TA0007/)
- [MITRE ATT&CK T1033, System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/)
- [A TerminalFix Lure to Hands-on-Keyboard Intrusion (Huntress, dezembro de 2026)](https://www.huntress.com/blog/terminalfix-lure-hands-on-keyboard-intrusion)
- [EtherRat and TukTuk C2 End in The Gentleman Ransomware (The DFIR Report, maio de 2026)](https://thedfirreport.com/2026/05/11/flash-alert-etherrat-and-tuktuk-c2-end-in-the-gentleman-ransomware/)
- [Bumblebee and AdaptixC2 Deliver Akira (The DFIR Report, junho de 2026)](https://thedfirreport.com/2026/06/29/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira-3/)
- [Tabela DeviceProcessEvents (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [row_window_session() (Microsoft Learn)](https://learn.microsoft.com/en-us/kusto/query/row-window-session-function)
- [Atraso de ingestão em regras agendadas (Microsoft Learn)](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
- [Log de atividades do Azure Monitor (Microsoft Learn)](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log)
