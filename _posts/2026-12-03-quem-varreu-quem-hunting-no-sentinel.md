---
title: "Quem varreu quem: de um alerta de port scan ao primeiro hunt no Sentinel"
description: "Um alerta de varredura interna, a leitura que leva pro lado errado e o passo a passo pra transformar a dúvida num hunt registrado no Microsoft Sentinel."
date: 2026-12-03 10:00:00 -0300
categories: [Na prática, Threat Hunting]
tags: [threat hunting, sentinel, kql, defender for endpoint, defender xdr, detection engineering]
media_subpath: /assets/img/posts/quem-varreu-quem-hunting-no-sentinel
image:
  path: capa.webp
  alt: "Dois monitores numa mesa escura: feixes vermelhos saem do primeiro e acendem um alerta no segundo, enquanto uma lupa revela um escudo verde-água dentro do primeiro (imagem ilustrativa gerada por IA)"
---

Chega o alerta: varredura vertical de portas, rede interna, dezenas de portas em poucos minutos. Alguém escreve "possível host comprometido mapeando a superfície de ataque interna" e já pede contenção. É uma frase bonita. O problema é que ninguém perguntou de que lado da conexão aquele host estava.

## O cenário

Uma regra agendada no SIEM conta, por máquina, quantas portas diferentes foram tocadas em uma janela curta. Passou do limite, vira incidente. O nome da regra fala em varredura "a partir" de um IP interno, e a leitura natural é que o host do alerta é quem varreu.

Nesse tipo de caso costumam aparecer três argumentos pra suspeita, e os três merecem desconfiança:

- "A atividade é só contra IPs internos." Se a regra filtra só IP privado, todo alerta dela vai ser assim. **Isso não é evidência, é o filtro da regra.**
- "Não achamos processo associado às conexões." Pode ser evasão. Ou pode ser que o host era o alvo, e alvo não tem processo pra mostrar.
- "As portas são de serviço: SMB, RDP, WinRM, SQL." Verdade. Só falta saber quem estava escutando e quem estava batendo.

Este post é sobre responder isso com KQL e, no caminho, registrar a investigação como hunt no Microsoft Sentinel. Se você nunca abriu a aba Hunts, dá pra começar por aqui.

## O ambiente típico

- Estações e servidores com Microsoft Defender for Endpoint, mandando `DeviceNetworkEvents` pro Sentinel.
- Uma regra agendada que agrupa conexões por `DeviceName` e conta portas locais distintas.
- Uma lista de exceções que cresceu com o tempo (scanner de vulnerabilidade, monitoramento, backup) e algum filtro tentando ignorar o próprio Defender.

![Onde a regra olha e onde a exceção olha](direcao.svg){: width="900" height="400" }

## Como fazer

### 1. Descubra de que lado o host estava

Em `DeviceNetworkEvents`, `LocalPort` é a porta da máquina que gerou o evento. Se o alerta lista 445, 3389, 5985 e 1433 como portas *locais*, aquelas portas estavam abertas no host do alerta e alguém conectou nelas. A porta remota, do outro lado, costuma ser efêmera (acima de 49152).

```kql
let Alvo = "EST-0001";
let Inicio = datetime(2026-01-10 16:00);
let Fim = datetime(2026-01-10 18:00);
DeviceNetworkEvents
| where TimeGenerated between (Inicio .. Fim)
| where DeviceName startswith Alvo
| where ActionType in ("ConnectionSuccess", "ConnectionFailed", "ConnectionAttempt", "ConnectionFound", "ConnectionRequest")
| where ipv4_is_private(RemoteIP) and LocalPort between (1 .. 49151)
| summarize Conexoes = count(), PortasLocais = dcount(LocalPort), PortaRemotaMin = min(RemotePort), PortaRemotaMax = max(RemotePort),
    Processos = make_set(InitiatingProcessFileName, 5), Inicio = min(TimeGenerated), Fim = max(TimeGenerated)
  by DeviceName, LocalIP, RemoteIP, bin(TimeGenerated, 10m)
| where PortasLocais > 15
```

Exemplo de resultado (inventado, pra mostrar o desenho):

| DeviceName | LocalIP | RemoteIP | PortasLocais | PortaRemota | Processos |
|---|---|---|---|---|---|
| EST-0001 | 192.0.2.20 | 192.0.2.10 | 69 | 65192 a 65275 | `""` |

Muitas portas locais, porta remota efêmera, processo vazio. O `192.0.2.10` é quem bateu. **O host do alerta é a vítima da varredura, não o autor.**

> Antes de qualquer hipótese de comprometimento, confirme a direção. Uma regra que agrupa por `DeviceName` e conta `LocalPort` alerta no alvo.
{: .prompt-tip }

### 2. Vá pra origem, que é onde mora o processo

Agora a pergunta é o que rodou na máquina que varreu. Ali tem processo, linha de comando e conta.

```kql
let Origem = "192.0.2.10";
let Inicio = datetime(2026-01-10 16:00);
let Fim = datetime(2026-01-10 18:00);
DeviceNetworkEvents
| where TimeGenerated between (Inicio .. Fim)
| where LocalIP == Origem
| where ipv4_is_private(RemoteIP) and RemoteIP != LocalIP and RemotePort between (1 .. 49151)
| where isnotempty(InitiatingProcessFileName)
| summarize Conexoes = count(), Alvos = dcount(RemoteIP), PortasDestino = dcount(RemotePort),
    ExemploAlvos = make_set(RemoteIP, 10), Comando = take_any(InitiatingProcessCommandLine)
  by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessAccountName
| where PortasDestino > 15
```

O `isnotempty` não é enfeite. Sem ele, a própria origem aparece com "processo vazio" por causa das conexões que ela recebe, e você volta pro mesmo engano do passo 1.

### 3. Leia o parâmetro antes de concluir

No caso que inspirou este post, a origem mostrava isto:

```text
powershell.exe -ExecutionPolicy Bypass -NoProfile -NonInteractive
  -File "C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\Downloads\PSScript_{GUID}.ps1"
  -ParamsAsBase64 ew0KICAg...
```

Conta `LOCAL SERVICE` (no inventário aparece como "serviço local", "local service" ou "servicio local", conforme o idioma do Windows). Parece ataque de manual. É o Defender.

A descoberta de dispositivos do Defender for Endpoint tem um modo padrão que sonda a rede ativamente. É o modo default e ele faz varredura ativa dos dispositivos não gerenciados pra enriquecer o inventário, e a documentação diz que ele usa vários scripts PowerShell, assinados pela Microsoft, que rodam a partir de `C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\Downloads\`. Eu já contei aqui no blog [outro caso em que esses scripts dispararam uma regra de linha de comando](/posts/quando-o-alerta-vem-do-proprio-edr/).

O que fecha a prova é decodificar o parâmetro e achar o alvo listado lá dentro:

```kql
DeviceNetworkEvents
| where TimeGenerated > ago(1d)
| where InitiatingProcessFileName =~ "powershell.exe"
| where InitiatingProcessCommandLine has @"Windows Defender Advanced Threat Protection\Downloads\PSScript_"
| extend Parametros = base64_decode_tostring(extract(@"-ParamsAsBase64\s+(\S+)", 1, InitiatingProcessCommandLine))
| where Parametros has "ScannerArgs"
| extend Alvos = extract(@"IpsToScan\\?""\s*:\s*\\?""([^\\""]+)", 1, Parametros)
| project TimeGenerated, DeviceName, LocalIP, RemoteIP, RemotePort, InitiatingProcessAccountName, Alvos
| take 50
```

Dentro do `ScannerArgs` vêm `IpsToScan` e `TargetMacs`: a lista de IPs e MACs que aquela execução foi mandada sondar. Se o host do alerta está ali, acabou a dúvida.

> A Microsoft diz que só dispositivos não gerenciados são sondados. Na prática, uma máquina que acabou de entrar na rede pode ser vista como desconhecida nos primeiros minutos. Foi o que aconteceu: os dois hosts do alerta foram sondados minutos depois de aparecerem no inventário.
{: .prompt-info }

### 4. Transforme a dúvida num hunt

Até aqui você respondeu um incidente. A pergunta seguinte é a que vale hunt: **e se tiver mais alguma coisa varrendo a rede por baixo desse ruído?**

![Ciclo de um hunt no Sentinel](ciclo-hunt.svg){: width="900" height="300" }

#### 4.1 Escreva a hipótese numa frase testável

Hipótese ruim: "verificar varreduras na rede". Hipótese boa: "existe estação com agente varrendo portas de vizinhos com processo que não é legítimo". Junto, a tática e a técnica: Discovery, [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/).

Repare no pedaço "que não é legítimo". **A hipótese é sobre a parte suspeita, não sobre o fenômeno.** A varredura existe, isso ninguém discute. O que você quer saber é se tem algo ruim nela.

#### 4.2 Crie o hunt

No Sentinel: **Hunting** > aba **Hunts (Preview)** > **New hunt**. Preencha nome, coloque a hipótese na descrição e deixe a Hypothesis em *Unknown*. A documentação sugere justamente a descrição como lugar pra escrever a hipótese, e o menu Hypothesis pra marcar o estado dela.


#### 4.3 Rode as consultas de dentro do hunt

Abra o hunt e vá pro Logs a partir dele. Confira o caminho no topo da tela: tem que mostrar algo como **Hunting > Hunt > Logs**. É isso que liga os bookmarks ao hunt.

A consulta do hunt agrupa pelo que explica (processo, conta), não por host. E tem um balde `OUTRO`:

```kql
DeviceNetworkEvents
| where TimeGenerated > ago(7d)
| where InitiatingProcessFileName =~ "powershell.exe"
| where ActionType in ("ConnectionSuccess", "ConnectionFailed", "ConnectionAttempt")
| where ipv4_is_private(RemoteIP) and RemoteIP != LocalIP and RemotePort between (1 .. 49151)
| extend Parametros = base64_decode_tostring(extract(@"-ParamsAsBase64\s+(\S+)", 1, InitiatingProcessCommandLine))
| extend Tipo = iif(InitiatingProcessCommandLine has @"Windows Defender Advanced Threat Protection\Downloads\PSScript_"
    and Parametros has "ScannerArgs", "Descoberta MDE", "OUTRO")
| summarize Portas = dcount(RemotePort) by Tipo, DeviceName, InitiatingProcessAccountName, RemoteIP, bin(TimeGenerated, 10m)
| where Portas > 15
| summarize Janelas = count(), Maquinas = dcount(DeviceName), Alvos = dcount(RemoteIP) by Tipo, InitiatingProcessAccountName
| order by Tipo desc
```

Por que o balde? Porque agrupar só pelo nome do executável esconde o problema. Um `powershell.exe` malicioso cai na mesma linha do `powershell.exe` do Defender. Separando pelo que você já explicou, sobra só o que ainda precisa de explicação.

Exemplo de resultado (inventado):

| Tipo | Conta | Janelas | Máquinas | Alvos |
|---|---|---|---|---|
| Descoberta MDE | serviço local | 680 | 270 | 450 |
| Descoberta MDE | local service | 570 | 100 | 350 |

Nenhuma linha `OUTRO`. É esse o resultado que fecha o hunt.

> Se o balde `OUTRO` vier com uma ou duas máquinas, com script em pasta de usuário, é ali que o hunt começa de verdade. Não feche antes de olhar cada linha dele.
{: .prompt-danger }

#### 4.4 Guarde a evidência em bookmark

Resultado agregado vira bookmark ruim: não tem data, não tem host, não tem IP. Pra evidência, faça uma consulta curta com uma coluna de data, uma de host e uma de IP:

```kql
DeviceNetworkEvents
| where TimeGenerated between (datetime(2026-01-10 16:00) .. datetime(2026-01-10 18:00))
| where InitiatingProcessFileName =~ "powershell.exe"
| where InitiatingProcessCommandLine has @"Windows Defender Advanced Threat Protection\Downloads\PSScript_"
| extend Parametros = base64_decode_tostring(extract(@"-ParamsAsBase64\s+(\S+)", 1, InitiatingProcessCommandLine))
| where Parametros has "ScannerArgs"
| where RemoteIP in ("192.0.2.20", "192.0.2.21")
| summarize Inicio = min(TimeGenerated), Fim = max(TimeGenerated), Conexoes = count(), Portas = dcount(RemotePort),
    Conta = take_any(InitiatingProcessAccountName), Script = take_any(extract(@"(PSScript_\{[^}]+\}\.ps1)", 1, InitiatingProcessCommandLine))
  by Origem = DeviceName, OrigemIP = LocalIP, AlvoIP = RemoteIP
```

Marque as linhas, clique em **Add bookmark** em cima da tabela e preencha:

| Campo | O que colocar |
|---|---|
| Bookmark name | o achado em uma linha, com o identificador do caso |
| Event time mapping | a coluna de data (`Inicio`) |
| Entity mapping | Host: *HostName* + `Origem`; IP: *Address* + `AlvoIP` |
| Tactics and techniques | Discovery, T1046 |
| Tags | o número do caso, `falso-positivo` ou o que couber |
| Notes | o achado em uma ou duas frases |


Três coisas que me pegaram na primeira vez:

- Com várias linhas marcadas, o Sentinel cria **um bookmark por linha** e coloca "(1)" no nome do segundo. Não é duplicata.
- Em consulta agregada, o painel já vem com Host e IP pra mapear. Se não tem coluna pra isso, **apague as entidades vazias pela lixeira** antes de criar.
- Depois de criar, abra o bookmark na aba **Bookmarks** do hunt. Se o Event time mostrar a hora de agora, o mapeamento não pegou. A hora real fica no Raw result, e dá pra corrigir no **Edit**.

> Aba de consulta aberta se perde quando você fecha o navegador. O que não virou bookmark, consulta salva ou comentário, some.
{: .prompt-warning }

#### 4.5 Comente, marque a hipótese e feche

A orientação da Microsoft é registrar se a hipótese se confirmou e deixar as notas detalhadas nos comentários. Um modelo de comentário que funciona:

```text
Hipótese invalidada. Em 7 dias, <N> máquinas varreram vizinhos com mais de 15 portas.
100% das ocorrências são o script de descoberta padrão do Defender for Endpoint
(PSScript_*.ps1 em ...\Advanced Threat Protection\Downloads, conta LOCAL SERVICE,
parâmetro ScannerArgs com IP e MAC do alvo). Nenhum outro processo encontrado.
Ação derivada: ajuste da regra de varredura interna.
```

Depois, os dois menus no topo do hunt:

| Situação | Hypothesis | Status |
|---|---|---|
| Começou a investigar | Unknown | New ou Active |
| A parte suspeita se confirmou | Validated | Active até as ações saírem |
| A parte suspeita não se confirmou | Invalidated | Closed |

O status de encerramento entra depois que as ações do hunt estão completas (regras, incidentes ou indicadores). Se a conclusão gerou um ajuste de regra, pelo menos deixe ele encaminhado antes de fechar.


### 5. Corrija a regra do lado certo

Muita regra desse tipo já tem um filtro pro Defender, algo como `DecodedCommand !contains "ScannerArgs"`. O detalhe é que esse filtro lê a linha de comando, e a linha de comando só existe na origem. O alerta nasce no alvo, onde o processo vem vazio. **A exceção existe, mas nunca é aplicada.**

A correção é cruzar os dois lados: descartar a janela quando a máquina do outro lado rodou o script de descoberta contra aquele IP.

```kql
let DescobertaMDE = DeviceNetworkEvents
| where InitiatingProcessFileName =~ "powershell.exe"
| where InitiatingProcessCommandLine has @"Windows Defender Advanced Threat Protection\Downloads\PSScript_"
| extend Parametros = base64_decode_tostring(extract(@"-ParamsAsBase64\s+(\S+)", 1, InitiatingProcessCommandLine))
| where Parametros has "ScannerArgs" and Parametros contains RemoteIP
| distinct ScannerIP = LocalIP, AlvoIP = RemoteIP;
// ... resto da regra, terminando com o summarize por DeviceName, LocalIP, RemoteIP ...
| join kind=leftanti DescobertaMDE on $left.RemoteIP == $right.ScannerIP, $left.LocalIP == $right.AlvoIP
```

Repare no que **não** foi feito: excluir `powershell.exe`, excluir a conta `LOCAL SERVICE` ou excluir a pasta inteira. A exceção vale só pro script da Microsoft, no caminho dele, contra o alvo que está no próprio parâmetro. Varredura de qualquer outra origem continua alertando.

Antes de importar, rode a regra antiga e a nova lado a lado em 30 dias e veja o que sobra depois da exceção. O que sobra é o que a regra deveria estar pegando.

## Falsos positivos comuns

- **Descoberta de dispositivos do Defender.** O caso deste post. A lista oficial de protocolos sondados inclui SMB, RDP, WinRM, VNC, SSH, LDAP, SNMP e outros, e a página avisa que outras portas comuns podem ser testadas. Bate com cara de port scan clássico.
- **Scanner de vulnerabilidade agendado.** Costuma ser máquina sem agente, com horário fixo. Exceção por IP e por janela de horário, nunca só por IP.
- **Ferramenta de inventário ou monitoramento** testando serviços pra classificar o equipamento.
- **Servidor novo ou reinstalado.** A rede inteira vem conferir quem chegou.

## A pergunta que muda tudo

O host do alerta fez a varredura ou recebeu?

Se recebeu, a investigação muda de máquina. Se fez, aí sim vale isolar e olhar processo, persistência e logon. Inverter essa ordem gera contenção de máquina inocente e deixa a origem real sem olhar.

## Perguntas que costumam aparecer

**Dá pra desligar a sondagem ativa?** Dá, mas perde inventário. O meio-termo é controlar quem sonda e quem é sondado. Dá pra usar só dispositivos com determinadas tags como scanners (os outros ficam na descoberta básica) e excluir IPs ou sub-redes da varredura. A exclusão para só a varredura ativa: o dispositivo ainda pode ser descoberto de forma passiva.

**Vale excluir servidores da sondagem?** Depende do que a empresa prefere. Por padrão, servidor também sonda os vizinhos. Se isso incomoda, é decisão de configuração, não de regra.

**E a rede de visitantes?** Se ela é alcançável a partir de máquinas com agente, ela é sondada. Pode ser bom (você descobre o que tem lá) ou indesejado. De novo, é decisão da empresa.

**Por que não excluir o PowerShell de uma vez?** Porque a próxima varredura feita por PowerShell malicioso passa calada. A exceção tem que ser do tamanho do cenário analisado.

## Antes de dizer que está limpo

- [ ] Confirmei a direção (porta local x porta remota) em vez de supor pelo nome da regra.
- [ ] Achei a origem e o processo dela, com `isnotempty` no processo.
- [ ] Decodifiquei o parâmetro e o alvo estava listado.
- [ ] O balde `OUTRO` do hunt veio vazio, ou cada linha dele foi explicada.
- [ ] A evidência está em bookmark, com data e entidade.
- [ ] O comentário diz o que foi medido, em quantos dias e o que não foi coberto.

E a conclusão vem com o limite dela: "em 7 dias, nenhum processo além do script do Defender varreu vizinhos". Não "a rede está limpa".

## O que eu levo disso

- Nome de regra não diz direção. A query diz.
- Ausência de processo no alvo é o normal. Ausência de processo na origem é que é estranho.
- Exceção que só funciona de um lado da conexão é exceção que não funciona.
- Hunt bom fecha com balde `OUTRO` vazio, bookmark com data e comentário com número.
- Invalidar uma hipótese também é resultado. Fica registrado, e o próximo analista não começa do zero.

## Referências

- [Device discovery overview, Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/device-discovery)
- [Device discovery frequently asked questions, Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/device-discovery-faq)
- [Configure device discovery, Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/configure-device-discovery)
- [Conduct end-to-end proactive threat hunting with Hunts, Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/hunts)
- [T1046 Network Service Discovery, MITRE ATT&CK](https://attack.mitre.org/techniques/T1046/)
