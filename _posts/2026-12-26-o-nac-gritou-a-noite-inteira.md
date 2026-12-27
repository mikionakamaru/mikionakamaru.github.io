---
title: "O ClearPass gritou a noite inteira: de um alerta por evento a um incidente por problema"
description: "Uma regra de evento crítico do ClearPass gerava centenas de alertas iguais. Como saber se era ataque ou queda de filial e reescrever a regra no Sentinel."
date: 2026-12-26 22:45:00 -0300
categories: [Na prática, Microsoft Sentinel]
tags: [sentinel, kql, nac, clearpass, refinamento de regras]
media_subpath: /assets/img/posts/o-nac-gritou-a-noite-inteira
image:
  path: capa.webp
  alt: "Servidor com megafone amarelo disparando dezenas de cartões de alerta em coral, que passam por um funil roxo e viram um único cartão verde-água sobre uma mesa. Embaixo, a linha tracejada entre uma filial e um datacenter está cortada no meio (imagem ilustrativa gerada por IA)"
---

Você abre a fila de manhã e tem quase duzentos alertas da mesma regra. Mesmo título, mesma severidade, mesmo texto. O NAC não foi invadido duzentas vezes. Ele só passou a madrugada repetindo, a cada poucos minutos, que um colega dele parou de responder. É o grupo da família, versão cluster.

## O cenário

A regra é daquelas que todo mundo aprova sem discutir: "evento crítico de sistema no NAC". Severidade máxima do próprio equipamento, ou perda de conexão com o Active Directory. Parece impossível dar errado.

Aí ela entra em homologação e, em duas semanas, vira a regra mais barulhenta da fonte. Quase tudo num dia só. E alguém pergunta o que interessa: **isso é ataque ou é o ambiente reclamando?**

Neste post eu uso o Aruba ClearPass e o Microsoft Sentinel como exemplo. O método serve pra qualquer equipamento em cluster que manda syslog: firewall em alta disponibilidade, controladora Wi-Fi, balanceador. O cenário é ilustrativo, e os endereços e números são de exemplo.

## O ambiente típico

- Switches e access points pedem autenticação ao nó do NAC mais próximo, que fica na filial.
- Os nós das filiais sincronizam a configuração com os nós principais, no datacenter.
- Só os nós principais mandam syslog em CEF pro coletor, que entrega no SIEM.
- A regra lê a tabela `CommonSecurityLog` e abre alerta pro SOC.

![Quem fala com o SIEM e quem fica mudo](arquitetura.svg){: width="900" height="430" }

Repare no detalhe que muda toda a investigação. A documentação da HPE lista o que **não** é replicado entre os nós do cluster, e os eventos de sistema estão nessa lista. Se só os nós principais mandam log, o evento de sistema do nó da filial não chega ao SIEM. Você vê a queda pelo relato dos vizinhos.

Na prática, já vi as autenticações atendidas pela filial chegarem pelo nó principal, com o nó que atendeu no campo `DeviceAddress`, e os eventos de sistema não chegarem. Confira o que chega no seu ambiente antes de contar com um ou com outro.

> O SIEM não ouve o nó que caiu. Ele ouve os outros nós falando dele. Guarde isso antes de concluir qualquer coisa.
{: .prompt-warning }

## Como fazer

### 1. Conte os eventos, não os alertas

Antes de mexer na regra, veja do que os alertas são feitos. Uma regra de "evento crítico" é um balaio: cada tipo de evento tem uma causa e um dono diferente.

```kql
CommonSecurityLog
| where TimeGenerated > ago(14d)
| where DeviceVendor == "Aruba Networks" and DeviceEventClassID startswith "4"
| where toint(LogSeverity) >= 10
| summarize Eventos = count(), Dias = dcount(bin(TimeGenerated, 1d)), Exemplo = take_any(Message)
    by Activity, ProcessName
| sort by Eventos desc
```

Resultado de exemplo (números inventados):

| Activity | Eventos | Dias | O que é |
|---|---|---|---|
| ClearPass Zone Cache | 140 | 1 | nó sem sincronizar o cache com o principal |
| Replication | 40 | 1 | nó com a configuração atrasada, em minutos |
| atualizações automáticas | 12 | 12 | download de atualização que falhou |
| transferência de backup | 6 | 3 | cópia do backup que não chegou ao destino |

Duas leituras saem daqui. A coluna `Dias` separa o que é pico (um dia) do que é rotina (quase todo dia). E a maior parte do volume é **uma única história contada muitas vezes**: um nó que parou de sincronizar.

### 2. Descubra de quem os alertas estão falando

A entidade do alerta costuma ser o `Computer`, o nó que enviou o log. Só que quem enviou é o nó principal, e o problema está em outro. O nó afetado está escondido no texto da mensagem.

```kql
let Principais = dynamic(["192.0.2.10", "192.0.2.11"]);
CommonSecurityLog
| where TimeGenerated > ago(14d)
| where DeviceVendor == "Aruba Networks"
| where Activity in ("Replication", "ClearPass Zone Cache")
| extend NoAfetado = tostring(set_difference(extract_all(@"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", Message), Principais)[0])
| extend Minutos = toint(extract(@"out of sync by (\d+) minutes", 1, Message))
| extend InicioEstimado = TimeGenerated - (Minutos * 1m)
| summarize Eventos = count(), MinutosFora = max(Minutos), InicioEstimado = min(InicioEstimado), Ultimo = max(TimeGenerated)
    by NoAfetado, Hora = bin(TimeGenerated, 1h), Activity, LogSeverity
| sort by NoAfetado asc, Hora asc
```

O `set_difference` tira da mensagem os IPs dos nós principais e deixa o que sobra: o nó de quem estão falando. Isso funciona quando a mensagem cita um nó só além dos principais. Se citar dois, a consulta fica com o primeiro que sobrar. Antes de confiar, leia algumas mensagens e confira se o nó extraído é mesmo o afetado.

> A mensagem de replicação diz há quantos minutos o nó está fora. Subtraia esses minutos do horário do evento e você tem uma estimativa de quando a sincronização parou, mesmo que o primeiro alerta tenha saído bem depois. É estimativa: vem do relato do nó principal, não do relógio do nó que caiu.
{: .prompt-tip }

Deixei o `LogSeverity` no agrupamento de propósito. No fim do episódio costuma aparecer o mesmo tipo de evento com severidade baixa e o texto `sync stable`. É o sinal de que aquele sincronismo normalizou, e a regra de "severidade máxima" nunca vai mostrar. Ele não prova que o nó inteiro se recuperou, então confira também se as autenticações voltaram.

### 3. Ataque ou queda? Quatro checagens

Nó de NAC fora do ar pode ser link, energia ou manutenção. Também pode ser alguém derrubando o controle de acesso de propósito. O log não diz o motivo. O que dá pra fazer é juntar evidência de cada lado.

**O nó continuou autenticando?** O campo `DeviceAddress` traz o nó que atendeu a autenticação.

```kql
CommonSecurityLog
| where TimeGenerated > ago(3d)
| where DeviceVendor == "Aruba Networks" and DeviceEventClassID in ("1000", "1001")
| where DeviceAddress == "198.51.100.20"
| summarize Aceitas = countif(DeviceEventClassID == "1000"), Falhas = countif(DeviceEventClassID == "1001"), Switches = dcount(SourceIP)
    by Hora = bin(TimeGenerated, 1h)
| sort by Hora asc
```

Hora que some da lista é hora em que não chegou nenhuma autenticação daquele nó. Não chegar não é o mesmo que não ter acontecido: se a filial ficou isolada, o nó pode ter seguido atendendo sem conseguir avisar.

**Alguém entrou na console ou mudou configuração antes?**

```kql
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DeviceVendor == "Aruba Networks"
| where DeviceEventClassID in ("4000", "4002") or DeviceEventClassID startswith "300"
| extend Conta = iff(isnotempty(DestinationUserName), DestinationUserName, extract(@"User:\s*([^\n\\]+)", 1, Message))
| extend Acao = iff(DeviceEventClassID startswith "300", strcat(DeviceAction, " ", Activity), Activity)
| summarize Eventos = count() by Hora = bin(TimeGenerated, 1h), Conta, Acao
| sort by Hora asc
```

**O resto da filial também calou?** Essa é a checagem que mais separa as hipóteses. Pegue outra fonte que mora no mesmo lugar, como o firewall da filial, e veja se ela parou de mandar log na mesma hora.

```kql
CommonSecurityLog
| where TimeGenerated > ago(3d)
| where DeviceName == "FW-FILIAL-B"
| summarize Eventos = count() by Hora = bin(TimeGenerated, 1h)
| sort by Hora asc
```

**Algum outro alerta citou esse nó?**

```kql
let Nos = dynamic(["192.0.2.10", "192.0.2.11", "198.51.100.20"]);
SecurityAlert
| where TimeGenerated > ago(14d)
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| where Entities has_any (Nos)
| summarize Alertas = count() by AlertName, ProductName
| sort by Alertas desc
```

Como ler o conjunto:

| O que você vê | Aponta pra |
|---|---|
| Nó, firewall e switches da filial mudos na mesma hora, e voltando juntos | filial sem comunicação com o datacenter |
| Só o nó mudo, o resto da filial normal | problema no nó: serviço, disco, reinício, ou alguém mexendo |
| Login ou alteração de configuração pouco antes | mudança administrativa, autorizada ou não |
| Outros alertas com o mesmo nó no período | investigar como incidente |

![Como ler quem ficou mudo](leitura.svg){: width="900" height="300" }

### 4. Procure o evento que a regra não vê

Regra filtrada por "severidade máxima" confia que o fabricante classificou tudo certo. Nem sempre classificou. Liste os eventos de sistema de severidade menor e ordene do mais raro pro mais comum:

```kql
CommonSecurityLog
| where TimeGenerated > ago(14d)
| where DeviceVendor == "Aruba Networks" and DeviceEventClassID startswith "4"
| where toint(LogSeverity) < 10
| summarize Eventos = count(), Exemplo = take_any(Message) by Activity, ProcessName, LogSeverity
| sort by Eventos asc
```

No topo dessa lista pode aparecer o evento em que o nó principal **remove do cluster** um nó que ficou tempo demais sem sincronizar (`DropNode`). Ele vem com severidade média. E depois dele os avisos de sincronismo param, porque o nó não faz mais parte do cluster.

> O pior momento da queda pode ser justamente quando os alertas param. Se o nó foi removido do cluster, a regra de severidade máxima fica em silêncio com o problema ainda aberto.
{: .prompt-danger }

### 5. Reescreva: um resultado por problema

Tirar o barulho da regra é o caminho fácil e o errado. Falha que se repete todo dia é chata, mas é falha. O que precisa sumir é a repetição.

A ideia: classificar cada evento num tipo de problema, montar uma chave (problema mais nó afetado, quando existe) e devolver **uma linha por chave**.

```kql
let Principais = dynamic(["192.0.2.10", "192.0.2.11"]);
let ClassesRuidosas = dynamic(["4003", "4039"]);
CommonSecurityLog
| where TimeGenerated > ago(1h)
| where DeviceVendor == "Aruba Networks" and DeviceEventClassID startswith "4"
| where (toint(LogSeverity) >= 10 and DeviceEventClassID !in (ClassesRuidosas)) or Activity in ("AD Connection", "DropNode")
| extend Evento = case(Activity in ("Replication", "ClearPass Zone Cache"), "Nó fora de sincronismo",
    Activity == "DropNode", "Nó removido do cluster",
    Activity has "File Transfer", "Falha de backup",
    ProcessName == "ClearPass Updater", "Falha de atualização",
    Activity)
| extend DoCluster = Evento in ("Nó fora de sincronismo", "Nó removido do cluster")
| extend Minutos = toint(extract(@"out of sync by (\d+) minutes", 1, Message))
| extend NoCitado = extract(@"IP=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", 1, Message)
| extend NoRemoto = tostring(set_difference(extract_all(@"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", Message), Principais)[0])
| extend NoAfetado = iff(DoCluster, case(isnotempty(NoCitado), NoCitado, isnotempty(NoRemoto), NoRemoto, Computer), Computer)
| extend Chave = iff(DoCluster, strcat(Evento, " ", NoAfetado), Evento)
| summarize arg_max(TimeGenerated, Message, LogSeverity, Computer, NoAfetado), Eventos = count(), MinutosFora = max(Minutos),
    AvisosCache = countif(Activity == "ClearPass Zone Cache")
    by Chave, Evento
| where Evento != "Nó fora de sincronismo" or MinutosFora >= 30 or AvisosCache >= 4
| project TimeGenerated, No = NoAfetado, Evento, Chave, Eventos, MinutosFora, ReportadoPor = Computer, Message
```

O que mudou em relação à regra original:

- O último `case` devolve o próprio `Activity`. Evento crítico de tipo novo continua alertando, com o nome que o fabricante deu. A regra exclui o que você conhece, não lista só o que entra.
- A entidade IP passa a ser o nó afetado, e o nó que reportou vira uma coluna a mais.
- O evento de nó removido do cluster entra, mesmo com severidade menor.
- Oscilação curta fica de fora. Comece com 30 minutos e ajuste com a simulação.
- `ClassesRuidosas` guarda as classes de evento que você já mediu e decidiu tirar: as que têm regra própria ou as que são ruído conhecido do seu ambiente. As duas do exemplo são só exemplo. Sem essa lista, a regra nova herda um barulho que a antiga já tinha resolvido.

São três camadas, e cada uma faz uma parte:

- **A consulta** devolve uma linha por chave a cada execução.
- **A regra** transforma cada linha em um alerta. Enquanto o problema durar, sai um alerta por execução.
- **O agrupamento de incidentes** junta os alertas que têm a mesma `Chave` (mapeada como detalhe personalizado) dentro da janela que você escolher, de 5 minutos a 7 dias.

Com janela de um dia, a queda que dura a noite inteira tende a virar um incidente só, e a falha que se repete todo dia vira um por dia. **"Um incidente por problema" é o objetivo, não uma garantia da regra.** Se o problema passar da janela, abre outro incidente. Se alguém fechar o incidente no meio e a regra não reabrir incidente fechado, o alerta seguinte também abre outro.

Mexe aí embaixo pra ver a diferença entre as três formas de montar a regra. É um simulador pra ensinar a ideia: os números são calculados na hora, não vêm de ambiente nenhum.

{% include alerta-sim.html %}
_Comece pela "Queda de uma noite" e compare os três números. Depois vá pra "Queda de dois dias" e troque a janela pra 7 dias. Termine na "Oscilação curta", que a regra nova deixa passar de propósito._

> No Sentinel, a regra gera até 150 alertas por execução, e o incidente agrupa até 150 alertas. Regra que solta um alerta por evento durante uma queda longa bate nesses tetos, e o que passa do limite vem resumido num alerta só.
{: .prompt-info }

### 6. Simule antes de trocar

Rode a lógica nova sobre o histórico, hora a hora, como a regra faria. Compare com o que a regra antiga gerou.

```kql
let Principais = dynamic(["192.0.2.10", "192.0.2.11"]);
let ClassesRuidosas = dynamic(["4003", "4039"]);
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DeviceVendor == "Aruba Networks" and DeviceEventClassID startswith "4"
| where (toint(LogSeverity) >= 10 and DeviceEventClassID !in (ClassesRuidosas)) or Activity in ("AD Connection", "DropNode")
| extend Evento = case(Activity in ("Replication", "ClearPass Zone Cache"), "Nó fora de sincronismo",
    Activity == "DropNode", "Nó removido do cluster",
    Activity has "File Transfer", "Falha de backup",
    ProcessName == "ClearPass Updater", "Falha de atualização",
    Activity)
| extend DoCluster = Evento in ("Nó fora de sincronismo", "Nó removido do cluster")
| extend Minutos = toint(extract(@"out of sync by (\d+) minutes", 1, Message))
| extend NoCitado = extract(@"IP=(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", 1, Message)
| extend NoRemoto = tostring(set_difference(extract_all(@"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", Message), Principais)[0])
| extend NoAfetado = iff(DoCluster, case(isnotempty(NoCitado), NoCitado, isnotempty(NoRemoto), NoRemoto, Computer), Computer)
| extend Chave = iff(DoCluster, strcat(Evento, " ", NoAfetado), Evento)
| summarize Eventos = count(), MinutosFora = max(Minutos), AvisosCache = countif(Activity == "ClearPass Zone Cache")
    by Chave, Evento, Hora = bin(TimeGenerated, 1h)
| where Evento != "Nó fora de sincronismo" or MinutosFora >= 30 or AvisosCache >= 4
| summarize Execucoes = count(), Eventos = sum(Eventos), Primeiro = min(Hora), Ultimo = max(Hora)
    by Chave, Dia = bin(Hora, 1d)
| sort by Primeiro asc
```

A simulação aproxima, não reproduz. Ela corta por hora cheia e por dia em UTC, enquanto a regra roda no minuto em que foi criada e olha a hora anterior. Evento que chega atrasado entra na simulação e pode ficar fora da execução real. Use o resultado pra comparar ordem de grandeza e pra ver quais chaves aparecem.

Resultado de exemplo (números inventados):

| Dia | Chave | Execuções | Eventos |
|---|---|---|---|
| dia 3 | Falha de backup | 1 | 2 |
| dia 9 | Nó fora de sincronismo 198.51.100.20 | 7 | 180 |
| dia 9 | Nó removido do cluster 198.51.100.20 | 1 | 1 |
| dias 1 a 12 | Falha de atualização | 1 por dia | 1 por dia |

Cada linha é um incidente provável. No exemplo, 181 eventos de uma noite viraram dois incidentes, e a linha do nó removido do cluster é a que a regra antiga não mostrava. **Confira também se o que era raro continuou aparecendo**, como a perda de conexão com o AD. Refinamento que cala o evento raro é regressão.

Essa conferência é a mesma disciplina de homologar antes de ligar incidente, que detalhei no [post do Citrix sem conector](/posts/citrix-no-sentinel-sem-conector/).

### 7. Leve o aprendizado pro playbook

A regra mudou, então o playbook muda junto:

- O campo do nó agora é o nó afetado, que pode ser qualquer um do cluster, não só os principais.
- A classificação ganha os tipos novos (falha de backup, nó removido do cluster).
- No caso de nó fora de sincronismo, o primeiro passo do analista é a checagem que resolveu a investigação: ver se o firewall da mesma filial também parou de enviar log.

## Falsos positivos comuns

| Parece | Costuma ser |
|---|---|
| Ataque ao NAC, com centenas de alertas | um nó de filial sem comunicação, reportado em repetição pelos nós principais |
| Varredura de portas nos nós do NAC, feita por servidores | descoberta de dispositivos do EDR |
| Alguém mexendo no cluster de madrugada | janela de manutenção ou atualização |
| Adulteração de pacote de atualização | download interrompido ou inspeção TLS no caminho |

O segundo merece atenção, porque assusta. Ao investigar quem falou com os nós, você pode achar servidores testando SSH, HTTP, HTTPS e porta de banco no NAC, com PowerShell por trás. No Defender for Endpoint, a descoberta padrão de dispositivos faz esse tipo de sondagem com scripts PowerShell assinados pela Microsoft, que rodam de uma pasta própria do produto. A linha de comando entrega a origem:

```kql
DeviceNetworkEvents
| where TimeGenerated > ago(14d)
| where RemoteIP in ("192.0.2.10", "192.0.2.11", "198.51.100.20")
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe")
| summarize Conexoes = count(), Portas = dcount(RemotePort), Exemplo = take_any(InitiatingProcessCommandLine)
    by DeviceName, InitiatingProcessAccountName
| sort by Conexoes desc
```

Script rodando de `C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\Downloads\` é compatível com a descoberta do Defender. Pra fechar, confirme que a descoberta padrão está ligada no tenant e que o script é assinado pela Microsoft. Caminho sozinho não prova origem, porque caminho se imita.

O último item da tabela não é pra descartar de olho. Falha de verificação de assinatura em atualização tem mais de uma causa possível: download interrompido, inspeção TLS no caminho, problema no repositório do fabricante. Também é o sintoma de um pacote trocado no caminho. Vale olhar se repete e de onde o equipamento baixa.

## A pergunta que muda tudo

**Quem mais ficou mudo na mesma hora?**

Enquanto você olha só pro NAC, a queda de um nó parece um evento do NAC. Quando você coloca do lado o firewall e os switches do mesmo endereço, a história muda de tamanho. Se tudo calou e voltou junto, o problema é de comunicação da filial. Se só o nó calou, o problema é o nó, e aí a hipótese de alguém mexendo nele ganha força.

O raciocínio é o mesmo de [zero alertas não é zero ataque](/posts/zero-alertas-nao-e-zero-ataque/): antes de confiar no silêncio, pergunte se o ambiente tinha como falar.

## Perguntas que costumam aparecer

**Falha de backup é assunto do SOC?**
Se a regra alerta, o alerta precisa de dono e de playbook. O que não dá é deixar alertando sem ninguém saber o que fazer com ele. Em muitos contratos o N1 trata e aciona o time responsável.

**Por que não tirar da regra o que é operacional?**
Porque o que separa operacional de ataque nem sempre é o tipo do evento. Um nó de NAC fora do ar é operacional até o dia em que alguém o derruba de propósito. Agrupar resolve o volume sem perder a visão.

**Trinta minutos é o número certo?**
É um ponto de partida. A simulação mostra quantas oscilações curtas ficam de fora e se alguma delas importava. Em ambiente com link instável, o número sobe.

**Dá pra receber o log dos nós das filiais?**
Depende de como o cluster exporta syslog. Vale perguntar ao time do NAC, porque é isso que fecha o ponto cego. Enquanto não chega, escreva a lacuna no playbook.

## Antes de dizer que não é ataque

- [ ] Alertas decompostos por tipo de evento, com dias de ocorrência.
- [ ] Nó afetado identificado pela mensagem, não pelo nó que enviou.
- [ ] Começo da queda estimado pela mensagem de replicação.
- [ ] Autenticações do nó afetado conferidas hora a hora.
- [ ] Logins e alterações administrativas conferidos antes da queda.
- [ ] Outra fonte da mesma filial comparada na mesma janela.
- [ ] Outros alertas com o mesmo nó procurados.
- [ ] Limite escrito: o que o SIEM não recebe do nó afetado.

Na conclusão, escreva o que os dados mostram e pare ali. "A filial ficou sem comunicação com o datacenter entre tal e tal hora, e não encontrei evidência de ação maliciosa" é uma frase honesta. "Não foi ataque" é uma frase que o log não sustenta, porque ele não diz por que o link caiu.

## O que eu levo disso

- Alerta por evento em equipamento de cluster multiplica um problema pelo tempo que ele dura.
- A entidade certa é o nó afetado. Quem reporta quase nunca é quem sofre.
- Olhar os eventos que a regra não pega é parte do refinamento. Foi ali que apareceu o pior momento da queda.
- Refinar é agrupar, não calar. O evento raro tem que continuar chegando.
- A fonte ao lado, no mesmo endereço, costuma responder o que a fonte principal não consegue.

## Referências

- [HPE Aruba Networking: implantação de clusters do ClearPass (o que é e o que não é replicado)](https://arubanetworking.hpe.com/techdocs/ClearPass/6.11/PolicyManager/Content/Deploy/Cluster%20Deployment/Cluster_overview.htm)
- [Microsoft Learn: regras de análise agendadas no Sentinel (agrupamento de eventos e de alertas, limites)](https://learn.microsoft.com/azure/sentinel/scheduled-rules-overview)
- [Microsoft Learn: criar regra agendada no Sentinel](https://learn.microsoft.com/azure/sentinel/create-analytics-rules)
- [Microsoft Learn: perguntas frequentes da descoberta de dispositivos do Defender for Endpoint](https://learn.microsoft.com/defender-endpoint/device-discovery-faq)
