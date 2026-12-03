---
title: "Vamos sextar? Citrix no Sentinel sem conector, da descoberta à produção"
description: "Sem conector e sem tabela própria: como medir o que o Citrix manda, juntar com o EDR e ligar incidente sem afogar o SOC."
date: 2026-12-04 08:00:00 -0300
categories: [Na prática, Microsoft Sentinel]
tags: [sentinel, kql, citrix, defender xdr, soar]
media_subpath: /assets/img/posts/citrix-no-sentinel-sem-conector
image:
  path: capa.webp
  alt: "Porta verde-água com pessoas entrando, sala roxa com mesas e uma lupa azul revelando um prompt de comando numa das telas, e uma mão plugando um cabo amarelo que leva poucos pontos coral a uma fila curta de cartões (imagem ilustrativa gerada por IA)"
---

Sexta-feira, fim de tarde, e chega o pedido: "coloca o Citrix no SIEM". Você procura o conector e não tem. Procura a tabela e não tem. Procura alguém que saiba o que o Citrix manda e a resposta é "manda log, ué". Bora sextar descobrindo.

## O cenário

O pedido é ter detecção sobre o Citrix Virtual Apps and Desktops: login no portal, sessões, aplicações publicadas e a saúde dos servidores. O SOC quer incidente quando algo estranho acontecer. O time do Citrix quer que ninguém mexa no ambiente.

Neste post eu uso o Microsoft Sentinel e o Defender XDR como exemplo. O método serve pra qualquer fonte que chega sem conector pronto. **Sem conector não quer dizer sem dado. Quer dizer que você vai ter que descobrir o dado na mão.**

## O ambiente típico

- Usuário entra pelo gateway (de fora) ou direto (de dentro) e faz login no StoreFront.
- O Delivery Controller distribui a sessão pra um VDA, onde roda a aplicação publicada.
- Os servidores mandam eventos do Windows pro SIEM por um agente com regra de coleta (DCR).
- O EDR está instalado nos mesmos servidores e manda processo, linha de comando e rede.

![De onde vem cada pedaço da detecção](arquitetura.svg){: width="900" height="470" }

## Como fazer

### 1. Descubra o que já chega, antes de pedir qualquer coisa

O primeiro reflexo é pedir pro time do Citrix "ligar o log". Antes disso, veja o que já está chegando. É comum os servidores do Citrix já mandarem eventos do Windows por uma regra de coleta genérica, e ninguém ter olhado.

```kql
WindowsEvent
| where TimeGenerated > ago(7d)
| where Computer has "ctx"
| summarize Eventos = count(), Servidores = dcount(Computer), IDs = make_set(EventID, 20) by Channel, Provider
| sort by Eventos desc
```

Troque o `has "ctx"` pelo padrão de nome dos servidores do seu ambiente. O que interessa é a coluna `Channel`. No Citrix, os canais que costumam valer ouro são:

| Canal | O que traz | Pra que serve |
|---|---|---|
| `Citrix-XenDesktop-BrokerMonitor/Operational` | início de sessão, máquina cliente, aplicação aberta, saída de registro do VDA | sessão, uso e disponibilidade |
| `Citrix Delivery Services` | falha de autenticação no StoreFront | força bruta e spraying |
| `Application` (provedor do broker) | ação de energia nos VDAs | desligamento fora do agendamento |

> Antes de escrever a primeira regra, confira se o evento de sessão traz os campos que você precisa (usuário, máquina cliente, IP, aplicação). Campo vazio vira regra que nunca dispara.
{: .prompt-tip }

### 2. Meça o atraso de cada canal

Canal diferente, atraso diferente. Já vi canal de sessão chegar em menos de dois minutos e o canal Application do mesmo servidor chegar com horas de atraso. Regra com janela de 15 minutos em cima de canal atrasado nunca vê o evento.

```kql
WindowsEvent
| where TimeGenerated > ago(1d)
| where Computer has "ctx"
| extend AtrasoMin = datetime_diff("minute", ingestion_time(), TimeGenerated)
| summarize P50 = percentile(AtrasoMin, 50), P95 = percentile(AtrasoMin, 95), Max = max(AtrasoMin) by Channel
| sort by P95 desc
```

Pro canal atrasado, filtre por `ingestion_time()` na regra, e não só por `TimeGenerated`. Assim a regra pega o evento quando ele chega, mesmo que tenha acontecido horas antes.

### 3. Anote o que não chega

A lista do que falta é tão importante quanto a do que chega. No Citrix, costuma faltar:

- o log de auditoria do próprio Citrix (quem mudou o quê no console);
- o canal Security dos servidores;
- o IP de origem na falha de login do StoreFront.

Cada lacuna muda o caso de uso. Sem IP na falha de login, a regra de força bruta agrupa por usuário, e o playbook manda buscar a origem em outra fonte. **Lacuna que vai escrita no playbook não vira surpresa às 3h da manhã.**

### 4. Proponha só o que o dado aguenta

Com os canais medidos, os casos de uso que costumam fazer sentido:

| Caso de uso | Fonte | O que pega |
|---|---|---|
| Força bruta no StoreFront | eventos do Citrix | muitas falhas do mesmo usuário |
| Password spraying no StoreFront | eventos do Citrix | falhas de muitos usuários diferentes |
| Mesmo usuário em redes diferentes | eventos do Citrix | credencial compartilhada ou roubada |
| Fuga da aplicação publicada | EDR nos VDAs | usuário que sai da aplicação e chega no prompt |
| Reconhecimento do AD dentro da sessão | EDR nos VDAs | `nltest`, `net group`, `whoami /all` |
| Desligamento em massa de VDAs | eventos do Citrix | indisponibilidade ou sabotagem |
| Ausência de log | eventos do Citrix | o envio parou |

E vale a pena descartar com dado na mão. Um caso que parece óbvio é "acesso a ferramenta administrativa fora do horário". Antes de propor, meça. Em ambiente com suporte trabalhando à noite, isso vira dezenas de alertas legítimos por mês, e o horário sozinho não separa nada.

> Caso de uso descartado com dado é entrega. Caso de uso aprovado sem dado é dívida.
{: .prompt-info }

### 5. Use o EDR onde o log do Citrix para

O log do Citrix diz quem abriu qual aplicação, de qual máquina. Ele não diz o que aconteceu depois. Isso o EDR diz. A regra de fuga da aplicação publicada olha só os servidores do Citrix e procura ferramenta que usuário de aplicação publicada não deveria abrir:

```kql
let Ferramentas = dynamic(["cmd.exe","powershell.exe","pwsh.exe","regedit.exe","mmc.exe","wscript.exe","cscript.exe","mshta.exe"]);
let ContasDeServico = dynamic(["system","local service","network service"]);
DeviceProcessEvents
| where TimeGenerated > ago(15m)
| where DeviceName has "ctx"
| where FileName in~ (Ferramentas)
| where AccountName !in~ (ContasDeServico)
| where InitiatingProcessFileName !in~ ("gpscript.exe","userinit.exe")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine,
          Pai = InitiatingProcessFileName, Avo = InitiatingProcessParentFileName
```

O `Pai` e o `Avo` contam a história. `cmd.exe` com pai `explorer.exe` numa sessão de aplicação publicada é alguém que achou o Windows por trás da aplicação. `cmd.exe` com pai `gpscript.exe` é script de logon, e já sai no filtro.

No playbook, o analista junta as duas fontes: o evento de sessão do Citrix diz qual aplicação o usuário abriu e de onde, e o EDR mostra o que ele fez em seguida.

### 6. Homologue 14 dias: alerta sim, incidente não

Toda regra entra ativa, gerando alerta e sem abrir incidente. Depois de duas semanas, leia regra por regra: volume por dia, entidade que domina e se a regra rodou de verdade. A consulta de saúde das regras está no [post sobre o log de WAF](/posts/do-log-de-waf-ao-incidente/).

O que costuma aparecer numa fonte como o Citrix:

- as regras de disponibilidade disparam em bloco na janela de patch;
- a regra de fuga de aplicação pega rotinas da própria TI (script de logon, ferramenta de diagnóstico, aplicação legada que abre prompt);
- as regras de login quase não disparam, o que é bom, desde que a saúde mostre que elas rodaram.

### 7. Exceção por conta, processo e comando, nunca só por conta

Achou uma rotina legítima? A exceção junta tudo que identifica a rotina:

```kql
| where not(FileName =~ "cmd.exe"
            and AccountName =~ "svc.rotina"
            and ProcessCommandLine matches regex @"(?i)^""?cmd(\.exe)?""?\s+/c\s+""?C:\\Scripts\\limpeza\.bat""?\s*$")
```

A regex é ancorada no começo e no fim. `cmd /c limpeza.bat` sai do alerta. `cmd /c limpeza.bat & whoami` continua alertando. Teste a exceção contra as variações que aparecem nos dados (com e sem `.exe`, com e sem aspas, pasta temporária por sessão) antes de subir.

> Se o script da exceção mora numa pasta em que qualquer usuário grava, a exceção confia num arquivo que qualquer um pode trocar. Recomende mover pra uma pasta protegida.
{: .prompt-warning }

### 8. Confira de novo no dia de ligar o incidente

Esse é o passo que quase ninguém faz. Entre a homologação e o dia de ligar o incidente passam dias, e o ambiente muda. Antes de virar a chave, rode a lógica da regra nos últimos dias e veja o que passa.

![Os quatro portões](portoes.svg){: width="900" height="250" }

Exemplo (inventado) do que pode aparecer:

| Máquina | Conta | Processo | Pai | Execuções |
|---|---|---|---|---|
| VDA-***-01 | admin.***.adm | cmd.exe | msiexec.exe | 4 |
| VDA-***-01 | admin.***.adm | regedit.exe | idriver.exe | 4 |

É um administrador instalando software nos VDAs. O instalador copia arquivo pelo `cmd` e grava registro pelo `regedit`. É legítimo, e teria virado incidente High no primeiro dia.

A exceção aqui não pode ser "conta de admin", porque `msiexec` abrindo `cmd` também é técnica de ataque (MSI malicioso). Ela fica presa ao pacote: conta administrativa, pai do instalador e a assinatura daquele instalador na linha de comando. **Versão nova do instalador volta a alertar uma vez, e isso é bom: o SOC fica sabendo da troca.**

> Regra de alerta por evento com janela maior que a frequência conta o mesmo evento em duas execuções seguidas. Antes de se assustar com o número de alertas, conte os eventos.
{: .prompt-danger }

### 9. Agrupe pelo que faz sentido no Citrix

VDA é servidor compartilhado. Agrupar incidente por máquina junta usuários diferentes no mesmo incidente. Nas regras de sessão, agrupe por usuário. Nas de disponibilidade, agrupe pelo Delivery Controller com uma janela longa, pra cada janela de manutenção virar um incidente por regra e não um por execução.

Se o cliente prefere receber o alerta da janela de manutenção a correr o risco de perder uma parada real, mantenha a regra alertando e deixe o playbook mandar o analista avaliar. Alerta falso com contexto é melhor que silêncio.

### 10. Orquestração primeiro, incidente depois

A ordem é a mesma de qualquer fonte: tira o prefixo de homologação, cadastra regra e playbook na orquestração, e só então liga a criação de incidente. E avisa o N1 com texto curto: quais regras entraram e o que esperar de cada uma.

## Falsos positivos comuns

| Parece | Costuma ser |
|---|---|
| Fuga de aplicação publicada | script de logon, aplicação legada que abre prompt, instalador rodado por admin |
| Reconhecimento do AD | analista de suporte diagnosticando, script de inventário |
| Mesmo usuário em redes diferentes | notebook em casa e desktop no escritório no mesmo dia |
| Desligamento em massa de VDAs | janela de patch ou reinício agendado |
| Ausência de log | reinício do Delivery Controller na manutenção |
| Força bruta no StoreFront | senha expirada com o aplicativo repetindo a credencial salva |

## A pergunta que muda tudo

Antes de escrever a regra, pergunte: **o que o log do Citrix não mostra e o EDR mostra?** O Citrix vê a porta: quem entrou, de onde, em qual aplicação. O EDR vê a sala: o que a pessoa fez lá dentro. Detecção boa de ambiente de aplicação publicada precisa dos dois.

## Perguntas que costumam aparecer

**Precisa de conector oficial do Citrix?**
Não pra começar. Os eventos do Windows dos servidores já trazem sessão, login e disponibilidade. O que falta (auditoria do console) você documenta como lacuna e trata no playbook.

**Por que não alertar acesso administrativo fora do horário?**
Porque o suporte trabalha fora do horário. Se a ideia é pegar acesso indevido a ferramenta administrativa, o critério que funciona é quem acessa (lista de autorizados), não quando.

**A regra de fuga de aplicação vai alertar todo admin?**
Vai, se você deixar. Admin abrindo ferramenta pelo explorer é rotina e vira exceção. O que não vira exceção é usuário comum chegando no prompt por dentro da aplicação publicada.

## Antes de ligar o incidente

- [ ] Canais do Citrix medidos: o que chega, com quais campos e com qual atraso.
- [ ] Lacunas escritas no playbook (auditoria, Security, IP no login).
- [ ] 14 dias de alertas lidos por regra, com a saúde das regras conferida.
- [ ] Exceções por conta, processo e comando, testadas contra as variações reais.
- [ ] Lógica da regra rodada de novo no dia de ligar o incidente.
- [ ] Agrupamento por usuário nas regras de sessão e janela longa nas de disponibilidade.
- [ ] Regra e playbook cadastrados na orquestração antes do incidente.
- [ ] N1 avisado.

## O que eu levo disso

- Sem conector não é sem dado. Primeiro medir o que chega e com que atraso.
- O valor está em juntar a fonte com o EDR, não na fonte sozinha.
- Caso de uso descartado com dado também é entrega.
- Conferir os alertas uma última vez antes de ligar o incidente. O ambiente não para durante a homologação.
- Exceção por comportamento, nunca só por conta.

## Referências

- [Microsoft Learn: coletar eventos do Windows com o Azure Monitor Agent (DCR e XPath)](https://learn.microsoft.com/azure/azure-monitor/vm/data-collection-windows-events)
- [Microsoft Learn: tabela DeviceProcessEvents no advanced hunting](https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn: criar regra agendada no Sentinel (agrupamento e supressão)](https://learn.microsoft.com/azure/sentinel/create-analytics-rules)
- [Microsoft Learn: monitorar a saúde das regras de análise (SentinelHealth)](https://learn.microsoft.com/azure/sentinel/monitor-analytics-rule-integrity)
