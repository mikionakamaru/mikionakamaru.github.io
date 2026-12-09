---
title: "iis2bleed: o inventário não sabe quem tem IIS. O w3wp sabe."
description: "Saiu um bug no HTTP.sys e o Defender listou o parque inteiro. Como chegar, com KQL, na lista curta de servidores IIS que precisam de patch hoje."
date: 2026-12-09 00:30:00 -0300
categories: [Na prática, Gestão de Vulnerabilidades]
tags: [vulnerabilidade, kql, defender xdr, defender vulnerability management, sentinel, iis, http.sys, threat-hunting]
media_subpath: /assets/img/posts/iis2bleed-quem-tem-iis-de-verdade
image:
  path: capa.webp
  alt: "Sala de servidores escura em luz verde-água e roxa, com um rack ao centro cuja tela mostra um arquivo de configuração escorrendo em gotas vermelhas de luz (imagem ilustrativa gerada por IA)."
---

Patch Tuesday, quase meia-noite, e alguém manda o link de um site com logo derretendo e nome de vulnerabilidade com marketing. A primeira consulta no Defender devolve milhares de dispositivos. Parabéns: agora você sabe que tem Windows na empresa. **A lista que serve pra alguma coisa é bem menor, e o inventário de software não chega nela sozinho.**

## O cenário

A pergunta chega do jeito de sempre: "saiu esse tal de iis2bleed, a gente precisa se preocupar?".

O iis2bleed é o CVE-2026-145705, um over-read no HTTP.sys, o driver de kernel que atende HTTP no Windows. Um request HTTP/2 ou HTTP/3, sem autenticação, com vários intervalos (Range) e um deles aberto, faz o HTTP.sys ler além do fim de um arquivo em cache. No IIS, o que sai nesse vazamento pode ser o `web.config`.

A Microsoft corrigiu no Patch Tuesday de dezembro de 2026. O método abaixo serve pra qualquer CVE de componente do Windows que só importa onde um serviço específico está rodando.

## Primeiro, leia as duas fontes

A MSRC classificou como **Important**, impacto "Information Disclosure", CVSS 7.5, exploração "Less Likely". Os pesquisadores que acharam o bug mostram outra coisa: com o `web.config` na mão, se ele tiver `machineKey` fixa, dá pra forjar ViewState e executar comando no servidor.

![Cadeia do iis2bleed, do request HTTP/2 até a execução de comando](cadeia.svg){: width="900" height="380" }
_As duas leituras estão certas. Elas só param em pontos diferentes da cadeia._

As duas estão certas. A Microsoft classifica o que o bug faz sozinho. O pesquisador mostra o que ele vira quando encontra uma configuração comum. Já falei disso em [Como classificar vulnerabilidades sem se perder na nota CVSS](/posts/como-classificar-vulnerabilidades/): a nota é o começo. O que decide a prioridade é o que o ativo tem e onde ele está.

> "Important" com "Exploitation Less Likely" empurra o patch pro ciclo normal. Num servidor com machineKey fixa e publicado na internet, isso é um erro caro.
{: .prompt-danger }

## O ambiente típico

Parque Windows com Defender for Endpoint e Vulnerability Management, um SIEM (aqui, Microsoft Sentinel) e um punhado de servidores IIS espalhados: portal interno, aplicação ASP.NET feita em casa, SharePoint, Exchange on-premises, distribution point de SCCM, aquele sistema de fornecedor que ninguém sabe que roda em IIS. Nada exótico. É o desenho de muita empresa.

## Como fazer

![Funil da lista do Defender até a lista de prioridade](funil.svg){: width="900" height="470" }
_Cada degrau usa um dado diferente._

### 1. Rode no lugar certo

As tabelas `DeviceTvm*` são do Defender Vulnerability Management e vivem no **Advanced hunting do portal do Defender**. O conector do Defender XDR não manda essas tabelas pro workspace do Sentinel. Se você rodar a consulta na tela de Logs do Sentinel, ela volta vazia sem erro, e vazio parece boa notícia.

> Teste rápido: consulte o inventário procurando um software que você sabe que existe no parque. Se voltar zero, você está no lugar errado, não no ambiente limpo.
{: .prompt-tip }

### 2. Veja o tamanho da lista crua

```kql
DeviceTvmSoftwareVulnerabilities
| where CveId == "CVE-2026-145705"
| summarize Dispositivos = dcount(DeviceId) by OSPlatform
| order by Dispositivos desc
```

No dia do patch, o resultado é praticamente o parque inteiro. Estação de trabalho domina a lista, e estação não publica site em HTTP/2 pra rede. Também vale olhar o que **não** aparece. Nesse CVE, o Windows Server 2016 não está na lista de afetados da MSRC.

Se a CVE saiu há poucas horas e a consulta volta vazia, o Defender pode ainda não ter avaliado. Em [O Defender disse zero](/posts/o-defender-disse-zero/) eu mostro como medir exposição pelo inventário e pela build quando o painel ainda não acordou.

### 3. Fique só com servidor (e cuidado com o `has`)

```kql
DeviceTvmSoftwareVulnerabilities
| where CveId == "CVE-2026-145705"
| where OSPlatform startswith "WindowsServer"
| summarize by DeviceId, DeviceName, OSPlatform, OSVersion, RecommendedSecurityUpdateId
```

O `OSPlatform` vem como `WindowsServer2019`, numa palavra só. O operador `has` procura termo inteiro, então `OSPlatform has "Server"` não casa com nada e a consulta volta vazia. Use `startswith` ou `contains`.

### 4. Pergunte ao inventário quem tem IIS (e desconfie da resposta)

```kql
DeviceTvmSoftwareInventory
| where SoftwareName contains "iis" or SoftwareName contains "internet_information"
| summarize Dispositivos = dcount(DeviceId) by SoftwareVendor, SoftwareName
| order by Dispositivos desc
```

Resultado de exemplo (inventado, pra mostrar a leitura):

| SoftwareName | Dispositivos | O que é |
|---|---|---|
| iis_url_rewrite_module_2 | 120 | módulo do IIS, sugere IIS instalado |
| iis_express | 38 | servidor de desenvolvimento, normalmente sem site publicado |
| iis | 22 | o pacote do IIS propriamente dito |
| iisnode_for_iis_7.x | 5 | Node.js rodando atrás do IIS |

Esse filtro erra pros dois lados. Pega IIS Express de máquina de desenvolvedor, que não publica nada, e **deixa de fora servidor que tem IIS servindo de verdade**. Já vi servidor web de produção ficar fora dessa lista.

### 5. Pergunte ao processo: quem tem w3wp rodando?

O `w3wp.exe` é o worker process do IIS. Se ele rodou, tem app pool ativo, e app pool ativo é site sendo servido. O nome do app pool vem na linha de comando (`-ap "Nome"`), e ele conta o que o servidor faz.

```kql
let Vulneraveis = DeviceTvmSoftwareVulnerabilities
| where CveId == "CVE-2026-145705" and OSPlatform startswith "WindowsServer"
| distinct DeviceId, OSPlatform, RecommendedSecurityUpdateId;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "w3wp.exe"
| extend AppPool = extract(@'-ap\s+"([^"]+)"', 1, ProcessCommandLine)
| summarize UltimoW3wp = max(Timestamp), AppPools = make_set(AppPool, 30) by DeviceId, DeviceName
| join kind=inner Vulneraveis on DeviceId
| project DeviceName, OSPlatform, RecommendedSecurityUpdateId, UltimoW3wp, AppPools
| order by DeviceName asc
```

Nessa consulta a lista costuma sair bem maior que a do inventário. E bem mais útil, porque agora cada linha diz o que o servidor serve:

| Dispositivo | App pools (exemplo) | Leitura |
|---|---|---|
| SRV-MAIL-*** | MSExchangeOWAAppPool, MSExchangeECPAppPool | Exchange com OWA e ECP |
| SRV-SP-*** | SecurityTokenServiceApplicationPool, SharePoint Hosted Services | SharePoint |
| SRV-WEB-*** | PortalClientes, Redirect PortalClientes | aplicação ASP.NET própria |
| SRV-DP-*** | SMS Distribution Points Pool | distribution point do SCCM |
| SRV-APP-*** | DefaultAppPool | só o site padrão, pode não ter nada |

> O w3wp só aparece quando o app pool sobe. Um site parado há mais de 30 dias não entra. Amplie a janela se o parque tem sistema que quase ninguém usa.
{: .prompt-info }

### 6. Ordene pela cadeia, não pela nota

Com o app pool na mão, a prioridade sai da cadeia do diagrama lá em cima:

| Faixa | O que entra | Por quê |
|---|---|---|
| Patch hoje | Exchange, SharePoint, aplicação ASP.NET própria publicada, portal de acesso remoto | perfil do RCE: machineKey fixa no web.config ou exposição direta |
| Janela curta | sistema de fornecedor ou de operação que exige janela de manutenção | parar dói; use o workaround enquanto a janela não sai |
| Ciclo do mês | SCCM, WSUS, só DefaultAppPool, servidor interno sem aplicação | over-read ainda existe, mas a cadeia para cedo |

Quer testar a lógica com um servidor seu? Responda as seis perguntas e veja até onde a cadeia acende:

{% include iis-triador.html %}
_Clique nas respostas ou nos três exemplos prontos. "A pegadinha" mostra o que dois "não sei" fazem com um servidor que parecia inofensivo._

Exchange e SharePoint entram direto na primeira faixa por histórico. Os dois guardam machineKey no `web.config`, e a orientação da Microsoft depois do ToolShell, em 2025, foi justamente rotacionar as machine keys do SharePoint.

**O workaround**, pra quem não pode reiniciar hoje: desligar HTTP/2 e HTTP/3 no HTTP.sys, com os valores `EnableHttp2Tls`, `EnableHttp2Cleartext` e `EnableHttp3` em 0 em `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, seguido de reboot. Vale pra máquina inteira e quebra gRPC. Combine com o dono do sistema antes.

## A pergunta que muda tudo

Lista pronta, patch agendado. Falta a pergunta que eu sempre faço antes de escrever "não houve exploração": **o ambiente tinha como ver o ataque?**

Pra esse bug, o rastro fica no log do IIS: um 404 pedindo o nome curto 8.3 do `web.config` (algo como `WEB~1.CON`), seguido de resposta 206 pro mesmo cliente. Primeiro, veja de quais servidores o log chega:

```kql
W3CIISLog
| where TimeGenerated > ago(14d)
| summarize Linhas = count(), Ultimo = max(TimeGenerated) by Computer
```

Agora compare com a lista do passo 5. Na prática, é comum o log do IIS chegar só dos servidores que alguém lembrou de configurar. Nos outros, a busca abaixo nunca vai achar nada, por melhor que ela seja:

```kql
let Janela = 14d;
let Tentativas = W3CIISLog
| where TimeGenerated > ago(Janela)
| where csUriStem has "~" and scStatus == "404"
| summarize Primeiro404 = min(TimeGenerated), Qtd404 = count(), Uris = make_set(csUriStem, 20) by cIP, Computer;
W3CIISLog
| where TimeGenerated > ago(Janela)
| where scStatus == "206"
| summarize Ultimo206 = max(TimeGenerated), Qtd206 = count() by cIP, Computer
| join kind=inner Tentativas on cIP, Computer
| where Ultimo206 >= Primeiro404
| project Computer, cIP, Primeiro404, Qtd404, Uris, Ultimo206, Qtd206
```

> Consulta de detecção vazia só vale pros servidores que mandam log. Pros outros, ela não prova nada. Escreva isso na conclusão.
{: .prompt-warning }

O mesmo raciocínio, com firewall e EDR, está em [Zero alertas não é zero ataque](/posts/zero-alertas-nao-e-zero-ataque/).

## Falsos positivos comuns

| O que parece ataque | O que costuma ser | Como separar |
|---|---|---|
| 404 em URL com `~` | scanner de vulnerabilidade interno ou varredura de internet atrás de nome 8.3 (isso existe há anos) | sem 206 depois pro mesmo IP; IP do scanner conhecido |
| Muitas respostas 206 | download retomado, player de vídeo, atualização de software em partes | arquivos grandes, cliente legítimo, sem 404 antes |
| 206 depois de 404 do mesmo IP | proxy ou NAT agregando muitos usuários atrás de um IP só | muitos user agents diferentes, horário comercial |
| Servidor com IIS que você não conhecia | componente de produto (SCCM, WSUS, console de fornecedor) | o nome do app pool entrega o produto |

## Perguntas que costumam aparecer

**"Se é Important, por que a pressa?"** Porque a nota mede o bug sozinho. A prioridade mede o bug no seu servidor. Servidor publicado com machineKey fixa transforma vazamento em execução de código.

**"O exploit já é público?"** No dia da divulgação, não era: os pesquisadores seguraram o código pra dar tempo de corrigir. Mas o writeup técnico saiu no mesmo dia. Planeje como se o código fosse sair na semana seguinte.

**"Atualizei. Acabou?"** Se o servidor ficou exposto antes do patch e tem machineKey fixa, troque a machineKey e as senhas das connection strings. O patch fecha o vazamento, mas não desfaz o que já vazou.

**"Estação de trabalho precisa de patch urgente?"** Entra no ciclo normal. O risco desse bug está em quem serve HTTP/2 pra rede.

## Antes de dizer que está tratado

- [ ] Consultas `DeviceTvm*` rodadas no Advanced hunting, não no Sentinel
- [ ] Lista crua filtrada pra servidor, com `startswith` e não `has`
- [ ] Inventário de IIS conferido **e** w3wp dos últimos 30 dias (os dois, não um só)
- [ ] App pools lidos e servidores separados em faixas
- [ ] Dono de cada aplicação da primeira faixa perguntado sobre machineKey fixa
- [ ] Workaround combinado onde a janela demora
- [ ] Cobertura do log do IIS comparada com a lista de servidores
- [ ] Conclusão escrita com o limite

E a conclusão, em vez de "não fomos afetados":

> Os servidores IIS sem o patch foram identificados e priorizados. Nos servidores que enviam log do IIS ao SIEM, não encontrei o padrão de exploração nos últimos 14 dias. Nos demais, a análise não permite afirmar nem descartar tentativa.

## O que eu levo disso

- Nota da MSRC e demonstração do pesquisador são leituras diferentes da mesma falha. Leia as duas.
- `DeviceTvm*` no Sentinel volta vazio sem erro. Vazio ali não é resposta.
- `has` procura palavra inteira. `WindowsServer2019` é uma palavra.
- Inventário de software diz o que está instalado. Processo diz o que está rodando. Pra esse tipo de CVE, vale o segundo.
- O nome do app pool é a melhor pista de prioridade que existe no Defender e quase ninguém olha.
- Hunting sem log é só uma consulta bonita.

## Referências

- [CVE-2026-145705: HTTP.sys Information Disclosure Vulnerability](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) (Microsoft Security Update Guide)
- [iis2bleed: HTTP/2 range over-read in http.sys](https://iis2bleed.com/) (HWG Sababa e Equixly)
- [Customer guidance for SharePoint vulnerability CVE-2025-53770](https://www.microsoft.com/msrc/blog/2025/07/customer-guidance-for-sharepoint-vulnerability-cve-2025-53770) (MSRC Blog)
