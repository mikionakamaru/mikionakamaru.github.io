---
title: "Agentes de IA e a regra de PowerShell codificado: antes de comemorar a queda de alerta, mede o que você calou"
description: "Claude Code, Copilot e Codex disparam regra de Base64 o dia inteiro. Como cortar o ruído sem cegar o SOC, e a consulta que mostra o que a regra deixou passar."
date: 2026-12-08 09:00:00 -0300
categories: [Na prática, Sentinel]
tags: [sentinel, kql, defender for endpoint, powershell, detection engineering, ia]
media_subpath: /assets/img/posts/agente-de-ia-e-a-regra-de-powershell-codificado
image:
  path: capa.webp
  alt: "Robô simpático digitando num notebook ao lado de uma sirene vermelha piscando, enquanto um analista cansado segura uma lupa sobre um vulto que passa por baixo da luz (imagem ilustrativa gerada por IA)"
---

A regra de PowerShell codificado sempre foi a amiga barulhenta do SOC. Aí os devs instalaram agente de IA no notebook e ela virou sirene de carro alarme: dispara a cada comando que o agente analisa. Alguém mexe na regra, a fila cai de cem pra oito por dia e todo mundo comemora. Eu também comemoraria. Depois de rodar uma consulta.

## O cenário

O pedido chega do jeito de sempre: "essa regra tá no topo dos falsos positivos, dá pra arrumar?". A regra procura `powershell.exe` com `-EncodedCommand` (ou `-enc`, `-ec`, `-e`). Faz sentido ter: comando codificado é técnica clássica de esconder o que roda ([MITRE T1027.010](https://attack.mitre.org/techniques/T1027/010/)).

O problema novo é que agente de IA de programação também usa. Decodificando o Base64, dá pra ver o que é: o Claude Code abre um PowerShell com um script codificado que analisa o comando antes de executar. Codex e Copilot também aparecem, cada um no seu formato. Com algumas dezenas de devs usando essas ferramentas, pode dar centenas de eventos por dia, todos com cara de ataque.

> Comando codificado de agente de IA não é ataque. Mas é exatamente o mesmo formato que o ataque usa. A regra não tem como saber a diferença sem você ensinar.
{: .prompt-info }

## O ambiente típico

![Cadeia do agente de IA até a fila do SOC](cadeia.svg){: width="900" height="300" }
_Diagrama de referência. O trecho em Base64 é ilustrativo._

Notebook de dev com agente de IA instalado, EDR coletando criação de processo, SIEM com uma regra agendada (ou NRT) em cima da tabela de processos. Nada de exótico. É o que qualquer empresa que liberou ferramenta de IA pros devs já tem hoje.

## Como fazer

Antes do passo a passo, vale saber em qual modelo de regra você está.

![Três modelos de regra: lista de exceção, lista de indicador e combinado](tres-modelos.svg){: width="900" height="420" }
_Diagrama de referência._

Quase toda revisão dessa regra cai num destes:

1. **Lista de exceção.** Alerta tudo, menos o que você provou que é legítimo. Barulhento no começo, mas o desconhecido sempre alerta.
2. **Lista de indicador.** Decodifica e só alerta se aparecer algo da lista de "coisas ruins": `iex`, `DownloadString`, `amsi`, `lsass`, pai suspeito como `winword.exe`. A fila esvazia na hora.
3. **Combinado.** Exceção estreita pro que é conhecido, e o indicador não filtra nada: decide só a severidade.

O modelo 2 é o mais tentador. **E é o único em que o que sumiu da fila some também da sua visão.**

As consultas abaixo rodam no Advanced Hunting do Defender XDR. No Sentinel, troque `Timestamp` por `TimeGenerated`.

### 1. Decodifique e olhe quem está gerando o barulho

Antes de mexer em qualquer coisa, decodifique o Base64 na própria consulta e agrupe por pai, avô e começo do texto.

```kql
let EncRegex = @'(?i)\s[-/]e(?:c|n[a-z]*)?\s+["'']?([A-Za-z0-9+/=]{20,})';
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| extend Enc = extract(EncRegex, 1, ProcessCommandLine)
| where isnotempty(Enc)
| extend Decodificado = replace_string(base64_decode_tostring(Enc), "\u0000", "")
| extend Inicio = substring(trim(@"\s+", Decodificado), 0, 60)
| summarize Eventos = count(), Maquinas = dcount(DeviceName), Exemplo = take_any(substring(Decodificado, 0, 300))
    by Pai = tolower(InitiatingProcessFileName), Avo = tolower(InitiatingProcessParentFileName), Inicio
| order by Eventos desc
```

Dois detalhes que pegam muita gente:

- O `-EncodedCommand` espera texto em **UTF-16LE** ([Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe)). O `base64_decode_tostring()` devolve UTF-8, então sai uma letra, um caractere nulo, outra letra. O `replace_string(..., "\u0000", "")` resolve pra texto ASCII.
- Se o script tiver acento, o decode **volta vazio**. A função retorna nulo quando o resultado não é UTF-8 válido ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/base64_decode_tostringfunction)).

> Falha de decode nunca pode virar "ignora". Atacante que descobre isso coloca um acento no comentário do script e some da sua regra.
{: .prompt-danger }

Exemplo do que costuma aparecer (dados inventados):

| Pai | Avô | Começo do decodificado | Eventos |
|---|---|---|---|
| claude.exe | claude.exe | `trap{exit 1};$env:PSModulePath=...` | 9.800 |
| ccmexec.exe | services.exe | `$ErrorActionPreference = ...` | 2.100 |
| gc_worker.exe | gc_service.exe | `[Console]::OutputEncoding...` | 640 |
| explorer.exe | userinit.exe | `IEX (New-Object Net.WebClient)...` | 1 |

A última linha é a que importa. E ela só aparece porque ninguém filtrou nada ainda.

### 2. Escreva a exceção estreita

Exceção boa casa várias coisas ao mesmo tempo: processo pai, caminho onde ele foi instalado e o **texto exato** do começo e do fim do script decodificado. Se o atacante renomear o malware pra `claude.exe`, o caminho não bate. Se copiar o caminho, o texto não bate.

```kql
let AgentePasta = @'(?i)^c:\\users\\[^\\]+\\appdata\\local\\<agente>\\[0-9.]+\\<agente>\.exe$';
let InicioEsperado = @'(?s)^<começo exato do script do agente>';
let FimEsperado = @'(?s)<final exato do script do agente>$';
let EncRegex = @'(?i)\s[-/]e(?:c|n[a-z]*)?\s+["'']?([A-Za-z0-9+/=]{20,})';
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| extend Enc = extract(EncRegex, 1, ProcessCommandLine)
| where isnotempty(Enc)
| extend Decodificado = trim(@"\s+", replace_string(base64_decode_tostring(Enc), "\u0000", ""))
| extend AgenteOK = InitiatingProcessFileName =~ "<agente>.exe"
    and InitiatingProcessFolderPath matches regex AgentePasta
    and Decodificado matches regex InicioEsperado
    and Decodificado matches regex FimEsperado
| where not(AgenteOK)
```

Pra ferramenta de infraestrutura (SCCM, agente do Azure Arc, WinRS), a mesma ideia: caminho completo do executável pai **e** a conta (normalmente SYSTEM). Nunca só o nome do processo.

> Exceção por "trecho curto de Base64" ou "máquina do dev" parece prática. A primeira o atacante copia. A segunda cala justamente a máquina mais exposta da empresa.
{: .prompt-warning }

Tem uma armadilha parecida com lista de hashes conhecidos. Se a regra exclui com `ProcessCommandLine has_any (listaDeHashes)`, basta o atacante colar um desses textos como argumento extra no próprio comando. Compare por igualdade no Base64 extraído: `where Enc !in (listaDeHashes)`.

### 3. Antes de aceitar qualquer versão nova, mede o que ela cala

Essa é a consulta que eu rodo sempre que alguém propõe a lista de indicador. Ela aplica a lógica nova em 30 dias e, em vez de mostrar só o que alerta, separa o que **deixou de alertar**.

```kql
let EncRegex = @'(?i)\s[-/]e(?:c|n[a-z]*)?\s+["'']?([A-Za-z0-9+/=]{20,})';
let Indicador = @'(?i)(downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|invoke-restmethod|\biex\b|invoke-expression|reflection\.assembly|virtualalloc|amsiutils|add-mppreference|mimikatz|lsass|comsvcs|vssadmin|schtasks|frombase64string)';
let PaisSuspeitos = dynamic(["winword.exe","excel.exe","outlook.exe","mshta.exe","wscript.exe","cscript.exe","rundll32.exe","regsvr32.exe","w3wp.exe","wmiprvse.exe"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| extend Enc = extract(EncRegex, 1, ProcessCommandLine)
| where isnotempty(Enc)
| extend Decodificado = trim(@"\s+", replace_string(base64_decode_tostring(Enc), "\u0000", ""))
| extend TemIndicador = isnotempty(extract(Indicador, 1, Decodificado))
| extend PaiSuspeito = InitiatingProcessFileName in~ (PaisSuspeitos)
| extend FalhaDecode = isempty(Decodificado)
| extend Situacao = iff(TemIndicador or PaiSuspeito or FalhaDecode, "Alerta na versão nova", "Silenciado só por não ter indicador")
| summarize Eventos = count(), Maquinas = dcount(DeviceName), Exemplo = take_any(substring(Decodificado, 0, 300))
    by Situacao, Pai = tolower(InitiatingProcessFileName), Avo = tolower(InitiatingProcessParentFileName)
| order by Situacao asc, Eventos desc
```

Use a lista de indicadores e de pais **da regra que você está revisando**, não a minha. O ponto é rodar a lógica dela contra o histórico.

Exemplo de leitura (dados inventados):

| Situação | Pai | Eventos | O que é |
|---|---|---|---|
| Alerta na versão nova | claude.exe | 140 | agente de IA num formato que a exceção não conhece |
| Alerta na versão nova | node.exe | 9 | outro agente de IA |
| Silenciado | cmd.exe ← winrshost.exe | 40.000 | consulta remota de hostname |
| Silenciado | ccmexec.exe | 25.000 | SCCM |
| Silenciado | gc_worker.exe | 6.000 | Azure Arc |
| Silenciado | python.exe | 12 | ? (abrir um por um) |

As três linhas grandes de silenciado são infraestrutura. Ótimo, mas elas deviam sair por exceção estreita, e não porque calhou de não ter indicador. **A linha de 12 eventos é a que você tem que abrir um por um.**

### 4. Confira o que ficou fora da lista

Lista de indicador sempre esquece alguma coisa. Na última revisão que fiz, estes passavam calados:

| Ficou fora da lista | Por que importa |
|---|---|
| `curl`, `wget` | no Windows PowerShell 5.1 são apelidos do `Invoke-WebRequest` ([Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/invoke-webrequest?view=powershell-5.1)): download sem a palavra "download" |
| `certutil`, `bitsadmin`, `HttpClient` | download por outro caminho |
| `Unprotect` / `ProtectedData` | leitura de segredo protegido pelo DPAPI |
| `Invoke-Command`, `Enter-PSSession`, `Win32_Process Create` | execução remota e movimento lateral |
| `New-Service`, `net user`, `net localgroup` | persistência e conta nova |
| `wevtutil`, `Clear-EventLog` | apagar rastro |
| pai `explorer.exe` | atalho `.lnk` de phishing aberto pelo usuário |
| pai navegador, `onenote.exe`, `wsmprovhost.exe` | anexo, nota e sessão remota |

Dá pra ir aumentando a lista pra sempre. Ou dá pra parar de usar a lista como filtro.

### 5. O agente muda de formato, e às vezes usa dois ao mesmo tempo

Esse me pegou de surpresa. O analisador de comando do Claude Code aparecia em **dois formatos ao mesmo tempo, nas mesmas versões**: um com o script dentro de um bloco `$parseScript={...}` e outro sem. A exceção reconhecia só o primeiro. O segundo era a maior parte do que ainda alertava.

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName =~ "claude.exe"
| extend Enc = extract(@'(?i)\s[-/]e(?:c|n[a-z]*)?\s+["'']?([A-Za-z0-9+/=]{20,})', 1, ProcessCommandLine)
| where isnotempty(Enc)
| extend D = replace_string(base64_decode_tostring(Enc), "\u0000", "")
| extend Versao = extract(@'claude-code[\\-]([0-9]+\.[0-9]+\.[0-9]+)', 1, InitiatingProcessFolderPath)
| extend Formato = iff(D has "$parseScript", "com $parseScript", "sem $parseScript")
| summarize Eventos = count(), Maquinas = dcount(DeviceName), Versoes = make_set(Versao), Inicio = take_any(substring(D, 0, 200))
    by Formato
```

Troque o nome do processo e o marcador pro agente que você tiver. A ideia é a mesma: **toda exceção de agente de IA precisa de uma consulta que mostre se o formato mudou**, e alguém tem que rodar essa consulta a cada atualização grande da ferramenta.

> Agenda uma revisão mensal da exceção de agente de IA. Essas ferramentas saem com versão nova toda semana.
{: .prompt-tip }

### 6. Use o indicador pra severidade, não pra filtro

O modelo combinado fica assim no fim da consulta da regra:

```kql
| extend Severidade = iff(TemIndicador or PaiSuspeito or FalhaDecode, "High", "Medium")
```

No Sentinel, no assistente da regra, use a personalização dos detalhes do alerta (Alert details) e mapeie `AlertSeverity` pra coluna `Severidade`. Valor vazio ou fora de Informational/Low/Medium/High volta pra severidade padrão da regra ([Microsoft Learn](https://learn.microsoft.com/en-us/azure/sentinel/customize-alert-details)).

O N1 olha o High primeiro. O Medium continua lá. Nada some.

## Falsos positivos comuns

Fora os agentes de IA, quase todo ambiente tem estes:

- **SCCM (`ccmexec.exe`)** rodando scripts de inventário e de conformidade.
- **Azure Arc / Guest Configuration (`gc_service.exe`, `gc_worker.exe`)** aplicando política.
- **WinRS (`winrshost.exe` → `cmd.exe`)** de ferramenta de gerência que pergunta o hostname de centenas de máquinas.
- **Scanner de vulnerabilidade** com conta própria.
- **Scripts de fabricante** consultando BIOS via WMI.
- **Extensões do VS Code** e o daemon dos agentes, que mudam de pasta conforme o jeito que foram instalados (instalador, npm, extensão).

Todos saem por exceção estreita: caminho, conta e, quando der, o comando exato.

## A pergunta que muda tudo

A pergunta não é "quantos alertas caíram?". É: **"se um atacante rodar um comando codificado sem nenhuma palavra da lista, a partir do Explorer, essa regra vê?"**. Se a resposta for não, a regra ficou mais quieta, não melhor.

## Perguntas que costumam aparecer

**Não dá pra simplesmente excluir o executável do agente de IA?** Dá, e é o jeito mais rápido de criar um ponto cego. Qualquer coisa pode se chamar `claude.exe`. E o próprio agente pode ser usado pra rodar comando malicioso se alguém colar o prompt errado. A exceção tem que olhar o que ele rodou, não só quem rodou.

**E quando o dev instala o agente por outro caminho (npm, extensão, instalador)?** Cada jeito de instalar põe o executável numa pasta diferente. Rode a consulta do passo 1 filtrando pelo nome do agente e liste todas as pastas antes de escrever a exceção. Pasta nova que aparecer depois cai no alerta, que é o comportamento certo.

**Então a lista de indicador é inútil?** Não. Ela é ótima pra dizer o que olhar primeiro. O problema é usar ela pra decidir o que some. Por isso, no modelo combinado, ela vira severidade.

**A regra vai voltar a ficar barulhenta?** Um pouco, no Medium. Mas é barulho que você conhece e consegue ir tirando com exceção estreita, um grupo de cada vez, com a consulta do passo 3 mostrando o efeito.

## Antes de dizer que a regra está boa

- [ ] Rodei a consulta de "o que silencia" em pelo menos 30 dias.
- [ ] Cada grupo silenciado grande tem dono e explicação.
- [ ] Os grupos pequenos silenciados foram abertos um por um.
- [ ] Falha de decode alerta.
- [ ] Exceção de agente de IA exige caminho, pai e texto exato.
- [ ] Lista de hashes compara por igualdade, não por `has_any`.
- [ ] Tem uma revisão agendada pra exceção de agente de IA.

E na conclusão pro cliente, escrevo o limite junto: "nos últimos 30 dias, nada malicioso foi silenciado pela versão nova; a lista de indicadores não cobre X e Y, por isso a proposta mantém esses casos alertando com severidade média".

## O que eu levo disso

Queda de alerta não mede qualidade de regra. Toda regra que filtra por lista de coisas ruins precisa de uma consulta que mostre o que passou. E agente de IA de programação virou parte do ambiente: entra no inventário de exceções, com revisão marcada, como qualquer outra ferramenta de TI.

## Referências

- [about_PowerShell_exe, parâmetro -EncodedCommand (Microsoft Learn)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe)
- [Invoke-WebRequest no Windows PowerShell 5.1, seção de aliases (Microsoft Learn)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/invoke-webrequest?view=powershell-5.1)
- [base64_decode_tostring() (Microsoft Learn)](https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/base64_decode_tostringfunction)
- [Customize alert details in Microsoft Sentinel (Microsoft Learn)](https://learn.microsoft.com/en-us/azure/sentinel/customize-alert-details)
- [MITRE ATT&CK T1027.010, Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)
- [MITRE ATT&CK T1059.001, PowerShell](https://attack.mitre.org/techniques/T1059/001/)
