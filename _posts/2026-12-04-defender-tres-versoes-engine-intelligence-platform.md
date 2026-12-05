---
title: "Engine, intelligence e platform: as três versões do Defender que ninguém explica"
description: "O que é cada versão do painel de saúde do Microsoft Defender Antivirus, por onde cada uma chega e como saber se a máquina tá atrasada de verdade."
date: 2026-12-04 20:30:00 -0300
categories: [Na prática, Defender]
tags: [defender for endpoint, defender antivirus, configuration manager, intune, kql, powershell]
media_subpath: /assets/img/posts/defender-tres-versoes-engine-intelligence-platform
image:
  path: capa.webp
  alt: "Escudo azul sorridente recebendo uma vacina de uma enfermeira, com um motor brilhando no peito e uma armadura roxa nova numa arara ao lado, entregue numa caixa separada (imagem ilustrativa gerada por IA)"
---

Alguém abre o painel de saúde do Defender, vê três números de versão e uma barra gigante chamada "Other". Dois minutos depois chega a pergunta: "o parque tá desatualizado?". Ninguém sabe responder direito, porque ninguém nunca explicou que aquilo são três coisas diferentes.

## O cenário

O painel é o **Device health**, na aba **Microsoft Defender Antivirus health**. No portal do Defender (security.microsoft.com): **Relatórios > Device health**. Ele mostra três cartões de versão lado a lado: engine, security intelligence e platform. Cada um com uma lista de versões e uma contagem de máquinas.

![Aba Microsoft Defender Antivirus health do relatório Device health](aba-antivirus-health.webp){: width="1658" height="735" }
_Aba Microsoft Defender Antivirus health, com os cartões de versão. Imagem: Microsoft Learn, licença CC BY 4.0._

As perguntas que aparecem em reunião costumam ser estas: qual dos três é a vacina, por que tem tanta máquina em "Other", e se a regra que atualiza a vacina também atualiza o resto.

## As três peças

São três componentes do Microsoft Defender Antivirus, com ritmos e caminhos diferentes. **Duas delas chegam no mesmo pacote**, o KB2267602. A terceira vem sozinha, no KB4052623.

![As três versões do Defender e por onde cada uma chega](tres-pecas.svg){: width="900" height="470" }
_Referência genérica. O caminho real depende da configuração de cada ambiente._

| Peça | O que é | Versão | Ritmo | Pacote |
|---|---|---|---|---|
| **Security intelligence** | A vacina: as definições de ameaças | 1.4xx.xxx.0 | Várias vezes por dia | KB2267602 |
| **Engine** | O motor que lê a vacina e faz a verificação | 1.1.xxxxx.x | Mensal | KB2267602 (vem junto com a vacina) |
| **Platform** | O programa em si: serviço, cliente, interface | 4.18.xxxxx.x | Mensal, liberada em fases | KB4052623 (pacote próprio) |

A documentação da Microsoft deixa duas coisas claras. **O engine vem junto com a atualização de security intelligence**, no ciclo mensal. E a plataforma é uma atualização mensal à parte, liberada em fases. Por isso é comum ver mais de um pacote dela no WSUS ao mesmo tempo.

> A vacina pode estar em dia com a plataforma de três meses atrás. São atualizações separadas, e uma não garante a outra.
{: .prompt-danger }

## Como fazer

### 1. Ver as três versões numa máquina (PowerShell)

Se você nunca abriu o PowerShell:

1. Clique no botão **Iniciar** do Windows.
2. Digite **PowerShell**.
3. Abra o **Windows PowerShell**.
4. Cole o comando abaixo e aperte **Enter**.

```powershell
Get-MpComputerStatus |
  Format-List AntivirusSignatureVersion,
              AntivirusSignatureLastUpdated,
              AMEngineVersion,
              AMProductVersion
```

Saída real de uma máquina de teste:

```
AntivirusSignatureVersion     : 1.463.606.0
AntivirusSignatureLastUpdated : 12/4/2026 12:30:19 PM
AMEngineVersion               : 1.1.26100.4
AMProductVersion              : 4.18.26100.4
```

| Linha | Peça |
|---|---|
| `AntivirusSignatureVersion` | Security intelligence (a vacina) |
| `AntivirusSignatureLastUpdated` | Quando a vacina foi atualizada nessa máquina |
| `AMEngineVersion` | Engine |
| `AMProductVersion` | Platform |

### 2. Comparar com a versão mais recente

Versão sozinha não diz nada. Precisa comparar com a última que a Microsoft publicou:

| Sistema | Onde consultar a versão atual |
|---|---|
| **Windows** | [Latest security intelligence updates](https://www.microsoft.com/en-us/wdsi/defenderupdates): mostra a última security intelligence, engine e platform, com data e hora |
| **Windows (histórico mensal)** | [Microsoft Defender Antivirus security intelligence and product updates](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-updates): cada versão mensal de engine e platform, com a fase de suporte |
| **macOS e Linux** | [Microsoft Defender for Endpoint releases](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-endpoint-releases): versões dos últimos seis meses de cada sistema |

No dia em que tirei a saída acima, a página da Microsoft mostrava engine 1.1.26100.4 e platform 4.18.26100.4. A máquina de teste batia nas duas, e a vacina dela era de poucas horas antes. **Máquina em dia nas três peças.**

> Guarde a página de security intelligence nos favoritos. É a régua pra qualquer versão que aparecer no painel ou no PowerShell.
{: .prompt-tip }

### Teste com a sua máquina

Cole aqui a saída do comando do passo 1. O decodificador separa as três peças, compara com as versões mais recentes da Microsoft e calcula a idade da vacina pelas duas réguas: a do relatório e a da sua empresa.

{% include defender-versoes.html %}
_Cole a saída ou clique num exemplo. A referência é buscada todo dia na página da Microsoft e dá pra editar. Nada do que você cola sai do seu navegador._

### 3. Ler o painel sem cair na barra "Other"

O cartão de security intelligence mostra só as versões mais recentes e joga o resto em "Other". Como a vacina sai várias vezes por dia, a maioria das máquinas tá numa versão de poucas horas antes. **Barra grande em "Other" não quer dizer parque atrasado.** O botão "View full report" abre a lista completa:

![Relatório completo das versões de security intelligence](relatorio-completo-intelligence.webp){: width="1035" height="653" }
_O "View full report" abre a distribuição completa por versão. Imagem: Microsoft Learn, licença CC BY 4.0._

O relatório tem o próprio critério de "em dia" e "desatualizado". Ele está na documentação da Microsoft:

| Peça | Em dia | Desatualizado | Sem dado ("Unknown") |
|---|---|---|---|
| **Security intelligence** | Publicada há 7 dias ou menos | Publicada há mais de 7 dias | Máquina sem contato com o Defender há mais de 7 dias |
| **Engine** | Igual ou acima da última versão mensal | Abaixo da última versão mensal, passados 3 dias da liberação | Máquina sem contato com o Defender há mais de 7 dias |
| **Platform** | Igual ou acima da última versão mensal | Abaixo da última versão mensal, passados 3 dias da liberação | Máquina sem contato com o Defender há mais de 7 dias |

**Esses 7 dias são a régua do relatório da Microsoft, não uma regra pra sua empresa.** Cada ambiente define o próprio limite. Já usei 4 dias num aviso diário e 2 dias numa remediação automática. Quanto menor o limite, mais cedo você vê o problema.

> O relatório chama de "em dia" uma vacina de 6 dias. Se a sua política diz 3, o painel vai te mostrar verde onde você tem vermelho.
{: .prompt-warning }

Pra ver máquina por máquina, a lista de detalhes deixa escolher as colunas. As mais úteis são "Security intelligence up to date", "Security intel publish time", "Engine up to date", "Platform up to date" e "Last seen":

![Colunas personalizadas no detalhe do Microsoft Defender Antivirus](colunas-personalizadas.webp){: width="1060" height="657" }
_Customize columns no detalhe do relatório. Imagem: Microsoft Learn, licença CC BY 4.0._

![Detalhe com as colunas de status de atualização](detalhes-em-dia.webp){: width="911" height="656" }
_Lista com publish time e status de cada peça. Imagem: Microsoft Learn, licença CC BY 4.0._

### 4. Medir a idade da vacina no parque inteiro (Advanced Hunting)

O painel responde com a régua de 7 dias. Pra usar a régua da sua empresa, a saída é o Advanced Hunting, no portal do Defender: **Investigação e resposta > Caça > Busca avançada** (em inglês, Hunting > Advanced hunting).

O Defender avalia cada máquina contra uma lista de configurações recomendadas. Uma delas, de código `scid-2011`, é a de manter as definições do antivírus atualizadas. O resultado dessa avaliação traz, pra cada máquina, a versão e a data da vacina. É de lá que a consulta tira os dados.

Troque o `7` da primeira linha pelo limite da sua empresa:

```kql
let LimiteDias = 7;
DeviceTvmSecureConfigurationAssessment
| where Timestamp > ago(30d) and ConfigurationId == "scid-2011" and isnotnull(Context)
| summarize arg_max(Timestamp, Context) by DeviceId, DeviceName
| extend Dados = parse_json(Context)
| extend Versao = tostring(Dados[0][0]), DataVacina = todatetime(tostring(Dados[0][2]))
| extend Dias = toint((now() - DataVacina) / 1d)
| summarize Maquinas = count() by Situacao = iff(Dias > LimiteDias, "Atrasada", "Em dia")
```

Resultado de exemplo (valores inventados):

| Situacao | Maquinas |
|---|---|
| Em dia | 5.130 |
| Atrasada | 70 |

Essa é a resposta pra pergunta "o parque tá desatualizado?", com a régua da sua empresa. Pra ver quem são as atrasadas, troque a última linha por:

```kql
| where Dias > LimiteDias
| project DeviceName, Versao, DataVacina, Dias
| sort by Dias desc
```

Uma ressalva: essa avaliação não é em tempo real. Ela é atualizada algumas vezes por dia, então a data pode ficar umas horas atrás da máquina.

### 5. Descobrir por onde cada peça chega no seu ambiente

A vacina e o engine chegam juntos, por qualquer fonte da ordem de atualização da máquina. Testar fonte por fonte é o caminho mais rápido pra achar a que quebrou. Mostrei como em [Defender sem atualizar: o fallback de assinatura que existe na política e não acontece na máquina](/posts/defender-sem-atualizar-fallback-de-assinatura/), com os scripts de detecção e remediação pro Intune.

A plataforma chega pelos canais de atualização do Windows (Windows Update, WSUS, ConfigMgr, catálogo do Microsoft Update), pela fonte de security intelligence da Microsoft (o antigo MMPC) e por pasta compartilhada. Um detalhe que pega muita gente no ConfigMgr: quando a Microsoft passou a publicar a plataforma por esses canais, ela saiu na classificação **Definition Updates**. Então a regra automática (ADR) que aprova a vacina pode trazer a plataforma junto. Vale abrir o grupo de updates da regra e conferir quais KBs estão lá dentro, em vez de confiar no nome da regra.

> Regra chamada "Engine" não garante que atualiza o engine. Abra o grupo de updates e leia os KBs.
{: .prompt-info }

## Falsos positivos comuns

| O que aparece | O que costuma ser |
|---|---|
| "Other" enorme no cartão de security intelligence | Várias versões por dia, não atraso |
| Engine ou plataforma nova em poucas máquinas | Liberação em fases. Nos primeiros dias só uma parte pega a versão nova, e o resto ainda tá na carência de 3 dias |
| Máquina formatada com vacina de anos atrás | A imagem de instalação traz a vacina da época em que foi montada. A máquina nasce com ela até a primeira atualização |
| Máquina com versão antiga e "Last seen" velho | Máquina desligada. Passou de 7 dias sem contato, o relatório marca "Unknown" |

## A pergunta que muda tudo

Em vez de "qual a versão?", pergunte **"há quantos dias essa vacina foi publicada, e há quantos dias a máquina não fala com o Defender?"**. As duas respostas juntas dizem se é problema de atualização, de máquina desligada ou de máquina nova.

## Perguntas que costumam aparecer

**Quantas das três peças vêm no KB2267602?**
Duas: a security intelligence e o engine. A plataforma vem no KB4052623.

**A remediação que força a vacina também atualiza a plataforma?**
Não conte com isso. A remediação mede só a idade da vacina, e é isso que ela corrige. A plataforma tem pacote próprio, o KB4052623, e precisa ser acompanhada pela versão.

**Atualizar a vacina atualiza o Windows?**
Não. Nenhuma das três peças mexe em patch do sistema operacional.

**Qual cartão olhar primeiro?**
O de modo do antivírus. Máquina com o Defender passivo ou desligado não se protege, esteja na versão que estiver. O "4 more" abre os outros modos:

![Modos do antivírus no cartão Antivirus mode](modo-antivirus.webp){: width="587" height="634" }
_Cartão Antivirus mode com os modos Active, Passive, EDR block mode, Disabled, Passive Audit e Other. Imagem: Microsoft Learn, licença CC BY 4.0._

**Versão antiga de plataforma ainda é suportada?**
A Microsoft mantém uma lista das versões mensais com a fase de suporte de cada uma. As mais antigas aparecem como "suporte técnico de atualização" apenas, ou seja, servem pra subir de versão, não pra ficar.

## Antes de dizer que está em dia

- O cartão de modo do antivírus não tem máquinas passivas ou desligadas sem explicação.
- A idade da vacina tá dentro do limite que a sua empresa definiu, não só da régua de 7 dias do relatório.
- Engine e plataforma estão na última versão mensal ou dentro da carência de 3 dias.
- Você sabe qual regra ou política entrega cada peça, olhando os KBs, não o nome.
- As máquinas em "Unknown" foram explicadas (desligadas, descartadas ou com problema de sensor).

A conclusão honesta fica assim: "a vacina tá em dia em X% das máquinas ativas, pelo nosso limite de N dias, e Y máquinas estão sem contato há mais de 7 dias". Sem a segunda metade, a frase promete mais do que mostra.

## O que eu levo disso

- São três peças. Versão de uma não diz nada sobre as outras.
- "Other" é tamanho de lista, não atraso.
- A régua de 7 dias é do relatório. A sua pode ser outra.
- Nome de regra de deploy não é documentação. Os KBs dentro dela são.

## Referências

- [Device health, Microsoft Defender Antivirus health report](https://learn.microsoft.com/en-us/defender-endpoint/device-health-microsoft-defender-antivirus-health) (Microsoft Learn)
- [Latest security intelligence updates for Microsoft Defender Antivirus](https://www.microsoft.com/en-us/wdsi/defenderupdates) (Microsoft Security Intelligence)
- [Microsoft Defender Antivirus security intelligence and product updates](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-updates) (Microsoft Learn)
- [Microsoft Defender Antivirus updates: previous versions for technical upgrade support only](https://learn.microsoft.com/en-us/defender-endpoint/msda-updates-previous-versions-technical-upgrade-support) (Microsoft Learn)
- [Microsoft Defender for Endpoint releases](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-endpoint-releases) (Microsoft Learn)
- [Monthly antimalware platform updates for Windows Defender](https://techcommunity.microsoft.com/blog/configurationmanagerblog/monthly-antimalware-platform-updates-for-windows-defender/274982) (Microsoft Tech Community)
- [Manage the sources for Microsoft Defender Antivirus protection updates](https://learn.microsoft.com/en-us/defender-endpoint/manage-protection-updates-microsoft-defender-antivirus) (Microsoft Learn)

_Prints do relatório Device health: Microsoft Learn, licença CC BY 4.0._
