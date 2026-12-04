---
title: "Como classificar vulnerabilidades sem se perder na nota CVSS"
description: "A nota CVSS é só o começo. Veja como juntar exploração, exposição e criticidade do ativo pra decidir o que corrigir primeiro, com KQL no Defender."
date: 2026-12-03 22:30:00 -0300
categories: [Na prática, Defender]
tags: [vulnerability-management, cvss, defender, kql, priorizacao, iniciantes]
media_subpath: /assets/img/posts/como-classificar-vulnerabilidades
image:
  path: capa.webp
  alt: "Recrutador de terno numa videochamada pergunta como você classifica Vulnerability Management, e o analista trava (imagem ilustrativa gerada por IA)"
---

O recrutador pergunta: "Como você classifica vulnerabilidades?". Você faz isso todo dia. Faz até dormindo. E na hora a cabeça dá tela azul, porque no automático a gente guarda o resultado e esquece o caminho.

Aí sobra a dúvida: respondo na teoria ou na prática? Eu vou nas duas. Na teoria, vulnerabilidade sem contexto é que nem criança sem recreio: tem nota, mas ninguém sabe o que ela vai aprontar.

## O cenário

A pergunta chega de várias formas. "Como você classifica as vulnerabilidades?" numa entrevista. "O que a gente corrige primeiro?" numa reunião. "Isso aqui é crítico mesmo?" num chamado.

Quem está começando costuma responder com a nota, e quem já está no automático também. Nota alta, corrige primeiro. Faz sentido, mas a nota responde só **uma** pergunta: quão grave é a falha em tese. Ela não sabe se alguém está usando aquilo contra empresas como a sua, nem se o servidor afetado está na internet ou trancado num canto da rede.

## Na teoria: a nota CVSS

O CVSS dá uma nota de 0 a 10 pra cada vulnerabilidade. A faixa da versão 4.0 é esta:

| Classe | Nota CVSS |
|---|---|
| Baixa | 0.1 a 3.9 |
| Média | 4.0 a 6.9 |
| Alta | 7.0 a 8.9 |
| Crítica | 9.0 a 10.0 |

Isso é a **nota base**: mede a gravidade técnica da falha em comparação com outras falhas. O próprio padrão do FIRST diz que dá pra combinar o CVSS com outros fatores que ficam fora dele pra ranquear e decidir o que corrigir. Ou seja, a nota é entrada da decisão, não a decisão.

> Nota base é gravidade da falha. Prioridade é gravidade da falha **no seu ambiente, hoje**.
{: .prompt-info }

## Da nota à prioridade

![Da nota CVSS à prioridade, passando pelas cinco perguntas de contexto](da-nota-a-prioridade.svg){: width="900" height="340" }

Depois da nota, eu faço cinco perguntas:

1. **Tem exploração ativa?** Existe exploit público, ou o fabricante diz que já estão explorando? A lista KEV da CISA reúne as falhas confirmadas como exploradas na prática, e a CISA recomenda tratar o que está nela como prioridade máxima. Outro dado útil é o EPSS, que estima a chance de uma CVE ser explorada nos próximos 30 dias.
2. **Está exposto?** Servidor voltado pra internet pesa muito mais que estação atrás de três camadas de rede.
3. **O ativo importa?** Controlador de domínio, servidor de arquivos, máquina de quem aprova pagamento. Mesma falha, impacto diferente.
4. **Tem patch?** Se não tem, a pergunta vira mitigação: desligar o recurso, bloquear a porta, aplicar uma regra.
5. **Tem controle compensatório?** Segmentação, WAF, EDR bloqueando o comportamento. Ele **reduz** a urgência. Não zera, e precisa estar comprovado, não suposto.

Um exemplo inventado pra fixar:

| Vulnerabilidade | Nota | Exploração | Exposição | Ativo | Prioridade |
|---|---|---|---|---|---|
| A | 9.8 | nenhuma conhecida | interna, isolada | laboratório | Normal (janela) |
| B | 7.5 | explorada (KEV) | internet | servidor de e-mail | **Urgente** |
| C | 5.3 | exploit público | interna | estação comum | Normal |

A vence na nota. B vence na vida real.

> Nota alta sem exploração e sem exposição pode esperar a janela. Nota média explorada na internet não pode.
{: .prompt-warning }

## O prazo (SLA) por classe

Depois de classificar, cada classe ganha um prazo. Não existe número universal, cada empresa define o seu. Um modelo comum, **só de exemplo**:

| Prioridade | Prazo de exemplo |
|---|---|
| Urgente (explorada, exposta) | dias, com mitigação imediata |
| Alta | até 15 dias |
| Normal | até 30 a 60 dias |
| Baixa | próxima janela de manutenção |

O que importa é ter o prazo escrito, aprovado pela gestão e com exceção formal: se algo não vai cumprir, alguém assina o risco.

## O processo inteiro

Classificar é um pedaço do ciclo:

1. **Inventariar**: sem saber o que existe, não dá pra proteger. Inventário incompleto é o primeiro buraco.
2. **Avaliar**: o scanner ou o Defender Vulnerability Management lista as falhas.
3. **Priorizar**: as cinco perguntas acima.
4. **Corrigir**: patch, mitigação ou exceção documentada.
5. **Verificar**: reescanear. Patch instalado não é patch efetivo até o painel confirmar.
6. **Reportar**: o que fechou, o que ficou, e por quê.

## Na prática: como fazer no Defender

No Defender XDR, o Advanced Hunting tem duas tabelas que ajudam. A `DeviceTvmSoftwareVulnerabilities` traz as falhas por dispositivo, e a `DeviceTvmSoftwareVulnerabilitiesKB` traz os dados da CVE: nota CVSS e se existe exploit público. Dois cuidados: a `CvssScore` vem como texto, então converta antes de comparar. E essas tabelas existem no Defender XDR, não no Sentinel.

Primeiro, o que é grave **e** tem exploit público, contado por quantos dispositivos:

```kql
let CvesComExploit = DeviceTvmSoftwareVulnerabilitiesKB
| where IsExploitAvailable == true
| where toreal(CvssScore) >= 7.0
| project CveId, CvssScore;
DeviceTvmSoftwareVulnerabilities
| join kind=inner CvesComExploit on CveId
| summarize Dispositivos = dcount(DeviceId) by CveId, SoftwareName, CvssScore
| order by Dispositivos desc
```

Por quê: junta a gravidade com a pergunta 1 (exploração). A lista que sai já está mais curta e mais honesta que "tudo que é vermelho".

Segundo, o que a Microsoft marca como zero-day:

```kql
DeviceTvmSoftwareVulnerabilities
| where tostring(CveTags) has "ZeroDay"
| project DeviceName, SoftwareName, SoftwareVersion, CveId, RecommendedSecurityUpdate
| order by DeviceName asc
```

Por quê: a coluna `CveTags` carrega marcas como `ZeroDay` e `NoSecurityUpdate`. A segunda responde a pergunta 4: sem atualização, você precisa de mitigação.

Terceiro, uma CVE específica, por versão do software:

```kql
DeviceTvmSoftwareVulnerabilities
| where CveId == "CVE-2026-00000" // troque pela CVE do aviso
| summarize Dispositivos = dcount(DeviceId) by SoftwareName, SoftwareVersion
| order by Dispositivos desc
```

Por quê: mostra **quais versões** estão afetadas e quantas máquinas em cada uma. É a base pra corrigir em ondas.

> Resultados acima são de consulta de exemplo. O CVE do último bloco é fictício, troque pelo do aviso que você está tratando.
{: .prompt-tip }

## A pergunta que muda tudo

"O painel está certo?"

Imagine uma falha zero-day num cliente de e-mail da suíte Office. O painel de vulnerabilidades mostra zero dispositivos expostos. Ótimo, certo? Só que o painel depende de a detecção reconhecer aquela falha, e uma falha recém-divulgada pode não estar mapeada ainda. Zero no painel, nesse caso, era **falso negativo**.

A saída foi consultar por versão do software (o terceiro KQL acima), descobrir o que estava abaixo da build corrigida e atualizar em ondas: um grupo piloto, depois um grupo maior, depois o resto. Conto o caso inteiro em [O Defender disse zero](/posts/o-defender-disse-zero/).

> Zero no painel não é zero no ambiente. Confirme por outra fonte (versão instalada, inventário) antes de afirmar que ninguém está exposto.
{: .prompt-danger }

## O mesmo CVSS, usado pra outra coisa

Tem um uso do CVSS que confunde quem está começando. Algumas plataformas de gestão de incidentes de SOC trazem uma calculadora de CVSS **dentro da regra de detecção**. Você clica em vetor de ataque, complexidade, privilégio e a nota sai sozinha, como na calculadora abaixo (a mesma lógica do CVSS 4.0, pra você brincar).

{% include cvss4-calc.html %}
_Calculadora de CVSS 4.0 (só as métricas base). O motor de cálculo é o oficial do FIRST. Clique nas opções e veja a nota e a severidade mudarem. O botão "Tudo em Nenhum" mostra a pegadinha: nota 0.0, regra Informativa._

Aqui a nota **não mede a gravidade de uma falha**. Ela define a severidade do incidente na fila. A plataforma não tem um campo "severidade" pra escolher, então usa a mesma tabela do começo do texto, com um extra: nota 0.0 vira Informativo.

| Nota | Severidade do incidente |
|---|---|
| 0.0 | Informativo |
| 0.1 a 3.9 | Baixa |
| 4.0 a 6.9 | Média |
| 7.0 a 8.9 | Alta |
| 9.0 a 10.0 | Crítica |

Pegadinha clássica: se você deixa tudo em "None" na calculadora, a nota fica 0.0 e a regra nasce **Informativa**. Já vi regra aparecer como Info numa plataforma e Média no Sentinel por causa disso. O N1 enxerga a severidade na fila e pega primeiro o que é mais alto, então esse detalhe muda quem atende o quê.

Na prática, os cliques são só um jeito de chegar na severidade desejada. Dá pra usar três vetores prontos, que resultam em 3.7, 5.3 e 7.3, pra bater com Baixa, Média e Alta do Sentinel, sem avaliar cada pergunta a fundo.

Fora dessa calculadora, quem usa o CVSS? Praticamente todo mundo, porque é um padrão aberto mantido pelo FIRST:

- A base de vulnerabilidades NVD publica a nota de cada CVE.
- Os boletins de segurança dos fabricantes trazem a nota de cada correção.
- Scanners como Qualys, Nessus e o Defender Vulnerability Management usam a nota.
- No PCI DSS, a varredura externa só passa se não houver vulnerabilidade com nota 4.0 ou maior.

Usar a calculadora pra dar severidade a uma **regra de detecção** é escolha da plataforma, e é incomum. O Sentinel e a maioria dos SIEMs deixam você escolher a severidade numa lista. O CVSS foi desenhado pra descrever falha de software. Perguntas como vetor de ataque ou interação do usuário nem sempre fazem sentido pra um alerta do tipo "ausência de logs".

> Nota de CVSS montada "de trás pra frente" (escolhi os cliques pra dar Média) não é avaliação de risco. Se alguém perguntar por que "integridade: baixa", a resposta honesta é que o vetor foi escolhido pra bater com a severidade combinada.
{: .prompt-warning }

Um detalhe de versão. Várias plataformas ainda usam a 3.0 na calculadora, a 3.1 é a mais comum nos boletins e a 4.0 (a da calculadora) existe desde 2023. As faixas de severidade são as mesmas nas três. Os 3.7, 5.3 e 7.3 acima são da 3.x.

## Perguntas que costumam aparecer

**CVSS ou EPSS, qual uso?** Os dois, pra coisas diferentes. CVSS diz quão grave é. EPSS estima a chance de exploração em 30 dias. O FIRST descreve o EPSS como um modelo que complementa, não que substitui a análise.

**Posso ignorar nota baixa?** Pode atrasar, não esquecer. Falha baixa, combinada com outra, vira cadeia de ataque.

**E se não tem patch?** Mitigação documentada com data de revisão. Desligar o recurso, restringir acesso, regra de bloqueio. E registrar a exceção.

**Quem decide o prazo?** A empresa. Quem executa propõe, a gestão aprova.

## Antes de dizer que está tratado

- O inventário cobre todos os ativos, inclusive os esquecidos?
- Conferi a exploração (KEV, aviso do fabricante, exploit público)?
- Sei quais ativos estão expostos na internet?
- A correção foi **verificada** depois, não só aplicada?
- Exceção tem dono, motivo e data de revisão?
- O relatório diz o que ficou de fora e por quê?

## O que eu levo disso

A nota é o começo da conversa, não o fim. Quem prioriza só pela cor da coluna corrige muito e protege pouco. Quem pergunta "explorada? exposta? importante?" corrige menos e protege mais.

E sempre vale desconfiar do painel que mostra zero.

Quanto ao recrutador, relaxa. A pergunta parecia difícil porque você faz isso há tanto tempo que já nem pensa mais.

## Referências

- [DeviceTvmSoftwareVulnerabilities (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilities-table)
- [DeviceTvmSoftwareVulnerabilitiesKB (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilitieskb-table)
- [PCI SSC, FAQ 1152: varredura externa e CVSS 4.0](https://www.pcisecuritystandards.org/faqs/1152/)
- [CVSS v4.0, especificação (FIRST)](https://www.first.org/cvss/v4.0/specification-document)
- [EPSS (FIRST)](https://www.first.org/epss/)
- [Calculadora oficial de CVSS 4.0 e código-fonte (FIRST, licença BSD)](https://github.com/FIRSTdotorg/cvss-v4-calculator)
- [Known Exploited Vulnerabilities (CISA)](https://www.cisa.gov/known-exploited-vulnerabilities)
