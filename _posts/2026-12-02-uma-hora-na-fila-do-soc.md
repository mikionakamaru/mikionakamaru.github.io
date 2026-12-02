---
title: "Uma hora na fila do SOC: o alerta era benigno e o achado estava do lado"
description: "Um alerta de força bruta no firewall que não era ataque. Como provar isso em uma hora com KQL e sair da fila com o que a regra não estava vendo."
date: 2026-12-02 15:00:00 -0300
categories: [Na prática, Operação de SOC]
tags: [soc, triagem, kql, sentinel, defender for endpoint, firewall, força bruta, refinamento de regras]
media_subpath: /assets/img/posts/uma-hora-na-fila-do-soc
image:
  path: capa.webp
  alt: "Analista de SOC cansado olhando uma única barra de alerta alta no monitor, enquanto uma fila de barras pequenas se estende no escuro atrás da cadeira (imagem ilustrativa gerada por IA)"
---

Me pediram pra cobrir a fila do N1 por uma hora. "É tranquilo, só triagem." Primeiro alerta: possível força bruta no firewall. A análise automática já tinha opinião formada, em três parágrafos: provável ataque real, bloquear o IP, resetar a senha, escalar. Ela só não sabia qual era o usuário, de onde vinha nem contra o quê. Detalhes.

## O cenário

Quem já está há um tempo em engenharia de detecção ou em projeto esquece como é a fila. Cai um alerta, o relógio do SLA começa a correr e a ferramenta te entrega um resumo confiante feito por alguém que não viu o log.

O alerta era o clássico: várias falhas de autenticação do mesmo usuário, da mesma origem, em um minuto, no firewall. Dá pra fechar isso em cinco minutos de dois jeitos errados. Um é "IP interno, falso positivo, fecha". O outro é "brute force, escala". Nenhum dos dois olhou o log.

**Em uma hora dá pra fazer melhor que isso, e ainda sair com um achado que ninguém pediu.**

## O ambiente típico

Imagine um ambiente comum de médio ou grande porte:

- firewalls de próxima geração mandando log de sistema por syslog pro Microsoft Sentinel (tabela `CommonSecurityLog`);
- um servidor de gerência de rede, daqueles que fazem ping, SNMP e SSH em tudo que tem IP;
- Defender for Endpoint nos servidores, inclusive nesse;
- uma regra agendada que conta falhas de autenticação por usuário e origem, por minuto.

![Servidor de gerência conecta por SSH no firewall, o firewall manda log pro SIEM e o EDR do servidor manda a cadeia de processos](ambiente.svg){: width="900" height="400" }

O detalhe que resolve o caso está no desenho. O log do firewall diz que alguém errou a senha. Quem conta **quem foi** é o EDR da máquina de origem.

## Como fazer

A sequência abaixo é a que eu rodo. As consultas são genéricas: troque o fabricante, o IP e o texto da mensagem pelo que o seu firewall escreve.

### 1. Tire do alerta o que ele já sabe

Antes de ir pro log bruto, abra o alerta. Regra agendada do Sentinel guarda a linha que disparou dentro de `ExtendedProperties`, só que compactada.

```kql
SecurityAlert
| where TimeGenerated > ago(1d)
| where AlertName has "Brute Force"
| extend Props = parse_json(ExtendedProperties)
| extend Compactado = extract(@"\['([^']+)'\]", 1, tostring(Props.Query))
| extend Evento = todynamic(zlib_decompress_from_base64_string(Compactado))
| project TimeGenerated, AlertName, SystemAlertId, Entities, Evento
```

> O campo `Query` do alerta parece lixo em base64. É a linha que disparou a regra, compactada com zlib. `zlib_decompress_from_base64_string()` devolve o JSON com todos os campos que a regra calculou, mesmo os que não viraram entidade.
{: .prompt-tip }

No meu caso a entidade do alerta era só um IP. O JSON descompactado trazia o resto: usuário `admin`, os firewalls atingidos e a contagem por minuto.

### 2. Quem falhou, de onde e contra o quê

Agora o log. Log de sistema de firewall costuma vir com os campos estruturados vazios e tudo dentro da mensagem. Extraia com regex.

```kql
let fabricante = "NomeDoFabricante";
CommonSecurityLog
| where TimeGenerated > ago(2h)
| where DeviceVendor =~ fabricante
| where Message has "failed authentication"
| extend Usuario = extract(@"user '([^']+)'", 1, Message)
| extend Origem = extract(@"From:+ ([0-9a-fA-F\.:]+)", 1, Message)
| extend Perfil = extract(@"auth profile '([^']+)'", 1, Message)
| summarize Falhas = count(), Primeira = min(TimeGenerated), Ultima = max(TimeGenerated) by Usuario, Origem, Perfil
| order by Falhas desc
```

Resultado de exemplo (inventado):

| Usuario | Origem | Perfil | Falhas | Duração |
|---|---|---|---|---|
| admin | 192.0.2.90 | | 30 | 40 segundos |
| usuario.a | 203.0.113.45 | AD | 2 | |
| usuario.b | 192.0.2.61 | AD | 1 | |

Três leituras em uma tabela:

- **Perfil vazio** quer dizer conta local do equipamento, não usuário de diretório. Não é VPN. É a interface de gerência.
- **Origem interna.** Nada de internet.
- **Dezenas de falhas em menos de um minuto e depois silêncio.** Ninguém digita assim. É ferramenta.

As outras linhas, com uma ou duas falhas e perfil de AD, são gente errando a senha da VPN. Fora do caso.

### 3. Teve sucesso depois?

A pergunta que separa incômodo de incidente.

```kql
let fabricante = "NomeDoFabricante";
let alvoUser = "admin";
let alvoIP = "192.0.2.90";
CommonSecurityLog
| where TimeGenerated > ago(24h)
| where DeviceVendor =~ fabricante
| where Message has alvoIP or Message has strcat("user '", alvoUser, "'") or Message has strcat("User ", alvoUser)
| extend Resultado = case(Message has "failed authentication", "Falha", Message has_any ("authenticated for user", "logged in via"), "Sucesso", "Outro")
| summarize Eventos = count(), Primeiro = min(TimeGenerated), Ultimo = max(TimeGenerated) by Resultado
```

Só falha. Bom sinal, mas ainda não diz quem é.

### 4. Descubra que máquina é o IP

```kql
DeviceNetworkInfo
| where TimeGenerated > ago(7d)
| where IPAddresses has "192.0.2.90"
| summarize UltimaVez = max(TimeGenerated) by DeviceId, DeviceName
| join kind=leftouter (
    DeviceInfo
    | where TimeGenerated > ago(7d)
    | summarize arg_max(TimeGenerated, OSPlatform, DeviceType, OnboardingStatus) by DeviceId
) on DeviceId
| project UltimaVez, DeviceName, OSPlatform, DeviceType, OnboardingStatus
```

Voltou um servidor Windows com EDR. Se voltar vazio, a origem não tem agente (appliance, Linux sem cobertura) e a pergunta vai pro time de redes.

### 5. Qual processo abriu a conexão

Esse é o passo que fecha. A tabela de rede do Defender traz, junto de cada conexão, o processo, a pasta, o processo pai e a conta.

```kql
DeviceNetworkEvents
| where TimeGenerated > ago(2h)
| where DeviceName startswith "SRV-GERENCIA"
| where RemoteIP in ("198.51.100.251", "198.51.100.252")
| project TimeGenerated, ActionType, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessFolderPath, InitiatingProcessParentFileName, InitiatingProcessAccountName
| order by TimeGenerated asc
```

O que eu quero ver, e o que me faria escalar:

| Sinal | Ferramenta legítima | Hora de escalar |
|---|---|---|
| Pasta do binário | Pasta de instalação do produto | Pasta de usuário, temp, downloads |
| Processo pai | Serviço da própria ferramenta | `cmd.exe`, `powershell.exe`, sessão interativa |
| Conta | SYSTEM ou conta de serviço | Usuário logado |
| Horário | Bate com o ciclo da ferramenta | Sem padrão |

Voltou um cliente SSH de linha de comando, na pasta da ferramenta de gerência, lançado pelo serviço dela, como SYSTEM. A conexão saiu segundos antes da primeira falha no firewall.

> Comecei pela tabela de processos e os dois destinos que importavam não estavam lá. Na prática, vi criação de processo repetida faltar nessa tabela enquanto a conexão aparecia na de rede, com a linha de comando inteira. Se a cadeia de processos não fechar numa, tente na outra antes de concluir.
{: .prompt-warning }

### 6. É rotina ou novidade?

Ferramenta legítima não encerra a conversa. Falta saber se ela sempre fez isso.

```kql
let fabricante = "NomeDoFabricante";
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DeviceVendor =~ fabricante
| where Message has "failed authentication" and Message has "192.0.2.90"
| summarize Falhas = count() by bin(TimeGenerated, 1d)
| order by TimeGenerated asc
```

Trinta dias de zero e uma barra hoje. A ferramenta roda todo dia, mas nunca tinha tentado logar nesses firewalls. Alguém incluiu os equipamentos no inventário dela, ou trocou a credencial. Isso eu não vi no log: é dedução, e vai pro relatório escrito como dedução.

### 7. Agora tire o limite da regra

Aqui a hora de fila começa a pagar. Pra medir o incidente eu rodei a mesma busca sem o limite de falhas por minuto e sem filtrar a origem.

```kql
let fabricante = "NomeDoFabricante";
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DeviceVendor =~ fabricante
| where Message has "failed authentication for user 'admin'"
| extend Origem = extract(@"From:+ ([0-9a-fA-F\.:]+)", 1, Message)
| summarize Falhas = count(), Dias = dcount(bin(TimeGenerated, 1d)), Primeira = min(TimeGenerated), Ultima = max(TimeGenerated) by Origem
| order by Falhas desc
```

Resultado de exemplo (inventado):

| Origem | Falhas em 7 dias | Dias com falha | Gerou alerta |
|---|---|---|---|
| 192.0.2.180 | 64 | 7 | Não |
| 192.0.2.181 | 41 | 7 | Não |
| 192.0.2.225 | 22 | 6 | Não |
| 192.0.2.90 | 30 | 1 | Sim |

A origem do alerta nem era a que mais errava. Outras máquinas tentavam a mesma conta quase todo dia, poucas falhas por vez, há pelo menos uma semana. Nunca chegaram perto do limite.

![Barras baixas todos os dias abaixo do limite da regra e uma rajada única acima dele](limite.svg){: width="900" height="380" }

> Regra de força bruta com limite por minuto só pega quem tem pressa. Quem tenta um pouco por dia durante um mês passa por baixo, e ninguém fica sabendo.
{: .prompt-danger }

Provavelmente é outra ferramenta com credencial velha. Provavelmente. Até alguém olhar, é uma conta administrativa de firewall recebendo tentativa diária sem nenhum alerta.

## Falsos positivos comuns

Com alerta de força bruta em equipamento de rede, estes aparecem em qualquer empresa:

- **Ferramenta de gerência ou de backup de configuração** com credencial errada ou vencida. Rajada curta, horário fixo, conta de sistema.
- **Scanner de vulnerabilidade** testando credencial padrão. Vem junto com varredura de portas da mesma origem.
- **Monitoração por API ou SSH** depois de uma troca de senha que ninguém avisou.
- **Par em alta disponibilidade.** A ferramenta tenta nos dois nós e a contagem soma.
- **Administrador errando a senha.** Poucas falhas, espaçadas, e um sucesso logo depois da mesma estação.

## A pergunta que muda tudo

Não é "isso é ataque?". Essa a gente responde em vinte minutos.

É: **o que essa regra deixou de alertar?**

Todo alerta é uma amostra do que a regra enxerga. Quando você tira o limite e olha a população inteira, aparece o que ela não enxerga. Na fila ninguém faz isso, porque a fila mede alerta fechado. Só que o achado da semana quase sempre está aí.

Tem uma segunda pergunta, menor, que também muda o resultado: **com que nome eu fecho isso?**

## Perguntas que costumam aparecer

**"É interno e é ferramenta. Não é falso positivo?"**

Não. Falso positivo é a regra disparar e o fato não ter acontecido. Aqui aconteceu: dezenas de senhas erradas numa conta administrativa. O Sentinel tem a opção certa pra isso, "Benign Positive, suspicious but expected". Fechar como falso positivo joga a regra na estatística de regra ruim, e daqui a um mês alguém vai "refinar" uma detecção que estava funcionando.

**"Então cria uma exceção pro IP do servidor e pronto?"**

Eu não criaria. A causa se resolve na origem, corrigindo a credencial na ferramenta. E servidor de gerência fala com a rede inteira e ninguém estranha. É exatamente de onde você quer continuar vendo tentativa de conta administrativa.

> Exceção por IP em servidor de gerência é ponto cego permanente num lugar ótimo pra quem faz movimento lateral.
{: .prompt-danger }

**"Mas a regra precisa de ajuste?"**

Precisa, só que não é o ajuste que tira alerta. O que eu propus:

1. Igualar a janela de consulta à frequência da regra. Regra que roda a cada X minutos olhando 2X pra trás alerta duas vezes o mesmo evento.
2. Agrupar numa janela maior que um minuto. A mesma rajada vira duas detecções só porque cruzou a virada do minuto.
3. Mapear usuário e equipamento como entidades. Sem isso o analista abre o incidente sabendo só um IP.
4. Criar uma segunda condição, lenta: conta local com falha recorrente em vários dias, mesmo em volume baixo.

> Os três primeiros reduzem ruído e podem ir direto. O quarto cria alerta novo. Mostre a consulta e o volume estimado antes de ligar, senão o ganho vira reclamação.
{: .prompt-info }

## Antes de dizer que está limpo

- [ ] Usuário, origem e destino identificados no log bruto, não no resumo automático.
- [ ] Nenhuma autenticação com sucesso da conta ou da origem na janela.
- [ ] Máquina de origem identificada e com telemetria de EDR.
- [ ] Processo, pasta, processo pai e conta conferidos na conexão que gerou as falhas.
- [ ] Histórico de 30 dias olhado: rotina ou novidade.
- [ ] Mesma busca rodada sem o limite da regra.
- [ ] Classificação escolhida de propósito, e não por costume.

A conclusão sai com o limite dela. "As tentativas partiram da ferramenta X no servidor Y, sem autenticação com sucesso em 24 horas" é fato. "Parece que os equipamentos foram incluídos na ferramenta hoje" é dedução, e vai escrita assim. Quem confirma é o dono da ferramenta.

E avise a fila. Enquanto a credencial não for corrigida, o alerta volta a cada ciclo. Diga o que é o mesmo caso (mesma origem, mesmos destinos, só falha) e o que não é (outra origem, outro equipamento, ou um sucesso).

## O que eu levo disso

- Resumo automático de alerta é hipótese. Trate como a opinião de alguém que não abriu o log.
- O firewall diz que houve falha. O EDR da origem diz quem fez.
- Benigno e falso positivo são coisas diferentes, e a diferença aparece no painel de regras ruins.
- Toda vez que fechar um alerta, rode a consulta da regra sem o limite. É um minuto.
- Uma hora de fila rendeu uma proposta de melhoria com evidência. Quem escreve regra devia cobrir a fila de vez em quando.

## Referências

- [Basic incident tasks for Microsoft Sentinel incidents in the Azure portal](https://learn.microsoft.com/en-us/azure/sentinel/incident-navigate-triage)
- [Handle false positives in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/false-positives)
- [zlib_decompress_from_base64_string()](https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/zlib-base64-decompress)
- [DeviceNetworkEvents table in the advanced hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
