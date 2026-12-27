---
title: "Um IP por conta: o ataque de senha que passa por baixo da regra de força bruta"
description: "Bloquearam o IP barulhento e o ataque continuou em silêncio. Como achar, com KQL, o password spraying lento que nenhuma regra por conta ou por IP enxerga."
date: 2026-12-26 21:00:00 -0300
categories: [Na prática, Microsoft Sentinel]
tags: [sentinel, kql, netscaler, password spraying, força bruta]
media_subpath: /assets/img/posts/um-ip-por-conta
image:
  path: capa.webp
  alt: "Corredor escuro com portas iguais: à esquerda, sob um holofote coral, uma figura grande testa várias chaves na mesma porta; à direita, figuras pequenas e discretas testam uma chave cada, em portas diferentes (ilustração)"
---

O alerta de força bruta tocou, alguém bloqueou o IP, o chamado foi fechado com um "contido" bem bonito. Três dias depois você abre o log por outro motivo e acha uma madrugada inteira de tentativa de senha. Nenhum alerta. O atacante não foi embora. Ele só parou de fazer barulho.

## O cenário

O pedido costuma chegar assim: "temos regra pra tentativa de senha no portal de acesso remoto?". A resposta honesta quase sempre é "temos, pra um tipo de ataque". Existe mais de um jeito de tentar senha, e cada regra só enxerga o jeito pra que foi feita.

Neste post eu uso o Microsoft Sentinel e um gateway de acesso remoto mandando log por Syslog (o exemplo de formato é de um NetScaler). O método vale pra qualquer tela de login exposta na internet: VPN, webmail, portal de fornecedor. O caso que conto aqui é fictício, montado pra ensinar. Os números são inventados. As consultas são modelos didáticos: a sintaxe foi conferida, mas elas não rodaram nesse formato num ambiente real. Adapte e teste antes de confiar.

> **Se você não é de segurança, pense em chaves e portas.** Força bruta é uma pessoa testando mil chaves na mesma porta. Password spraying é uma pessoa testando a mesma chave em mil portas. No spraying distribuído, a mesma chave é testada em mil portas, só que cada tentativa chega por uma entrada diferente do prédio. Pode ser uma pessoa só por trás de tudo: IP é entrada, não é gente. Pra quem vigia uma porta por vez, parece uma noite normal.
{: .prompt-tip }

## O ambiente típico

- O usuário abre o portal de acesso remoto e digita usuário e senha.
- O portal não guarda senha. Ele pergunta pro diretório (o cadastro central de contas da empresa) se a senha confere.
- Cada falha vira uma linha de log, que vai pro SIEM.
- No SIEM, regras contam essas linhas e abrem alerta quando a conta passa do limite.

O ponto fraco está na última linha: **contar o quê?**

![Três jeitos de contar falha de login: por conta, por IP e o conjunto de IPs e contas](tres-contagens.svg){: width="900" height="400" }
_Cada regra conta um lado. O ataque escolhe o lado que ninguém está contando._

## O caso, em uma figura

No dia 1, um único IP fez 420 tentativas contra 9 contas em 29 minutos. A regra de força bruta alertou, o IP foi bloqueado e três contas ficaram travadas no diretório. Caso encerrado.

Na mesma noite, 64 IPs diferentes fizeram 212 tentativas contra 140 contas, espalhadas por nove horas. Nenhuma conta recebeu mais que um punhado de tentativas. Nenhum IP insistiu. Nenhuma regra alertou.

![Caminho do ataque: um IP faz 420 tentativas contra 9 contas no dia 1 às 14:02, a regra alerta e o IP é bloqueado às 14:40; das 22:00 do dia 1 às 07:00 do dia 2, 64 IPs fazem 212 tentativas contra 140 contas sem nenhum alerta; no dia 3 um hunt acha a madrugada e nasce a regra que conta IPs e contas juntos. Total de 632 tentativas e nenhum login do atacante (caso fictício)](cadeia.webp){: w="760" }
_Caso fictício. A rajada chamou a atenção. O spray silencioso foi quem trabalhou._

> Bloquear o IP que fez barulho resolve o barulho. A lista de contas continua na mão do atacante, e ele tem mais IPs do que você tem paciência.
{: .prompt-danger }

## Mexa você mesmo

Antes das consultas, vale sentir o problema na mão. O simulador abaixo mostra o mesmo ataque visto por três regras. Clique nos exemplos prontos, depois mude os números e veja qual regra acorda.

{% include spray-sim.html %}
_Comece por "O spray silencioso do post". Depois troque "De onde vêm os IPs" pra "Dentro do país" e veja a terceira regra ficar cega. A regra 3 usa a mesma janela e os mesmos limites da consulta do passo 3. As regras 1 e 2 são ilustração. O ritmo é arredondado: 21 tentativas por hora no simulador, perto de 24 no caso._

## Como fazer

### 1. Conte por hora, com os três números lado a lado

A primeira consulta não procura ataque. Ela desenha o normal. Pra cada hora: quantas falhas, de quantos IPs, contra quantas contas.

```kql
let Janela = 14d;
Syslog
| where TimeGenerated > ago(Janela)
| where Computer has "gw"
| where SyslogMessage has "LOGIN_FAILED"
| extend Usuario = tolower(tostring(split(extract(@"User (\S+)", 1, SyslogMessage), "@")[0]))
| extend IP = extract(@"Client_ip (\S+)", 1, SyslogMessage)
| where isnotempty(IP) and isnotempty(Usuario)
| extend Pais = tostring(geo_info_from_ip_address(IP).country)
| summarize Falhas = count(), IPs = dcount(IP), Contas = dcount(Usuario), Paises = dcountif(Pais, isnotempty(Pais)), SemPais = countif(isempty(Pais)) by Hora = bin(TimeGenerated, 1h)
| extend FalhasPorIP = round(todouble(Falhas) / IPs, 1)
| sort by IPs desc
```

Troque o `has "gw"` pelo padrão de nome do seu equipamento e os `extract` pelo formato do seu log. O que importa é ter `Falhas`, `IPs` e `Contas` na mesma linha. Antes de seguir, conte quantas linhas o filtro de campo vazio jogou fora. Se forem muitas, o `extract` não bate com o seu log. A coluna `SemPais` mostra as falhas de IP que a função não localizou: essas a regra do passo 3 não vai ver.

Resultado de exemplo (inventado):

| Hora | Falhas | IPs | Contas | Países | Falhas por IP | O que é |
|---|---|---|---|---|---|---|
| dia 1, 14h | 420 | 1 | 9 | 1 | 420 | a rajada |
| dia 1, 23h | 26 | 22 | 24 | 6 | 1,2 | o spray silencioso |
| dia 2, 03h | 21 | 19 | 20 | 5 | 1,1 | o spray silencioso |
| dia 2, 08h | 38 | 31 | 29 | 1 | 1,2 | segunda de manhã, gente errando senha |

Olhe as três últimas linhas. **Em número, o spray da madrugada e a manhã de segunda são iguais**: muitos IPs, muitas contas, uma tentativa cada. O que separa os dois é a coluna `Países` e a hora do relógio. E repare no que a tabela não diz: ela mostra um padrão compatível com password spraying. Log de falha não mostra a senha testada nem a intenção de quem testou.

### 2. Escolha o eixo que separa o ataque do dia a dia

Regra boa mora no vão entre o pior dia normal e o ataque mais discreto. Se os dois se misturam num eixo, procure outro:

- **Origem.** Seus usuários logam de um país ou dois. Seis países numa hora de madrugada dificilmente é a equipe.
- **Horário.** Vinte contas errando senha às 3h merecem uma olhada, a não ser que a empresa tenha turno de madrugada.
- **Conta que não existe.** Spray com lista velha tenta ex-funcionário e nome que nunca existiu. Usuário também erra o próprio nome, mas raramente vinte na mesma hora.

No exemplo, a regra decide por três coisas: quantidade de IPs, quantidade de contas e origem fora do país. Horário, número de países e falhas por IP não entram na conta. Servem pro analista julgar o alerta depois. Escolhi a origem porque é o eixo mais barato de filtrar. A função `geo_info_from_ip_address` resolve o país dentro da própria consulta.

> A geolocalização por IP é aproximada, e a própria documentação da função avisa disso. Serve pra separar "país dos usuários" de "resto do mundo". Não serve pra afirmar de qual cidade veio o ataque.
{: .prompt-info }

### 3. Escreva a regra que conta os dois lados

A regra por conta pergunta "essa conta apanhou muito?". A regra por IP pergunta "esse IP bateu em muita gente?". A terceira pergunta é outra: **nessa última hora, teve muito IP de fora batendo em muita conta?**

```kql
let MinIPs = 10;
let MinContas = 10;
let PaisDosUsuarios = "Brazil";
Syslog
| where TimeGenerated > ago(1h)
| where Computer has "gw"
| where SyslogMessage has "LOGIN_FAILED"
| extend Usuario = tolower(tostring(split(extract(@"User (\S+)", 1, SyslogMessage), "@")[0]))
| extend IP = extract(@"Client_ip (\S+)", 1, SyslogMessage)
| where isnotempty(IP) and isnotempty(Usuario)
| extend Pais = tostring(geo_info_from_ip_address(IP).country)
| where isnotempty(Pais) and Pais != PaisDosUsuarios
| summarize Falhas = count(), IPs = dcount(IP), Contas = dcount(Usuario), Paises = make_set(Pais, 15), ListaIPs = make_set(IP, 200), ListaContas = make_set(Usuario, 200), Inicio = min(TimeGenerated), Fim = max(TimeGenerated)
| where IPs >= MinIPs and Contas >= MinContas
```

Três detalhes de configuração fazem diferença:

- **Roda a cada 30 minutos olhando a última hora.** As janelas se sobrepõem, e o ataque que atravessa a virada da hora não escapa.
- **Supressão depois de alertar, com cuidado.** Sem ela, uma campanha de nove horas pode virar dezoito alertas iguais. Com ela, a regra para de rodar durante o período. Supressão de quatro horas com janela de uma hora deixa um pedaço da madrugada que a regra nunca vai olhar. Por isso o analista investiga a noite inteira, e não só a hora do alerta.
- **O alerta leva a lista de IPs e de contas.** Ela tem teto de 200 itens e cobre só aquela hora. Se `IPs` ou `Contas` passar do teto, a lista está cortada.

Os limites 10 e 10 são ilustrativos. A tabela do passo 1 conta todo mundo, e a regra só conta quem vem de fora. Pra achar o seu número, rode o passo 1 de novo com o filtro de país e olhe a pior hora normal.

> **O que essa regra não prova**
>
> - Que é password spraying. Ela aponta um padrão compatível, e a investigação confirma ou não.
> - Que não houve ataque. Poucos IPs, origem no país dos usuários e IP sem geolocalização ficam de fora.
> - Que alguém entrou, ou que ninguém entrou. Isso é o passo 4.
{: .prompt-warning }

### 4. Pergunte se alguma tentativa deu certo

Falha de login é barulho. O que importa é o sucesso que veio depois. E ele pode vir de outro lugar: quem descobre a senha num spray não precisa entrar pelo mesmo IP. Por isso a consulta procura os dois lados, **os IPs do ataque e as contas atacadas**.

```kql
let Inicio = datetime(2026-03-11 01:00);
let Fim = datetime(2026-03-11 10:00);
let Ataque = materialize(
    Syslog
    | where TimeGenerated between (Inicio .. Fim)
    | where Computer has "gw"
    | where SyslogMessage has "LOGIN_FAILED"
    | extend Usuario = tolower(tostring(split(extract(@"User (\S+)", 1, SyslogMessage), "@")[0]))
    | extend IP = extract(@"Client_ip (\S+)", 1, SyslogMessage)
    | extend Pais = tostring(geo_info_from_ip_address(IP).country)
    | where isnotempty(IP) and isnotempty(Usuario) and Pais != "Brazil");
let IPsDoAtaque = toscalar(Ataque | summarize make_set(IP, 10000));
let ContasAtacadas = toscalar(Ataque | summarize make_set(Usuario, 10000));
Syslog
| where TimeGenerated between (Inicio .. (Fim + 7d))
| where Computer has "gw"
| where SyslogMessage matches regex @"\bLOGIN\b"
| extend Usuario = tolower(tostring(split(extract(@"User (\S+)", 1, SyslogMessage), "@")[0]))
| extend IP = extract(@"Client_ip (\S+)", 1, SyslogMessage)
| extend VeioDoAtaque = set_has_element(IPsDoAtaque, IP), ContaAtacada = set_has_element(ContasAtacadas, Usuario)
| where VeioDoAtaque or ContaAtacada
| extend Pais = tostring(geo_info_from_ip_address(IP).country)
| summarize Logins = count(), Primeiro = min(TimeGenerated), Ultimo = max(TimeGenerated) by Usuario, IP, Pais, VeioDoAtaque, ContaAtacada
| sort by VeioDoAtaque desc, Usuario asc
```

`Inicio` e `Fim` são a janela suspeita que você achou no passo 1, em UTC. Aqui o IP sem país entra na lista, de propósito: na investigação é melhor sobrar do que faltar.

- **`VeioDoAtaque` verdadeiro** é prioridade: login aceito a partir de um IP que estava testando senha.
- **Só `ContaAtacada` verdadeiro** vai trazer muita gente legítima, porque os donos das contas trabalham no dia seguinte. Procure IP ou país que a pessoa nunca usou.

Antes de confiar num resultado vazio, ache um login seu, de verdade, e veja se a consulta o encontra. E vazio não prova que ninguém entrou. Prova que esta consulta, neste log, neste período, não encontrou.

Falta a segunda metade, no diretório: a falha foi de senha errada ou de segundo fator? Senha certa barrada no segundo fator, vinda de um IP do ataque, é forte indício de senha descoberta. Confirme com o dono da conta e troque a senha. Como ler o código de resultado está em [Força bruta em massa não é ataque em massa](/posts/forca-bruta-em-massa-nao-e-ataque-em-massa/), que olha esse mesmo ataque pelo lado da identidade.

### 5. Desconfie do campo de IP

Uma armadilha comum: a regra de "mesma sessão usada de duas redes", que compara o IP de cada linha da sessão. Ela nunca dispara, e todo mundo acha ótimo.

O problema pode estar no campo. Em alguns formatos de log, o IP que aparece no cabeçalho da sessão é o do login e não muda mais. A origem de cada conexão seguinte fica em outro lugar da mensagem. A regra compara um valor com ele mesmo.

> Antes de confiar num campo de IP, ache duas linhas em que ele deveria ser diferente e veja se é. Regra que compara um campo fixo com ele mesmo fica quieta pra sempre, e silêncio parece saúde.
{: .prompt-danger }

### 6. Homologue, e prove que o silêncio é silêncio

A regra nova entra ativa, gerando alerta, sem abrir incidente. O roteiro completo de homologação está em [Do log de WAF ao incidente](/posts/do-log-de-waf-ao-incidente/).

Regra de spray tem uma pegadinha própria: ela pode passar semanas sem disparar. Isso é o esperado. Só que "não disparou" tem três explicações, e só uma é boa:

1. Não houve ataque do tipo. Bom.
2. A regra não está rodando. Confira na tabela de saúde do SIEM.
3. O log parou de chegar, ou mudou de formato. Confira com uma conta simples:

```kql
Syslog
| where TimeGenerated > ago(21d)
| where Computer has "gw"
| where SyslogMessage has "LOGIN_FAILED"
| summarize Falhas = count(), Ultima = max(TimeGenerated)
```

Um número coerente e uma data recente provam que o log chega. Não provam que a regra pega o ataque. Pra isso falta o teste positivo: rode a consulta do passo 3 sobre uma noite de ataque conhecida, trocando o `ago(1h)` pela hora certa, ou combine com o time um teste controlado e autorizado. Se ela não acender ali, não vai acender na próxima.

### 7. Antes de ligar o incidente, confira o outro lado

Quando a regra abre incidente, ele vai pra algum lugar: a plataforma onde o analista trabalha, com o playbook de resposta. Em muita operação essa ligação é feita pelo nome da regra, letra por letra.

Entre criar a regra e ligar o incidente podem passar semanas. No dia de virar a chave, abra a plataforma e procure a regra pelo nome. Planilha dizendo "cadastrado" não é prova. A conferência leva um minuto e evita incidente órfão, sem playbook e sem dono.

## Falsos positivos comuns

- **Evento da empresa no exterior.** Convenção, feira, treinamento. Vinte pessoas no mesmo hotel, de outro país, errando senha no primeiro dia.
- **Troca de senha em massa.** Depois de uma expiração geral, celular e notebook continuam tentando a senha velha.
- **VPN comercial e operadora móvel.** Usuário de casa saindo por um provedor de VPN aparece em outro país. Operadora móvel troca o IP no meio do dia.
- **Geolocalização errada.** Bloco de IP recém-vendido ainda aparece no país antigo.

Dois deles juntos já podem bater o limite. A combinação de muitos IPs, muitas contas, muitos países e horário estranho aumenta a suspeita. Quem fecha o caso é a investigação.

## A pergunta que muda tudo

**Sua regra conta por quê?**

Se a resposta for "por conta", ela vê quem insiste numa pessoa. Se for "por IP", vê quem insiste a partir de um lugar. O spray distribuído não insiste em nada. O MITRE ATT&CK registra que adversários reduzem o ritmo de propósito pra ficar abaixo dos limites de alerta, e cita uma ferramenta que, nesse modo, fazia perto de quatro tentativas por hora em cada conta, durante dias ou semanas.

E vale a pergunta inversa, pra não se enganar: a regra do conjunto também tem ponto cego. Cinco IPs bem pacientes passam. IPs do mesmo país dos usuários passam. O simulador mostra os dois casos. **Regra de detecção avisa. Quem mais dificulta a senha adivinhada virar acesso é o segundo fator.** Ele também tem limite: gente aprova notificação no automático, e a senha descoberta continua valendo onde o segundo fator não é exigido.

## Perguntas que costumam aparecer

**O equipamento não bloqueia isso sozinho?** Muitos têm limite de tentativas por conta, com bloqueio temporário. No NetScaler, por exemplo, dá pra configurar isso no servidor virtual de autenticação. Ajuda contra força bruta. Contra spray ajuda pouco, porque cada conta recebe uma tentativa ou duas.

**Bloquear os IPs resolve?** Resolve pra aqueles IPs. Num spray distribuído a lista muda mais rápido do que alguém consegue bloquear. Vale automatizar o bloqueio, sabendo que ele é contenção e não cura.

**Dá pra restringir por país?** Se a empresa só tem usuário em um ou dois países, é uma das medidas mais baratas. Só lembre de quem viaja.

**Por que não baixar o limite da regra por conta?** Porque ela passa a alertar com cada pessoa que esqueceu a senha depois das férias. Limite baixo no eixo errado só troca ataque invisível por fila cheia.

## Antes de dizer que está limpo

- [ ] Contei falhas por hora com IPs e contas distintos, em pelo menos duas semanas.
- [ ] Comparei a pior hora normal com a hora do ataque e sei qual eixo separa as duas.
- [ ] Procurei login aceito a partir dos IPs do ataque e também nas contas atacadas, de qualquer origem.
- [ ] Testei a regra contra um caso positivo conhecido.
- [ ] Conferi no diretório se as falhas foram de senha ou de segundo fator.
- [ ] Sei quais contas da lista existem de verdade e quais são nomes antigos.
- [ ] Escrevi o limite da busca.

Um jeito de escrever a conclusão: "No período analisado, não identifiquei login aceito a partir dos IPs do ataque, nem acesso fora do padrão nas contas atacadas. A análise cobre o portal de acesso remoto e não cobre outras telas de login expostas. Parte dos nomes testados existe no diretório, o que sugere que quem atacou tem uma lista de usuários."

## O que eu levo disso

- Alerta que tocou e foi tratado dá uma falsa sensação de fim. Depois de bloquear o IP barulhento, olhe as 48 horas seguintes.
- Toda regra de contagem tem um eixo. Vale escrever, ao lado de cada uma, o ataque que ela não vê.
- Regra que nunca dispara precisa de prova de vida: log chegando, regra rodando, campo variando.
- A lista de contas vale mais pro atacante que a lista de IPs. Se ele sabe os nomes, vai voltar.

## Referências

- [MITRE ATT&CK, T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- [Microsoft Learn, geo_info_from_ip_address()](https://learn.microsoft.com/azure/data-explorer/kusto/query/geo-info-from-ip-address-function)
- [Microsoft Learn, Scheduled analytics rules in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview)
- [Citrix Support, CTX200244: How to Unlock AAA User Account](https://support.citrix.com/external/article/CTX200244/how-to-unlock-aaa-user-account.html)
