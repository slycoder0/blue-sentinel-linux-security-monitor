# Blue Sentinel - Linux Security Monitor

Ferramenta defensiva em Shell Script para analisar logs de autenticação SSH e acesso web em Kali Linux e outras distribuições Linux.

![Menu principal do Blue Sentinel](screenshots/blue-sentinel-menu.png)

## Objetivo

O Blue Sentinel transforma logs brutos em alertas simples e compreensíveis. O projeto identifica padrões compatíveis com brute force, varredura automatizada, excesso de erros HTTP e possíveis picos de tráfego.

O foco é demonstrar fundamentos de Blue Team em um MVP pequeno, sem frameworks, banco de dados ou bloqueio automático de endereços IP.

## Contexto de Blue Team

Logs são fontes importantes de telemetria para um SOC (Security Operations Center). A correlação de eventos ajuda a diferenciar uma falha isolada de um comportamento repetitivo que merece investigação.

Esta ferramenta reproduz um fluxo defensivo básico:

1. coleta de um arquivo de log;
2. normalização de campos relevantes;
3. correlação por IP, usuário e intervalo de tempo;
4. comparação com limites configuráveis;
5. geração de alerta e registro da evidência.

## Funcionalidades

- interface interativa com arte ASCII e cores;
- descoberta automática de logs comuns do Linux, Apache e Nginx;
- seleção manual do arquivo analisado;
- detecção de falhas de autenticação SSH;
- contagem por endereço IP e usuário;
- identificação de tentativas contra usuários inexistentes e `root`;
- detecção de possíveis picos HTTP por IP e por minuto;
- correlação de respostas `403` e `404`;
- detecção de caminhos sensíveis e padrões de varredura;
- alertas consolidados para reduzir excesso de saída;
- modos resumido, detalhado e relatório;
- histórico persistente em `alerts.log`;
- configuração de limites durante a execução;
- modo não interativo para automações.

## Detecções

| Fonte | Detecção | Correlação |
|---|---|---|
| SSH | Possível brute force | Falhas pelo mesmo IP ou usuário |
| SSH | Usuário inexistente | Eventos `invalid user` |
| SSH | Tentativa privilegiada | Falhas contra `root` |
| Web | Possível HTTP flood | Requisições do mesmo IP por minuto |
| Web | Pico possivelmente distribuído | Volume global e IPs únicos por minuto |
| Web | Reconhecimento web | Respostas `403/404` repetidas |
| Web | Varredura de caminhos | Acessos a `.env`, `cgi-bin`, painéis e padrões similares |

Os resultados são heurísticas. Um alerta indica atividade que deve ser investigada, mas não confirma sozinho um ataque ou DDoS.

## Arquitetura

```text
auth.log / access.log
          |
          v
   validação do arquivo
          |
          v
     parser com awk
          |
          v
 correlação e contagem
          |
          v
 terminal / alerts.log / reports
```

O Bash controla menus, argumentos, arquivos e apresentação. O `awk` processa os eventos e mantém contadores em memória.

## Estrutura

```text
blue-sentinel-login-monitor/
├── monitor.sh
├── sample_auth.log
├── sample_access.log
├── alerts.log
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
├── reports/
│   └── .gitkeep
└── screenshots/
    └── blue-sentinel-menu.png
```

## Requisitos

- Kali Linux, Debian, Ubuntu ou distribuição compatível;
- Bash 4 ou superior;
- `awk` ou `mawk`;
- utilitários padrão do Linux, como `grep`, `less`, `mktemp` e `date`.

Não existem dependências Python ou pacotes externos obrigatórios.

## Instalação

Entre no diretório do projeto e conceda permissão de execução:

```bash
cd blue-sentinel-login-monitor
chmod +x monitor.sh
```

Valide a sintaxe:

```bash
bash -n monitor.sh
```

## Execução interativa

Inicie sem argumentos:

```bash
./monitor.sh
```

O menu permite selecionar o tipo de análise, escolher o arquivo, configurar limites, consultar alertas e gerar relatórios.

Arquivos reais podem exigir privilégios elevados:

```bash
sudo ./monitor.sh
```

## Execução automatizada

Autenticação SSH:

```bash
./monitor.sh sample_auth.log auth 5 summary
```

Acesso web:

```bash
./monitor.sh sample_access.log web 5 20 5 summary
```

Formato dos argumentos web:

```text
./monitor.sh ARQUIVO web LIMITE_IP LIMITE_GLOBAL LIMITE_ERROS RETORNO
```

Os retornos disponíveis são:

- `summary`: um diagnóstico consolidado por IP;
- `detailed`: inclui até 100 eventos ou janelas suspeitas;
- `report`: mostra o resumo e salva os detalhes em `reports/`.

Consulte a ajuda:

```bash
./monitor.sh --help
```

## Testes com os arquivos de exemplo

### Brute force SSH

O `sample_auth.log` contém cinco falhas provenientes do mesmo IP:

```bash
./monitor.sh sample_auth.log auth 5 summary
```

Resultado esperado:

```text
[ALERTA SSH] Possivel brute force por IP
IP: 203.0.113.50
Tentativas: 5
```

### Atividade web suspeita

O `sample_access.log` contém tráfego normal, varredura de caminhos, erros HTTP e um pico simulado:

```bash
./monitor.sh sample_access.log web 5 20 5 detailed
```

Resultado esperado:

```text
[ALERTA WEB] IP suspeito
IP: 203.0.113.50
Classificacao: possivel HTTP flood + muitos erros 403/404 + varredura de caminhos
```

Os IPs dos exemplos pertencem a faixas reservadas para documentação e não representam sistemas reais.

## Exemplo de alerta

```text
[ALERTA WEB] IP suspeito
IP: 203.0.113.50
Classificacao: possivel HTTP flood + varredura de caminhos
Maior pico: 10 requisicoes/minuto
Janelas acima do limite: 1
```

Os mesmos resultados são acrescentados ao `alerts.log`. Esse arquivo não é apagado automaticamente.

## Security Concepts Demonstrated

- **Log analysis:** leitura e interpretação de logs de autenticação e acesso web.
- **Authentication monitoring:** acompanhamento de falhas SSH e contas utilizadas.
- **Brute-force detection:** identificação de tentativas repetidas pelo mesmo IP ou usuário.
- **Event correlation:** agrupamento de eventos por entidade e janela de um minuto.
- **Basic incident detection:** transformação de padrões suspeitos em alertas investigáveis.
- **Baseline and thresholds:** comparação do volume observado com limites ajustáveis.
- **Indicators of compromise:** identificação de IPs, usuários e caminhos relevantes para investigação.

## Limitações

- os formatos de log podem variar entre distribuições e serviços;
- algumas instalações utilizam somente `journalctl` em vez de `/var/log/auth.log`;
- a janela web é fixa por minuto, não uma janela deslizante;
- os limites são heurísticos e devem ser ajustados à linha de base do ambiente;
- IP compartilhado, proxy reverso ou NAT podem afetar a interpretação;
- a ferramenta não consulta reputação, geolocalização ou inteligência de ameaças;
- alertas não confirmam um incidente sem investigação adicional;
- o script não bloqueia IPs nem modifica firewall ou serviços.

## Melhorias futuras

- leitura direta do `journalctl`;
- monitoramento contínuo com `tail -F`;
- suporte a logs JSON e outros formatos web;
- exportação estruturada em CSV ou JSON;
- testes automatizados para os parsers;
- integração com SIEM, Syslog ou webhook;
- lista de permissões para IPs confiáveis;
- cálculo de baseline por horário;
- enriquecimento com fontes de Threat Intelligence.

## Publicação no GitHub

Antes da publicação, confira se os arquivos de exemplo não contêm dados reais. Em seguida:

```bash
git init
git add .
git commit -m "feat: add Blue Sentinel Linux Security Monitor"
git branch -M main
git remote add origin URL_DO_REPOSITORIO
git push -u origin main
```

O `.gitignore` evita o envio dos relatórios gerados durante análises locais.

## Uso responsável

O projeto foi criado para estudos, laboratórios autorizados e monitoramento defensivo. Analise apenas sistemas e dados para os quais você possui autorização.

## Licença

Distribuído sob a licença MIT. Consulte o arquivo `LICENSE`.
