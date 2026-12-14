# Verificador de portas TCP

[![CI](https://github.com/Weverton-Correia/verificador-portas/actions/workflows/ci.yml/badge.svg)](https://github.com/Weverton-Correia/verificador-portas/actions/workflows/ci.yml)

Script em Python que descobre quais portas TCP de uma máquina estão abertas e compara com a **linha de base**: a lista de portas que deveriam estar abertas. Porta aberta fora da linha de base vira alerta.

Feito para praticar resposta a incidentes: numa máquina suspeita, um serviço novo escutando numa porta pode ser um backdoor, um acesso remoto instalado por alguém ou um serviço esquecido. Usa só a biblioteca padrão do Python.

## O que ele faz

- Testa as portas com uma conexão TCP completa (`connect_ex`) e considera aberta a porta que aceita a conexão.
- Testa até 100 portas ao mesmo tempo (`ThreadPoolExecutor`). As 1024 primeiras portas da própria máquina levam cerca de 6 segundos.
- Marca cada porta aberta como **[OK]** (está na linha de base) ou **[ALERTA]** (não está).
- Destaca portas que costumam ser alvo quando ficam expostas, como RDP (3389), SMB (445) e bancos de dados.
- Avisa quando uma porta da linha de base está **fechada**, o que pode indicar um serviço parado.
- Recusa IPs públicos, a menos que se passe `--autorizado`.

## Como usar

Requer Python 3.

```
python verificador.py                      # a própria máquina, portas 1 a 1024
python verificador.py 192.168.0.10 --portas 1-1024 --permitidas 22,80,443
python verificador.py --help
```

| Opção | Para que serve | Padrão |
|---|---|---|
| `host` | IP ou nome da máquina | `127.0.0.1` |
| `--portas` | Portas a testar: `22,80,443`, `1-1024` ou uma mistura | `1-1024` |
| `--permitidas` | Linha de base: portas que devem estar abertas | nenhuma |
| `--tempo` | Segundos de espera por porta | `0.5` |
| `--autorizado` | Confirma autorização para verificar um IP público | desligado |

Exemplo de saída, num Windows:

```
Verificando 1026 portas em 127.0.0.1...

[OK]        135/tcp  RPC (Windows)  <- porta de risco se exposta
[OK]        445/tcp  SMB (compartilhamento Windows)  <- porta de risco se exposta
[ALERTA]   3389/tcp  RDP (área de trabalho remota)  <- porta de risco se exposta

3 abertas, 1 fora da linha de base.
Esperadas mas FECHADAS: 22 (serviço parado?)
```

## Uso responsável

Verifique só máquinas suas ou que você tem autorização por escrito para testar. Verificar portas de terceiros costuma violar termos de uso e políticas internas, e pode ser tratado como tentativa de ataque.

## Limitações e próximos passos

- Testa só TCP. UDP (como DNS e SNMP) exige outra técnica.
- Diz que a porta está aberta, mas não **qual programa** a abriu. Isso só dá para ver de dentro da máquina, e é o assunto do próximo projeto (monitor de conexões).
- Um firewall que descarta pacotes faz a porta parecer fechada, e cada uma espera o tempo limite inteiro.
- Não identifica a versão do serviço (banner). Ferramentas como o `nmap` fazem isso e muito mais; este projeto é para entender o mecanismo.
