"""Verificador de portas TCP.

Testa quais portas de uma máquina estão abertas e compara com a lista
de portas que deveriam estar abertas (a "linha de base"). Porta aberta
fora da linha de base vira alerta.

Exemplos:
    python verificador.py
    python verificador.py 192.168.0.10 --portas 1-1024 --permitidas 22,80,443
"""

import argparse
import ipaddress
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

# Portas comuns e o serviço que costuma usá-las
SERVICOS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC (Windows)",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB (compartilhamento Windows)",
    1433: "SQL Server",
    3306: "MySQL",
    3389: "RDP (área de trabalho remota)",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    6379: "Redis",
    8080: "HTTP alternativo",
}

# Portas que costumam ser alvo de ataque quando ficam expostas
PORTAS_DE_RISCO = {21, 23, 135, 139, 445, 1433, 3306, 3389, 5900, 5985, 6379}


def ler_portas(texto):
    """Transforma "22,80,8000-8010" em uma lista de números de porta."""
    portas = []
    for parte in texto.split(","):
        parte = parte.strip()
        if not parte:
            continue
        if "-" in parte:
            inicio, fim = parte.split("-", 1)
            portas.extend(range(int(inicio), int(fim) + 1))
        else:
            portas.append(int(parte))
    for porta in portas:
        if not 1 <= porta <= 65535:
            raise ValueError(f"porta fora do intervalo 1-65535: {porta}")
    return sorted(set(portas))


def nome_do_servico(porta):
    """Devolve o nome do serviço que costuma usar a porta."""
    if porta in SERVICOS:
        return SERVICOS[porta]
    try:
        return socket.getservbyport(porta, "tcp")
    except OSError:
        return "desconhecido"


def porta_aberta(host, porta, tempo_limite):
    """Tenta conectar na porta. True se alguém aceitou a conexão."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conexao:
        conexao.settimeout(tempo_limite)
        # connect_ex devolve 0 quando a conexão deu certo
        return conexao.connect_ex((host, porta)) == 0


def verificar(host, portas, tempo_limite):
    """Testa várias portas ao mesmo tempo e devolve a lista das abertas."""
    def testar(porta):
        return porta, porta_aberta(host, porta, tempo_limite)

    abertas = []
    # 100 testes em paralelo: sem isso, 1000 portas com 0,5 s cada
    # poderiam levar mais de 8 minutos
    with ThreadPoolExecutor(max_workers=100) as executor:
        for porta, aberta in executor.map(testar, portas):
            if aberta:
                abertas.append(porta)
    return abertas


def alvo_permitido(host):
    """True se o alvo for a própria máquina ou a rede interna."""
    endereco = ipaddress.ip_address(host)
    return endereco.is_loopback or endereco.is_private


def main():
    parser = argparse.ArgumentParser(
        description="Verifica portas TCP abertas e compara com a linha de base."
    )
    parser.add_argument("host", nargs="?", default="127.0.0.1",
                        help="IP a verificar (padrão: 127.0.0.1, a própria máquina)")
    parser.add_argument("--portas", default="1-1024",
                        help='portas a testar, ex.: "22,80,443" ou "1-1024" (padrão: 1-1024)')
    parser.add_argument("--permitidas", default="",
                        help='portas que DEVEM estar abertas, ex.: "22,443"')
    parser.add_argument("--tempo", type=float, default=0.5,
                        help="segundos de espera por porta (padrão: 0.5)")
    parser.add_argument("--autorizado", action="store_true",
                        help="confirma que você tem autorização para verificar um IP público")
    args = parser.parse_args()

    try:
        host = socket.gethostbyname(args.host)
        portas = ler_portas(args.portas)
        permitidas = set(ler_portas(args.permitidas))
    except (OSError, ValueError) as erro:
        print(f"Erro: {erro}")
        sys.exit(1)

    if not alvo_permitido(host) and not args.autorizado:
        print(f"{host} é um IP público. Verificar portas de terceiros sem autorização")
        print("costuma violar termos de uso e pode ser tratado como tentativa de ataque.")
        print("Se a máquina é sua ou você tem autorização por escrito, rode de novo")
        print("com --autorizado.")
        sys.exit(1)

    print(f"Verificando {len(portas)} portas em {host}...\n")
    abertas = verificar(host, portas, args.tempo)

    if not abertas:
        print("Nenhuma porta aberta encontrada.")
        return

    alertas = 0
    for porta in abertas:
        servico = nome_do_servico(porta)
        if porta in permitidas:
            marca = "[OK]     "
        else:
            marca = "[ALERTA] "
            alertas += 1
        risco = "  <- porta de risco se exposta" if porta in PORTAS_DE_RISCO else ""
        print(f"{marca} {porta:>5}/tcp  {servico}{risco}")

    print(f"\n{len(abertas)} abertas, {alertas} fora da linha de base.")
    if permitidas:
        fechadas = sorted(permitidas - set(abertas))
        if fechadas:
            print(f"Esperadas mas FECHADAS: {', '.join(map(str, fechadas))} "
                  "(serviço parado?)")


if __name__ == "__main__":
    main()
