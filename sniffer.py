# sniffer de pacotes: captura na interface e mostra cada pacote numa linha.
from scapy.all import sniff

import parser

QUANTIDADE_PADRAO = 50


def linha_pacote(info):
    if not info:
        return "(pacote que não deu pra ler)"
    origem = info["origem"] or "?"
    destino = info["destino"] or "?"
    if info["porta_origem"] and info["porta_destino"]:
        alvo = "%s:%s -> %s:%s" % (origem, info["porta_origem"], destino, info["porta_destino"])
    else:
        alvo = "%s -> %s" % (origem, destino)
    return "%-4s %-40s %d bytes" % (info["protocolo"], alvo, info["tamanho"])


def mostra(pkt):
    print(linha_pacote(parser.info_pacote(pkt)))


def captura(quantidade=QUANTIDADE_PADRAO):
    sniff(prn=mostra, count=quantidade)


if __name__ == "__main__":
    captura()
