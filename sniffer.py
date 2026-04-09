# sniffer de pacotes: captura na interface, mostra cada pacote e no fim
# imprime um resumo do que passou.
from scapy.all import sniff

import parser
import estatisticas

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


def captura(quantidade=QUANTIDADE_PADRAO):
    resumo = estatisticas.novo_resumo()

    def trata(pkt):
        info = parser.info_pacote(pkt)
        estatisticas.registra(resumo, info)
        print(linha_pacote(info))

    sniff(prn=trata, count=quantidade)
    return resumo


if __name__ == "__main__":
    resumo = captura()
    print()
    print(estatisticas.texto_resumo(resumo))
