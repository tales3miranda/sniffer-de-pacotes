# miolo do sniffer: captura o tráfego (ao vivo ou de um pcap), passa cada
# pacote pelo parser, vai juntando as estatísticas e, se pedirem, salva tudo.
from scapy.all import sniff

import parser
import estatisticas
import registro

QUANTIDADE_PADRAO = 50


def linha_pacote(info):
    # uma linha curtinha pra cada pacote, do jeito que aparece na tela
    if not info:
        return "(pacote que não deu pra ler)"

    origem = info["origem"] or "?"
    destino = info["destino"] or "?"
    if info["porta_origem"] and info["porta_destino"]:
        alvo = "%s:%s -> %s:%s" % (origem, info["porta_origem"], destino, info["porta_destino"])
    else:
        alvo = "%s -> %s" % (origem, destino)

    return "%-4s %-40s %d bytes" % (info["protocolo"], alvo, info["tamanho"])


def captura(interface=None, filtro=None, quantidade=QUANTIDADE_PADRAO, pcap=None,
            mostrar=True, salvar_em=None):
    resumo = estatisticas.novo_resumo()

    def trata(pkt):
        info = parser.info_pacote(pkt)
        estatisticas.registra(resumo, info)
        linha = linha_pacote(info)
        if mostrar:
            print(linha)
        if salvar_em:
            registro.salva_txt(salvar_em + ".txt", linha)
            registro.salva_jsonl(salvar_em + ".jsonl", info)

    if pcap:
        # lê de um arquivo salvo; não precisa de root nem de placa de rede
        sniff(offline=pcap, prn=trata, store=False)
    else:
        sniff(iface=interface, filter=filtro, prn=trata, count=quantidade, store=False)

    return resumo
