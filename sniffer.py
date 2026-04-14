# sniffer de pacotes: captura na interface, mostra cada pacote, junta as
# estatísticas e, se pedirem, salva tudo em disco.
from scapy.all import sniff

import parser
import estatisticas
import registro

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


def captura(quantidade=QUANTIDADE_PADRAO, mostrar=True, salvar_em=None):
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

    sniff(prn=trata, count=quantidade)
    return resumo


if __name__ == "__main__":
    resumo = captura()
    print()
    print(estatisticas.texto_resumo(resumo))
