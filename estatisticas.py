# contadores da captura: quanto de cada protocolo, quem mais falou e em
# quais portas. nada demais, é tudo Counter.
from collections import Counter


def novo_resumo():
    return {
        "total": 0,
        "protocolos": Counter(),
        "falantes": Counter(),
        "portas_destino": Counter(),
    }


def registra(resumo, info):
    if not info:
        return
    resumo["total"] += 1
    resumo["protocolos"][info["protocolo"]] += 1
    if info["origem"]:
        resumo["falantes"][info["origem"]] += 1
    if info["porta_destino"]:
        resumo["portas_destino"][info["porta_destino"]] += 1


def texto_resumo(resumo, top=5):
    linhas = []
    linhas.append("total de pacotes: %d" % resumo["total"])

    linhas.append("")
    linhas.append("por protocolo:")
    for proto, n in resumo["protocolos"].most_common():
        linhas.append("  %-6s %d" % (proto, n))

    linhas.append("")
    linhas.append("quem mais falou:")
    for ip, n in resumo["falantes"].most_common(top):
        linhas.append("  %-16s %d" % (ip, n))

    linhas.append("")
    linhas.append("portas de destino mais vistas:")
    for porta, n in resumo["portas_destino"].most_common(top):
        linhas.append("  %-6s %d" % (porta, n))

    return "\n".join(linhas)
