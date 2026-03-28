# primeira versão do sniffer de pacotes.
# por enquanto ele só captura na interface e cospe uma linha por pacote.
from scapy.all import sniff, IP, TCP, UDP

QUANTIDADE_PADRAO = 50


def linha_pacote(pkt):
    # ainda bem cru: se tiver ip eu mostro origem -> destino, senão deixo o scapy resumir
    if IP in pkt:
        proto = "outro"
        if TCP in pkt:
            proto = "TCP"
        elif UDP in pkt:
            proto = "UDP"
        return "%s %s -> %s" % (proto, pkt[IP].src, pkt[IP].dst)
    return pkt.summary()


def mostra(pkt):
    print(linha_pacote(pkt))


def captura(quantidade=QUANTIDADE_PADRAO):
    sniff(prn=mostra, count=quantidade)


if __name__ == "__main__":
    captura()
