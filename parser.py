# tira de cada pacote só o que interessa: quem mandou, pra quem, qual
# protocolo e em que porta. é o parser da brincadeira.
from scapy.all import IP, TCP, UDP, ICMP, ARP


def info_pacote(pkt):
    # devolve um dicionário com os dados do pacote, ou None se não der pra ler.
    # aqui é tudo best effort: melhor pular um pacote do que derrubar a captura.
    try:
        info = {
            "tamanho": len(pkt),
            "origem": None,
            "destino": None,
            "protocolo": "outro",
            "porta_origem": None,
            "porta_destino": None,
        }

        if pkt.haslayer(ARP):
            info["protocolo"] = "ARP"
            info["origem"] = pkt[ARP].psrc
            info["destino"] = pkt[ARP].pdst
            return info

        if pkt.haslayer(IP):
            info["origem"] = pkt[IP].src
            info["destino"] = pkt[IP].dst

        if pkt.haslayer(TCP):
            info["protocolo"] = "TCP"
            info["porta_origem"] = pkt[TCP].sport
            info["porta_destino"] = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            info["protocolo"] = "UDP"
            info["porta_origem"] = pkt[UDP].sport
            info["porta_destino"] = pkt[UDP].dport
        elif pkt.haslayer(ICMP):
            info["protocolo"] = "ICMP"
        # TODO: tratar igmp e companhia direito, por ora isso tudo cai em "outro"

        return info
    except Exception:
        return None
