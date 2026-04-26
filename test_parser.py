# testes do parser, montando os pacotes na mão pra não precisar capturar de verdade.
from scapy.all import Ether, IP, TCP, UDP, ICMP, ARP

import parser


def test_tcp():
    pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80)
    info = parser.info_pacote(pkt)
    assert info["protocolo"] == "TCP"
    assert info["origem"] == "10.0.0.1"
    assert info["destino"] == "10.0.0.2"
    assert info["porta_destino"] == 80


def test_udp():
    pkt = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=5353, dport=53)
    info = parser.info_pacote(pkt)
    assert info["protocolo"] == "UDP"
    assert info["porta_destino"] == 53


def test_icmp():
    pkt = IP(src="10.0.0.1", dst="10.0.0.2") / ICMP()
    info = parser.info_pacote(pkt)
    assert info["protocolo"] == "ICMP"
    assert info["porta_destino"] is None


def test_arp():
    pkt = ARP(psrc="10.0.0.1", pdst="10.0.0.2")
    info = parser.info_pacote(pkt)
    assert info["protocolo"] == "ARP"
    assert info["origem"] == "10.0.0.1"
    assert info["destino"] == "10.0.0.2"


def test_pacote_sem_ip():
    # um ethernet pelado, sem camada ip, não pode quebrar o parser
    pkt = Ether()
    info = parser.info_pacote(pkt)
    assert info is not None
    assert info["protocolo"] == "outro"
    assert info["origem"] is None
