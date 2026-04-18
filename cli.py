# linha de comando do sniffer
import argparse

import sniffer
import estatisticas


def principal():
    p = argparse.ArgumentParser(description="captura e analisa o tráfego de rede")
    p.add_argument("-i", "--interface", help="placa de rede pra escutar (padrão: a do sistema)")
    p.add_argument("-f", "--filtro", help="filtro estilo bpf, ex: 'tcp port 80'")
    p.add_argument("-n", "--quantidade", type=int, default=sniffer.QUANTIDADE_PADRAO,
                   help="quantos pacotes capturar")
    p.add_argument("--pcap", help="em vez de capturar, lê de um arquivo .pcap")
    p.add_argument("--salvar", help="salva a captura com esse nome (gera .txt e .jsonl)")
    p.add_argument("--quieto", action="store_true",
                   help="não mostra pacote por pacote, só o resumo no fim")
    args = p.parse_args()

    resumo = sniffer.captura(
        interface=args.interface,
        filtro=args.filtro,
        quantidade=args.quantidade,
        pcap=args.pcap,
        mostrar=not args.quieto,
        salvar_em=args.salvar,
    )

    print()
    print(estatisticas.texto_resumo(resumo))


if __name__ == "__main__":
    principal()
