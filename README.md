# sniffer-de-pacotes

Um sniffer simples que captura o tráfego que passa na placa de rede e te diz o que tá rolando: quem fala com quem, em que protocolo e em que porta. Sem interface bonita nem dashboard — é linha de comando e texto, pra dar pra entender o que cada pacote é.

Fiz pra estudar rede na prática: ver na mão um handshake de TCP, uma consulta de DNS, um ping. Quem faz o trabalho sujo de mexer com a placa é o scapy.

## Como funciona

Cada pacote capturado passa por três partes:

- **parser** (`parser.py`): olha o pacote e tira o que interessa — ip de origem e destino, protocolo (TCP, UDP, ICMP, ARP), portas e tamanho. Se vier um pacote que ele não entende, devolve `None` e a captura segue.
- **estatísticas** (`estatisticas.py`): vai contando quantos pacotes de cada protocolo, quem mais falou (top talkers) e as portas de destino mais vistas.
- **registro** (`registro.py`): se você pedir, salva tudo num `.txt` legível e num `.jsonl` pra processar depois.

Dá pra capturar ao vivo na interface ou ler de um `.pcap` salvo — bom pra analisar com calma depois, ou pra testar sem precisar capturar nada.

## Instalação

```
pip install -r requirements.txt
```

Só depende do scapy. No Windows ainda precisa do [Npcap](https://npcap.com) instalado pra captura ao vivo; no Linux já vem o que precisa. Ler de um `.pcap` funciona sem nada disso.

## Uso

Capturar 50 pacotes na interface padrão (precisa de admin/root):

```
python cli.py -n 50
```

Escutar uma interface específica, com filtro:

```
python cli.py -i eth0 -f "tcp port 443" -n 100
```

Ler de um arquivo salvo, sem capturar:

```
python cli.py --pcap captura.pcap
```

Salvar a captura e ver só o resumo no fim:

```
python cli.py -n 200 --salvar minha_captura --quieto
```

Cada pacote sai numa linha e, no fim, vem o resumo:

```
TCP  192.168.0.10:40000 -> 93.184.216.34:80   54 bytes
TCP  93.184.216.34:80 -> 192.168.0.10:40000   54 bytes
UDP  192.168.0.10:53000 -> 8.8.8.8:53         42 bytes
ICMP 192.168.0.10 -> 192.168.0.1              42 bytes

total de pacotes: 50

por protocolo:
  TCP    38
  UDP    9
  ICMP   2
  ARP    1

quem mais falou:
  192.168.0.10     31
  93.184.216.34    8
```

## Onde ficam as capturas

Com `--salvar nome`, ele gera dois arquivos na pasta atual: `nome.txt` (uma linha por pacote, igual à tela) e `nome.jsonl` (um json por linha, fácil de jogar num script depois). Sem `--salvar`, nada vai pro disco.

## Rodando os testes

```
pip install pytest
pytest
```

Os testes montam os pacotes na mão (sem capturar nada), então rodam em qualquer máquina, sem admin.

## Limitações (importante)

Isso é ferramenta de estudo, não substituto de Wireshark/tcpdump. Lê os cabeçalhos (ip, porta, protocolo) e não remonta o conteúdo das conexões. Não decodifica nada criptografado — você vê que existe tráfego HTTPS, não o que tem dentro. A captura ao vivo depende de permissão de admin e, no Windows, do Npcap. Protocolo que eu não tratei explicitamente cai tudo em "outro". E como guardo os contadores em memória, capturar de forma infinita não era a ideia aqui.

## Por que scapy e não socket cru?

Dá pra capturar com raw socket da biblioteca padrão, sem dependência nenhuma — mas aí eu teria que desempacotar cabeçalho de ethernet/ip/tcp no braço, byte por byte, e ainda por cima raw socket pra sniffing no Windows é uma dor. O scapy já entende as camadas e funciona igual nos dois sistemas. Pra uma ferramenta de estudo, troquei uma dependência por um código bem mais legível — valeu a pena.
