# salva a captura em disco: um .txt pra ler e um .jsonl pra processar depois.
import json


def salva_txt(caminho, linha):
    # TODO: abrir o arquivo uma vez só em vez de a cada pacote, mas por enquanto serve
    try:
        with open(caminho, "a", encoding="utf-8") as f:
            f.write(linha + "\n")
    except OSError:
        pass  # não vou derrubar a captura por causa de um log que não gravou


def salva_jsonl(caminho, info):
    if not info:
        return
    try:
        with open(caminho, "a", encoding="utf-8") as f:
            f.write(json.dumps(info, ensure_ascii=False) + "\n")
    except OSError:
        pass
