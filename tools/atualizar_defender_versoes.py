"""Le a pagina "Latest security intelligence updates" da Microsoft e grava
as versoes de security intelligence, engine e platform em
_data/defender_versoes.json. So grava se mudou. Se a leitura falhar, nao
toca no arquivo e sai com erro (o GitHub marca a execucao em vermelho)."""
import html
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

URL = "https://www.microsoft.com/en-us/wdsi/defenderupdates"
ARQ = Path(__file__).resolve().parent.parent / "_data" / "defender_versoes.json"


def extrair(pagina: str) -> dict:
    texto = re.sub(r"<script.*?</script>|<style.*?</style>", " ", pagina, flags=re.S | re.I)
    texto = html.unescape(re.sub(r"<[^>]+>", " ", texto))
    texto = re.sub(r"\s+", " ", texto)
    intel = re.search(r"(?<!Engine )(?<!Platform )Version:\s*(1\.\d{3}\.\d+\.\d+)", texto)
    engine = re.search(r"Engine Version:\s*(1\.1\.\d+\.\d+)", texto)
    plat = re.search(r"Platform Version:\s*(4\.18\.\d+\.\d+)", texto)
    rel = re.search(r"Released:\s*(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s*[AP]M)", texto)
    if not (intel and engine and plat and rel):
        faltou = [n for n, m in (("intelligence", intel), ("engine", engine), ("platform", plat), ("released", rel)) if not m]
        raise ValueError("Nao achei na pagina: " + ", ".join(faltou))
    publicada = datetime.strptime(rel.group(1).replace("  ", " "), "%m/%d/%Y %I:%M:%S %p").replace(tzinfo=timezone.utc)
    return {
        "intelligence": intel.group(1),
        "engine": engine.group(1),
        "platform": plat.group(1),
        "publicada_utc": publicada.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fonte": URL,
    }


def main() -> int:
    req = urllib.request.Request(URL, headers={"User-Agent": "Mozilla/5.0 (blog mikionakamaru.github.io)"})
    with urllib.request.urlopen(req, timeout=60) as r:
        pagina = r.read().decode("utf-8", "replace")
    novo = extrair(pagina)
    atual = json.loads(ARQ.read_text(encoding="utf-8")) if ARQ.exists() else {}
    if atual == novo:
        print("Sem mudanca:", novo["intelligence"])
        return 0
    ARQ.write_text(json.dumps(novo, indent=2) + "\n", encoding="utf-8")
    print("Atualizado:", novo)
    return 0


if __name__ == "__main__":
    sys.exit(main())
