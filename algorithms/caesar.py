import re
from pathlib import Path

html = Path("CIPHERLAB_Updatedfff.html").read_text(encoding="utf-8")
block = re.search(r"const PY_CODE\s*=\s*\{(.*?)\n\};", html, re.S).group(1)

keys = ["caesar", "playfair", "hill", "des", "rsa", "aes", "hashing"]
out_dir = Path("algorithms")
out_dir.mkdir(exist_ok=True)

for i, k in enumerate(keys):
    start = re.search(rf"(?m)^{k}:\s*`", block).end()
    if i + 1 < len(keys):
        end = re.search(rf"(?m)^{keys[i+1]}:\s*`", block).start()
        code = block[start:end].rsplit("`,", 1)[0]
    else:
        code = block[start:].rsplit("`", 1)[0]
    code = code.replace("\\\\", "\\").replace("\\`", "`")
    (out_dir / f"{k}.py").write_text(code, encoding="utf-8")
