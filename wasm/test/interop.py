import base64, io, json
from crypt4gh.lib import encrypt, decrypt
k = {n: base64.b64decode(v) for n, v in json.load(open("keys.json")).items()}
plain = open("plain.bin", "rb").read()
out = io.BytesIO()
decrypt([(0, k["aSk"], None)], open("wasm.c4gh", "rb"), out)
assert out.getvalue() == plain, "python could not read wasm output"
print("ok   Python reference decrypts the WASM file")
with open("python.c4gh", "wb") as f:
    encrypt([(0, k["bSk"], k["aPk"])], io.BytesIO(plain), f)
