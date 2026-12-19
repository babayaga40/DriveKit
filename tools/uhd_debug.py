import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fw_catalog as fc

path = None
for r, d, files in os.walk("."):
    for f in files:
        if f == "S8D31051.104":
            path = os.path.join(r, f)

if not path:
    print("S8D31051.104 not found under current directory -- run this from your collection folder")
    sys.exit(1)

with open(path, "rb") as f:
    data = f.read()

print("file:", path, "size:", len(data))
probed = fc.probe_normal_layout(data)
print("probe_normal_layout result:", probed)

if not probed:
    for ks, cs, name in [(0x200, 0x10200, "standard"), (0x10200, 0x20200, "extended")]:
        if cs + 8 > len(data):
            print(name, "file too small for this candidate")
            continue
        head = fc.decrypt_normal_prefix(data, ks, cs, 8)
        print(name, "decrypted first 8 bytes:", head, "raw ciphertext there:", data[cs:cs + 8].hex())
else:
    nf = fc.scan_normal_firmware(data)
    print("scan_normal_firmware result:", {k: v for k, v in nf.items() if k != "head_full"})
