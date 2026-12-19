import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fw_catalog as fc

root = "."
probed_ok = probed_fail = 0
sig_true = sig_false = 0
fail_examples = []

for full in fc.walk_collection(root):
    if fc.should_skip(os.path.relpath(full, root)):
        continue
    try:
        size = os.path.getsize(full)
    except OSError:
        continue
    if size < 0x10208:
        continue
    # Read the whole file -- same fix as classify_file(): the old capped
    # ~0x21000-byte read never reached KF_UHD_SIG, which can sit well
    # over a megabyte into a real Normal firmware's decrypted body.
    with open(full, "rb") as f:
        full_data = f.read()
    # Only look at files that the plaintext header itself calls Normal --
    # same scope as classify_file()'s real-data path.
    kf = fc.scan_kernel_header(full_data[:0x200])
    if not (kf and kf.get("file_type", "").lower().startswith("normal")):
        continue
    nf = fc.scan_normal_firmware(full_data)
    if nf is None:
        probed_fail += 1
        if len(fail_examples) < 8:
            fail_examples.append(full)
        continue
    probed_ok += 1
    if nf["uhd_signature_found"]:
        sig_true += 1
    else:
        sig_false += 1

print("Normal files where probe_normal_layout SUCCEEDED:", probed_ok)
print("  of those, UHD signature FOUND:", sig_true)
print("  of those, UHD signature NOT found:", sig_false)
print("Normal files where probe_normal_layout FAILED (no envelope detected):", probed_fail)
if fail_examples:
    print("example failures:")
    for p in fail_examples:
        print(" ", p)
