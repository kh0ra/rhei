import hashlib
import html
import json
import os
import sys
import tarfile

FIELDS = ("count", "seed", "pk", "sk", "ct", "ss")

SOURCES = {
    "FrodoKEM-976-SHAKE": {
        "download": "frodo976shake.rsp",
        "source": "https://raw.githubusercontent.com/microsoft/PQCrypto-LWEKE/"
                  "a2f9dec8917ccc3464b3378d46b140fa7353320d/FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp",
        "prng": "nist-ctr-drbg",
    },
    "sntrup761": {
        "download": "sntrup761.rsp.html",
        "source": "https://ntruprime.cr.yp.to/nist/ntruprime-20201007/KAT/kem/sntrup761/kat_kem.rsp.html",
        "prng": "nist-ctr-drbg",
    },
    "HQC-3": {
        "download": "hqc3.rsp",
        "source": "https://gitlab.com/pqc-hqc/hqc/-/raw/"
                  "161cd4fdf6b4a5198cf40b3a1243f9f27f13e03d/kats/ref/hqc-3/PQCkemKAT_4602.rsp",
        "prng": "hqc-shake256",
    },
    "Classic-McEliece-460896": {
        "download": "mceliece-kat-20221023.tar.gz",
        "source": "https://classic.mceliece.org/nist/mceliece-kat-20221023.tar.gz",
        "archive_member": "mceliece-kat-20221023/KAT/kem/mceliece460896/kat_kem.rsp",
        "prng": "nist-ctr-drbg",
    },
}

AUXILIARY = {
    "liboqs-kats.json":
        "https://raw.githubusercontent.com/open-quantum-safe/liboqs/0.16.0/tests/KATs/kem/kats.json",
    "pqclean-mceliece460896-META.yml":
        "https://raw.githubusercontent.com/PQClean/PQClean/"
        "1eacfdafc15ddc5d5759d0b85b4cef26627df181/crypto_kem/mceliece460896/META.yml",
}


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def response_text(raw, source):
    if "archive_member" in source:
        return None
    text = raw.decode("utf-8")
    if source["download"].endswith(".html"):
        listing = text.split("<pre>\n", 1)[1].rsplit("</pre>", 1)[0]
        text = html.unescape(listing.split("\n", 1)[1])
    return text


def archive_member_text(path, member):
    with tarfile.open(path) as archive:
        return archive.extractfile(member).read().decode("ascii")


def blocks(text):
    current = []
    for line in text.splitlines():
        if line.split(" = ")[0] in FIELDS:
            current.append(line + "\n")
            if len(current) == len(FIELDS):
                assert tuple(entry.split(" = ")[0] for entry in current) == FIELDS
                yield "".join(current)
                current = []
    assert not current


def pqclean_nistkat(meta_path):
    for line in open(meta_path, encoding="utf-8"):
        if line.startswith("nistkat-sha256:"):
            return line.split(":", 1)[1].strip()
    raise ValueError(meta_path)


def decapsulation_lines(block):
    return "".join(line + "\n" for line in block.splitlines() if line.split(" = ")[0] in ("count", "sk", "ct", "ss"))


def main(download_dir, out_dir):
    liboqs = json.load(open(os.path.join(download_dir, "liboqs-kats.json")))
    families = {}
    for name, source in SOURCES.items():
        path = os.path.join(download_dir, source["download"])
        raw = open(path, "rb").read()
        text = response_text(raw, source)
        if text is None:
            text = archive_member_text(path, source["archive_member"])
        found = list(blocks(text))
        digests = [sha256_hex(block.encode("ascii")) for block in found]
        entry = dict(source)
        entry["download_sha256"] = sha256_hex(raw)
        entry["blocks"] = digests
        entry["liboqs_single"] = liboqs[name]["single"]
        entry["liboqs_all"] = liboqs[name]["all"]
        entry["official_matches_liboqs"] = (
            digests[0] == entry["liboqs_single"]
            and sha256_hex("\n".join(found).encode("ascii")) == entry["liboqs_all"])
        if name == "Classic-McEliece-460896":
            entry["pqclean_nistkat"] = pqclean_nistkat(
                os.path.join(download_dir, "pqclean-mceliece460896-META.yml"))
            assert digests[0] == entry["pqclean_nistkat"], name
        if not entry["official_matches_liboqs"]:
            entry["decaps_file"] = f"{name}_decaps.rsp"
            open(os.path.join(out_dir, entry["decaps_file"]), "w", encoding="ascii").write(
                "".join(decapsulation_lines(block) for block in found))
        families[name] = entry
        verdict = "identical" if entry["official_matches_liboqs"] else "DIFFERENT (decapsulation vectors written)"
        print(f"{name:26s} {len(digests):3d} official blocks; versus liboqs 0.16.0 published digests: {verdict}")
    auxiliary = {
        name: {"source": url, "download_sha256": sha256_hex(open(os.path.join(download_dir, name), "rb").read())}
        for name, url in AUXILIARY.items()}
    with open(os.path.join(out_dir, "digests.json"), "w") as handle:
        json.dump({"families": families, "auxiliary": auxiliary}, handle, indent=1, sort_keys=True)
        handle.write("\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
