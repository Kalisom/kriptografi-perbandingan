
"""
============================================================
  Perbandingan Kriptografi Simetris vs Asimetris
  Implementasi: AES/Fernet (Simetris) & RSA (Asimetris)
============================================================
"""

import time
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization


def separator(title=""):
    print("\n" + "=" * 62)
    if title:
        print(f"  {title}")
        print("=" * 62)


def run_symmetric(plaintext):
    separator("1. SYMMETRIC CRYPTOGRAPHY — AES/Fernet")

    # Generate kunci simetris
    sym_key = Fernet.generate_key()
    fernet = Fernet(sym_key)

    print(f"  Algoritma      : AES-128-CBC + HMAC-SHA256 (via Fernet)")
    print(f"  Kunci (base64) : {sym_key[:40].decode()}...")
    print(f"  Ukuran kunci   : {len(sym_key)} bytes")

    # Enkripsi
    t0 = time.perf_counter()
    ciphertext = fernet.encrypt(plaintext)
    enc_time = (time.perf_counter() - t0) * 1000

    # Dekripsi
    t0 = time.perf_counter()
    decrypted = fernet.decrypt(ciphertext)
    dec_time = (time.perf_counter() - t0) * 1000

    print(f"\n  [ENKRIPSI]")
    print(f"    Plaintext    : {plaintext.decode()}")
    print(f"    Ciphertext   : {ciphertext[:60].decode()}...")
    print(f"    Ukuran asal  : {len(plaintext)} bytes")
    print(f"    Ukuran cipher: {len(ciphertext)} bytes")
    print(f"    Waktu        : {enc_time:.4f} ms")

    print(f"\n  [DEKRIPSI]")
    print(f"    Hasil        : {decrypted.decode()}")
    print(f"    Waktu        : {dec_time:.4f} ms")
    print(f"    Berhasil     : {'✓ YA' if decrypted == plaintext else '✗ TIDAK'}")

    return {
        "key_size_bit": 256,
        "key_count": 1,
        "plaintext_size": len(plaintext),
        "ciphertext_size": len(ciphertext),
        "enc_time_ms": enc_time,
        "dec_time_ms": dec_time,
        "padding": "PKCS7 + HMAC-SHA256",
        "use_case": "Data besar / real-time",
    }


def run_asymmetric(plaintext):
    separator("2. ASYMMETRIC CRYPTOGRAPHY — RSA-2048")

    # Generate key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    )

    pub_pem = public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )

    print(f"  Algoritma      : RSA-2048 + OAEP (SHA-256)")
    print(f"  Ukuran kunci   : 2048 bit")
    print(f"  Public key     : {len(pub_pem)} bytes")
    print(f"  Private key    : {len(priv_pem)} bytes")

    oaep_padding = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )

    # Enkripsi
    t0 = time.perf_counter()
    ciphertext = public_key.encrypt(plaintext, oaep_padding)
    enc_time = (time.perf_counter() - t0) * 1000

    # Dekripsi
    t0 = time.perf_counter()
    decrypted = private_key.decrypt(ciphertext, oaep_padding)
    dec_time = (time.perf_counter() - t0) * 1000

    print(f"\n  [ENKRIPSI] — menggunakan Public Key")
    print(f"    Plaintext    : {plaintext.decode()}")
    print(f"    Ciphertext   : {ciphertext.hex()[:60]}...")
    print(f"    Ukuran asal  : {len(plaintext)} bytes")
    print(f"    Ukuran cipher: {len(ciphertext)} bytes")
    print(f"    Waktu        : {enc_time:.4f} ms")

    print(f"\n  [DEKRIPSI] — menggunakan Private Key")
    print(f"    Hasil        : {decrypted.decode()}")
    print(f"    Waktu        : {dec_time:.4f} ms")
    print(f"    Berhasil     : {'✓ YA' if decrypted == plaintext else '✗ TIDAK'}")

    return {
        "key_size_bit": 2048,
        "key_count": 2,
        "plaintext_size": len(plaintext),
        "ciphertext_size": len(ciphertext),
        "enc_time_ms": enc_time,
        "dec_time_ms": dec_time,
        "padding": "OAEP + SHA-256",
        "use_case": "Pertukaran kunci / autentikasi",
    }


def print_comparison_table(sym, asym):
    separator("3. TABEL PERBANDINGAN")

    col_w = [32, 22, 22]

    def row(a, b, c):
        print(f"  {a:<{col_w[0]}} {b:<{col_w[1]}} {c:<{col_w[2]}}")

    divider = "  " + "-" * (sum(col_w) + 4)

    row("Aspek", "AES/Fernet (Simetris)", "RSA (Asimetris)")
    print(divider)

    row("Jenis Kriptografi", "Simetris", "Asimetris")
    row("Jumlah Kunci", f"{sym['key_count']} kunci",
        f"{asym['key_count']} kunci (pub+priv)")
    row("Ukuran Kunci", f"{sym['key_size_bit']} bit",
        f"{asym['key_size_bit']} bit")
    row("Ukuran Plaintext", f"{sym['plaintext_size']} bytes",
        f"{asym['plaintext_size']} bytes")
    row("Ukuran Ciphertext", f"{sym['ciphertext_size']} bytes",
        f"{asym['ciphertext_size']} bytes")
    row("Waktu Enkripsi", f"{sym['enc_time_ms']:.4f} ms",
        f"{asym['enc_time_ms']:.4f} ms")
    row("Waktu Dekripsi", f"{sym['dec_time_ms']:.4f} ms",
        f"{asym['dec_time_ms']:.4f} ms")
    row("Padding / Mode", sym['padding'], asym['padding'])
    row("Distribusi Kunci", "Harus dirahasiakan",
        "Public key bebas dibagikan")
    row("Kecepatan", "Lebih cepat", "Lebih lambat")
    row("Cocok Untuk", sym['use_case'], asym['use_case'])

    print(divider)


def main():
    print("""
╔══════════════════════════════════════════════════════════════╗
║     PERBANDINGAN KRIPTOGRAFI SIMETRIS vs ASIMETRIS         ║
║     Implementasi: AES/Fernet & RSA-2048                    ║
╚══════════════════════════════════════════════════════════════╝
""")

    plaintext = (
        b"Ini adalah pesan rahasia untuk perbandingan "
        b"kriptografi simetris dan asimetris."
    )

    sym_result = run_symmetric(plaintext)
    asym_result = run_asymmetric(plaintext)

    print_comparison_table(sym_result, asym_result)


if __name__ == "__main__":
    main()

