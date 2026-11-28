"""
Cross-platform TLS Self-Signed Certificate generator script.
Generates RSA 2048-bit private key and self-signed certificate with IP SAN.

Usage:
    python scripts/generate_cert.py <IP_ADDRESS>
Example:
    python scripts/generate_cert.py 127.0.0.1
"""

import sys
import os
import ipaddress
import datetime
from pathlib import Path


def generate_with_openssl(ip_address: str, key_path: Path, crt_path: Path) -> bool:
    import subprocess
    san_ext = f"subjectAltName=IP:{ip_address},IP:127.0.0.1" if ip_address != "127.0.0.1" else "subjectAltName=IP:127.0.0.1"
    cmd = [
        "openssl", "req", "-x509", "-nodes", "-days", "365",
        "-newkey", "rsa:2048",
        "-keyout", str(key_path),
        "-out", str(crt_path),
        "-subj", "/CN=secure-api",
        "-addext", san_ext
    ]
    try:
        subprocess.run(cmd, check=True)
        return True
    except (FileNotFoundError, subprocess.CalledProcessError):
        return False


def generate_with_cryptography(ip_address: str, key_path: Path, crt_path: Path):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    print("Generating certificate using Python 'cryptography' engine...")
    # 1. Generate RSA 2048-bit private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    # 2. Subject and Issuer (Self-signed)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "secure-api"),
    ])

    # 3. IP SAN (include both target IP and 127.0.0.1)
    ip_list = [ipaddress.ip_address(ip_address)]
    if ip_address != "127.0.0.1":
        ip_list.append(ipaddress.ip_address("127.0.0.1"))

    alt_name = x509.SubjectAlternativeName([x509.IPAddress(ip) for ip in ip_list])

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(alt_name, critical=False)
        .sign(private_key, hashes.SHA256())
    )

    # 4. Write Private Key
    with open(key_path, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    # 5. Write Certificate
    with open(crt_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print(f"Key written to: {key_path}")
    print(f"Cert written to: {crt_path}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python scripts/generate_cert.py <IP_ADDRESS>")
        print("Example: python scripts/generate_cert.py 127.0.0.1")
        sys.exit(1)

    ip_str = sys.argv[1].strip()
    base_dir = Path(__file__).resolve().parent.parent
    certs_dir = base_dir / "nginx" / "certs"
    certs_dir.mkdir(parents=True, exist_ok=True)

    key_path = certs_dir / "server.key"
    crt_path = certs_dir / "server.crt"

    print(f"Generating Self-Signed TLS Certificate for IP: {ip_str}")
    success = generate_with_openssl(ip_str, key_path, crt_path)
    if not success:
        print("OpenSSL CLI not found or failed; falling back to Python cryptography...")
        generate_with_cryptography(ip_str, key_path, crt_path)

    print("\n[OK] TLS Certificates ready for Nginx.")


if __name__ == "__main__":
    main()
