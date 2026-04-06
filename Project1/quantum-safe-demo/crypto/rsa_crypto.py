from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
import time
import os

def run_rsa():
    start = time.perf_counter()

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    message = os.urandom(32)  # simulate a shared secret
    ciphertext = public_key.encrypt(
        message,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    decrypted = private_key.decrypt(
        ciphertext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    elapsed = (time.perf_counter() - start) * 1000

    pub_bytes = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    return {
        "algorithm": "RSA-2048",
        "public_key_size": len(pub_bytes),
        "ciphertext_size": len(ciphertext),
        "shared_secret": message.hex()[:32] + "...",
        "secrets_match": message == decrypted,
        "time_ms": round(elapsed, 3),
    }
