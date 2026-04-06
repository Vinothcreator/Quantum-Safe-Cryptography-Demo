from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
import time

def run_ecdsa():
    start = time.perf_counter()

    # Key generation
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    # Sign a message
    message = b"quantum-safe demo message"
    signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))

    # Verify
    try:
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        verified = True
    except Exception:
        verified = False

    elapsed = (time.perf_counter() - start) * 1000

    pub_bytes = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    return {
        "algorithm": "ECDSA-P256",
        "public_key_size": len(pub_bytes),
        "signature_size": len(signature),
        "message": message.decode(),
        "signature_valid": verified,
        "time_ms": round(elapsed, 3),
    }
