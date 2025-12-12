from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256


def generate_keypair(bits: int = 2048):
    """Generate an RSA keypair.

    Returns tuple (private_key_obj, public_key_obj)
    """
    key = RSA.generate(bits)
    private_key = key
    public_key = key.publickey()
    return private_key, public_key


def save_keypair(private_key, private_path: str, public_path: str):
    """Save keys to files in PEM format."""
    with open(private_path, 'wb') as f:
        f.write(private_key.export_key('PEM'))
    with open(public_path, 'wb') as f:
        f.write(private_key.publickey().export_key('PEM'))


def load_private_key(path: str):
    with open(path, 'rb') as f:
        return RSA.import_key(f.read())


def load_public_key(path: str):
    with open(path, 'rb') as f:
        return RSA.import_key(f.read())


def sign_message(private_key, message: bytes) -> bytes:
    """Sign a message (bytes) using RSA PKCS#1 v1.5 and SHA-256.

    Returns the signature bytes.
    """
    h = SHA256.new(message)
    signer = pkcs1_15.new(private_key)
    signature = signer.sign(h)
    return signature


def verify_signature(public_key, message: bytes, signature: bytes) -> bool:
    """Verify a signature. Returns True if valid, False otherwise."""
    h = SHA256.new(message)
    verifier = pkcs1_15.new(public_key)
    try:
        verifier.verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False


# Example: Generate RSA signature for a name input
if __name__ == '__main__':
    # Ask user for a name
    name = input("Enter a name to generate RSA signature: ").strip()

    # Generate RSA keypair
    private_key, public_key = generate_keypair(2048)

    # Convert name to bytes
    message_bytes = name.encode('utf-8')

    # Sign the name
    signature = sign_message(private_key, message_bytes)

    print("=== RESULTS ===")
    print(f"Name: {name}")
    print("Private Key (PEM):", private_key.export_key().decode())
    print("Public Key (PEM):", public_key.export_key().decode())
    print("Signature (bytes):", signature)


