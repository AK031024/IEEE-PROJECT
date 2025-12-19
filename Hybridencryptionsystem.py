from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import base64

LAYERS = 2

def generate_rsa_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    return private_key, private_key.public_key()

def encrypt_layer(data, public_key):
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, data, None)

    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return {
        "ciphertext": ciphertext,
        "nonce": nonce,
        "encrypted_key": encrypted_key
    }

def decrypt_layer(layer, private_key):
    aes_key = private_key.decrypt(
        layer["encrypted_key"],
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(layer["nonce"], layer["ciphertext"], None)

def main():
    message = input("Enter message to encrypt: ").encode()

    rsa_keys = [generate_rsa_keys() for _ in range(LAYERS)]

    layers = []
    data = message

    print("\n--- SERIAL ENCRYPTION STARTED ---\n")

    for i in range(LAYERS):
        layer = encrypt_layer(data, rsa_keys[i][1])
        layers.append(layer)

        combined = (
            layer["ciphertext"] +
            layer["nonce"] +
            layer["encrypted_key"]
        )

        print(f"Ciphertext after Layer {i + 1} (Base64):")
        print(base64.b64encode(combined).decode(), "\n")

        data = combined
        print(f"Layer {i + 1} encryption complete\n")

    choice = input("Do you want to decrypt? (y/n): ")

    if choice.lower() == "y":
        print("\n--- SERIAL DECRYPTION STARTED ---\n")
        data = layers[-1]["ciphertext"]

        for i in reversed(range(LAYERS)):
            data = decrypt_layer(layers[i], rsa_keys[i][0])
            print(f"Layer {i + 1} decryption complete")

        print("\nRecovered Plaintext:", data.decode())
    else:
        print("\nDecryption skipped. Ciphertext remains encrypted.")

if __name__ == "__main__":
    main()
