# Chacha20 - Poly1305 (authenticated stream cypher, password-based key)

import os, base64
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

def derive_key(password, salt):
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, 600000).derive(password.encode())

def encrypt(message, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = ChaCha20Poly1305(derive_key(password, salt)).encrypt(nonce, message.encode(), None)
    return base64.b64encode(salt + nonce + ct).decode()

def decrypt(token, password):
    raw = base64.b64decode(token)
    salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
    return ChaCha20Poly1305(derive_key(password, salt)).decrypt(nonce, ct, None).decode()

def main():
    message = input("Enter the message to decrypt: ")
    password = input("Enter a password: ")
    token =encrypt(message, password)
    print("Encrypted message" + token)
    if input("Do you want to decrypt the cipher? (yes/no): ").strip().lower() in ("yes", "y"):
        pwd = input("Enter the password to decrypt: ")
        try:
            print("same password?", pwd == password)
            print ("Decrypted message: " + decrypt(token, pwd))
        except Exception:
            print("Decryption failed: Wrong password or corruppted data.") 
    else:
        print("Deryption skipped.")


main()


