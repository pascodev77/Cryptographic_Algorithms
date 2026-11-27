# pip install cryptography pycryptodome
# AES-256 in CBC mode (Classic Block-Cipher mode, password-based key)

import os, base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

def derive_key(password, salt):
    kdf = PBKDF2HMAC(hashes.SHA256(), 32, salt, 600000)
    return kdf.derive(password.encode())

def encrypt(message, password):
    salt, iv = os.urandom(16), os.urandom(16)
    padder = padding.PKCS7(128).padder()
    data = padder.update(message.encode()) + padder.finalize()
    enc = Cipher(algorithms.AES(derive_key(password, salt)), modes.CBC(iv)).encryptor()
    return base64.b64encode(salt + iv + enc.update(data) + enc.finalize()).decode()

def decrypt(token, password):
    raw = base64.b64decode(token)
    salt, iv, ct = raw[16], raw[16:32], raw[32:]
    dec = Cipher(algorithms.AES(derive_key(password, salt)), modes.CBC(iv)).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    data = unpadder.update(dec.update(ct) + dec.finalize()) + unpadder.finalize()
    return data.decode()

def main():
    message = input("Enter the message to encrypt: ")
    password = input("Enter the password: ")
    token = encrypt(message, password)
    print("Encrypted message: " + token)
    if input("Do you want to decrypt the cipher? (yes/no): ").strip().lower() in ("yes", "y"):
        pwd = input("Enter the password to decrypt the cipher: ")
        try:
            print("Decrypted message: " +decrypt(token, pwd))
        except Exception:
            print("Decryption failed: Wrong password or corrupted data!!!")
    else:
        print("Decryption skipped.")

main()        

