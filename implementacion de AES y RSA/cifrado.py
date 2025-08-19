from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
import base64

### AES FUNCTIONS ###

def aes_encrypt(message, key):
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(message.encode())
    return {
        'ciphertext': base64.b64encode(ciphertext).decode(),
        'nonce': base64.b64encode(cipher.nonce).decode(),
        'tag': base64.b64encode(tag).decode()
    }

def aes_decrypt(enc_dict, key):
    try:
        cipher = AES.new(key, AES.MODE_EAX, nonce=base64.b64decode(enc_dict['nonce']))
        plaintext = cipher.decrypt_and_verify(base64.b64decode(enc_dict['ciphertext']), base64.b64decode(enc_dict['tag']))
        return plaintext.decode()
    except Exception as e:
        return f"Error al descifrar: {e}"

### RSA FUNCTIONS ###

def generate_rsa_keys():
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    return private_key, public_key

def rsa_encrypt(message, public_key_bytes):
    public_key = RSA.import_key(public_key_bytes)
    cipher_rsa = PKCS1_OAEP.new(public_key)
    ciphertext = cipher_rsa.encrypt(message.encode())
    return base64.b64encode(ciphertext).decode()

def rsa_decrypt(ciphertext_b64, private_key_bytes):
    private_key = RSA.import_key(private_key_bytes)
    cipher_rsa = PKCS1_OAEP.new(private_key)
    try:
        plaintext = cipher_rsa.decrypt(base64.b64decode(ciphertext_b64))
        return plaintext.decode()
    except Exception as e:
        return f"Error al descifrar: {e}"

### DEMO USAGE ###

if __name__ == "__main__":
    print("=== DEMOSTRACIÓN DE CIFRADO AES ===")
    mensaje = "Esto es un texto secreto."
    clave_aes = get_random_bytes(16)
    print(f"Mensaje original: {mensaje}")
    enc_aes = aes_encrypt(mensaje, clave_aes)
    print("Mensaje cifrado (AES):", enc_aes)
    dec_aes = aes_decrypt(enc_aes, clave_aes)
    print("Mensaje descifrado (AES):", dec_aes)
    
    print("\n=== DEMOSTRACIÓN DE CIFRADO RSA ===")
    mensaje_rsa = "Este es otro texto secreto."
    private_key, public_key = generate_rsa_keys()
    print("Clave pública RSA:", public_key.decode())
    cifrado_rsa = rsa_encrypt(mensaje_rsa, public_key)
    print("Mensaje cifrado (RSA):", cifrado_rsa)
    descifrado_rsa = rsa_decrypt(cifrado_rsa, private_key)
    print("Mensaje descifrado (RSA):", descifrado_rsa)