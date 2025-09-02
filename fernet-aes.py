# Andrés David Gómez Marín
# Ejercicio Cifrado Simétrico Moderno — Fernet y AES-GCM (texto y archivos)
# Requiere: pip install cryptography

import os
import base64
from typing import Optional

# --- cryptography (alto nivel Fernet y AEAD AESGCM) ---
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ------------------ Utilidades generales ------------------

def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("utf-8")

def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s.encode("utf-8"))

def leer_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()

def escribir_bytes(path: str, data: bytes):
    with open(path, "wb") as f:
        f.write(data)

def pedir_path(msg: str) -> str:
    p = input(msg).strip()
    return p

# ------------------ Gestión de claves ------------------
# Guardamos claves como Base64 URL-safe para que sean "copiables" en texto.

def guardar_clave_b64(path: str, key_raw: bytes):
    escribir_bytes(path, base64.urlsafe_b64encode(key_raw))
    print(f"Clave guardada en: {path}")

def cargar_clave_b64(path: str) -> bytes:
    data = leer_bytes(path)
    return base64.urlsafe_b64decode(data)

def elegir_clave_interactivo(nombre_alg: str, longitud_aes: Optional[int] = None) -> bytes:
    """
    nombre_alg: 'FERNET' o 'AESGCM'
    longitud_aes: 16 (AES-128) o 32 (AES-256) cuando aplique
    """
    print(f"\n[{nombre_alg}] 1) Generar nueva clave  2) Usar clave existente (archivo .key)")
    op = input("Elige opción: ").strip()
    if op == "1":
        if nombre_alg == "FERNET":
            key = Fernet.generate_key()  # ya viene en Base64 (32 bytes urlsafe b64)
            # Para consistencia, persistimos su *raw* (decodificado), no el texto
            raw = base64.urlsafe_b64decode(key)
        else:  # AESGCM
            if longitud_aes not in (16, 32):
                longitud_aes = 32  # por defecto AES-256
            raw = os.urandom(longitud_aes)
        ruta = pedir_path("Ruta para guardar la clave (p. ej. clave.key): ")
        guardar_clave_b64(ruta, raw)
        return raw
    else:
        ruta = pedir_path("Ruta de la clave existente (.key): ")
        raw = cargar_clave_b64(ruta)
        return raw

# ------------------ Fernet: texto y archivo ------------------

def fernet_cifrar_texto():
    # Fernet espera una clave de 32 bytes (internamente maneja cifrado+HMAC)
    raw = elegir_clave_interactivo("FERNET")
    key_b64 = base64.urlsafe_b64encode(raw)  # Fernet usa clave en base64
    f = Fernet(key_b64)
    texto = input("Texto a cifrar: ")
    token = f.encrypt(texto.encode("utf-8"))  # bytes Base64-safe
    print("\n[OK] Texto cifrado (Fernet):")
    print(token.decode("utf-8"))

def fernet_descifrar_texto():
    raw = elegir_clave_interactivo("FERNET")
    key_b64 = base64.urlsafe_b64encode(raw)
    f = Fernet(key_b64)
    token_str = input("Pega el token (Base64) a descifrar: ").strip()
    try:
        plano = f.decrypt(token_str.encode("utf-8")).decode("utf-8")
        print("\n[OK] Texto descifrado (Fernet):")
        print(plano)
    except Exception as e:
        print(f"[Error] No se pudo descifrar: {e}")

def fernet_cifrar_archivo():
    raw = elegir_clave_interactivo("FERNET")
    key_b64 = base64.urlsafe_b64encode(raw)
    f = Fernet(key_b64)
    src = pedir_path("Archivo de entrada: ")
    data = leer_bytes(src)
    token = f.encrypt(data)
    dst = src + ".fernet"
    escribir_bytes(dst, token)
    print(f"[OK] Archivo cifrado -> {dst}")

def fernet_descifrar_archivo():
    raw = elegir_clave_interactivo("FERNET")
    key_b64 = base64.urlsafe_b64encode(raw)
    f = Fernet(key_b64)
    src = pedir_path("Archivo .fernet: ")
    token = leer_bytes(src)
    try:
        data = f.decrypt(token)
        # quitar sufijo .fernet si está
        dst = src[:-7] if src.endswith(".fernet") else (src + ".dec")
        escribir_bytes(dst, data)
        print(f"[OK] Archivo descifrado -> {dst}")
    except Exception as e:
        print(f"[Error] No se pudo descifrar: {e}")

# ------------------ AES-GCM: texto y archivo ------------------
# Empaquetamos como: nonce (12 bytes) + ciphertext (incluye tag). Para texto se imprime Base64.

GCM_HEADER = b"GCM1"  # cabecera para archivos .gcm

def aesgcm_cifrar_texto():
    raw = elegir_clave_interactivo("AESGCM", longitud_aes=32)  # AES-256 por defecto
    aes = AESGCM(raw)
    nonce = os.urandom(12)  # 96-bit nonce recomendado
    texto = input("Texto a cifrar: ")
    ct = aes.encrypt(nonce, texto.encode("utf-8"), None)
    blob = nonce + ct
    print("\n[OK] Texto cifrado (AES-GCM, Base64 nonce+ciphertext):")
    print(b64e(blob))

def aesgcm_descifrar_texto():
    raw = elegir_clave_interactivo("AESGCM", longitud_aes=32)
    aes = AESGCM(raw)
    blob_b64 = input("Pega el Base64 (nonce+ciphertext): ").strip()
    try:
        blob = b64d(blob_b64)
        nonce, ct = blob[:12], blob[12:]
        plano = aes.decrypt(nonce, ct, None).decode("utf-8")
        print("\n[OK] Texto descifrado (AES-GCM):")
        print(plano)
    except Exception as e:
        print(f"[Error] No se pudo descifrar: {e}")

def aesgcm_cifrar_archivo():
    raw = elegir_clave_interactivo("AESGCM", longitud_aes=32)
    aes = AESGCM(raw)
    src = pedir_path("Archivo de entrada: ")
    data = leer_bytes(src)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, data, None)
    out = GCM_HEADER + nonce + ct
    dst = src + ".gcm"
    escribir_bytes(dst, out)
    print(f"[OK] Archivo cifrado -> {dst}")

def aesgcm_descifrar_archivo():
    raw = elegir_clave_interactivo("AESGCM", longitud_aes=32)
    aes = AESGCM(raw)
    src = pedir_path("Archivo .gcm: ")
    blob = leer_bytes(src)
    try:
        if not blob.startswith(GCM_HEADER):
            raise ValueError("Cabecera GCM inválida.")
        nonce = blob[4:16]
        ct = blob[16:]
        data = aes.decrypt(nonce, ct, None)
        dst = src[:-4] if src.endswith(".gcm") else (src + ".dec")
        escribir_bytes(dst, data)
        print(f"[OK] Archivo descifrado -> {dst}")
    except Exception as e:
        print(f"[Error] No se pudo descifrar: {e}")

# ------------------ Menú ------------------

def menu():
    print("\n=== CIFRADO SIMÉTRICO MODERNO ===")
    print("1) Fernet: cifrar texto")
    print("2) Fernet: descifrar texto")
    print("3) Fernet: cifrar archivo")
    print("4) Fernet: descifrar archivo")
    print("5) AES-GCM: cifrar texto")
    print("6) AES-GCM: descifrar texto")
    print("7) AES-GCM: cifrar archivo")
    print("8) AES-GCM: descifrar archivo")
    print("9) Salir")
    return input("Elige una opción: ").strip()

def main():
    while True:
        op = menu()
        if   op == "1": fernet_cifrar_texto()
        elif op == "2": fernet_descifrar_texto()
        elif op == "3": fernet_cifrar_archivo()
        elif op == "4": fernet_descifrar_archivo()
        elif op == "5": aesgcm_cifrar_texto()
        elif op == "6": aesgcm_descifrar_texto()
        elif op == "7": aesgcm_cifrar_archivo()
        elif op == "8": aesgcm_descifrar_archivo()
        elif op == "9":
            print("Saliendo. ¡Hasta luego!")
            break
        else:
            print("Opción no válida, intenta de nuevo.")

if __name__ == "__main__":
    main()