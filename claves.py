# Autor: Andres
# Ejercicio: Firma Digital con RSA-PSS y SHA-256
# Menú: generar claves / firmar texto / verificar texto / firmar archivo / verificar archivo / demo-fallo

import os, base64, getpass
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key, load_pem_public_key,
    Encoding, PrivateFormat, PublicFormat, BestAvailableEncryption, NoEncryption
)

# -------- Utilidades de Base64 --------

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))

# -------- Claves: generar / guardar / cargar --------

def generar_claves_rsa(bits: int = 2048) -> rsa.RSAPrivateKey:
    # Genero una clave privada RSA (e=65537 es el estándar)
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)

def guardar_privada_pem(priv, path: str, passphrase: Optional[str] = None):
    # Serializo la privada en PEM, cifrada con contraseña si se indicó
    if passphrase:
        enc = BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        enc = NoEncryption()
    pem = priv.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )
    with open(path, "wb") as f:
        f.write(pem)
    print(f"[OK] Clave PRIVADA guardada en: {path}")

def guardar_publica_pem(pub, path: str):
    pem = pub.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo
    )
    with open(path, "wb") as f:
        f.write(pem)
    print(f"[OK] Clave PÚBLICA guardada en: {path}")

def cargar_privada_pem(path: str, passphrase: Optional[str] = None):
    with open(path, "rb") as f:
        pem = f.read()
    return load_pem_private_key(
        pem,
        password=None if not passphrase else passphrase.encode("utf-8")
    )

def cargar_publica_pem(path: str):
    with open(path, "rb") as f:
        pem = f.read()
    return load_pem_public_key(pem)

# -------- Firma / Verificación (bytes) --------

def firmar_bytes(priv, data: bytes) -> bytes:
    # RSA-PSS con SHA-256 (esquema recomendado)
    return priv.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

def verificar_bytes(pub, data: bytes, firma: bytes) -> bool:
    try:
        pub.verify(
            firma,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False

# -------- Helpers de I/O --------

def leer_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()

def escribir_bytes(path: str, data: bytes):
    with open(path, "wb") as f:
        f.write(data)

# -------- Operaciones del menú --------

def op_generar_claves():
    bits_str = input("Tamaño de clave RSA (2048 recomendado): ").strip()
    bits = 2048
    if bits_str.isdigit():
        b = int(bits_str)
        if b >= 2048:
            bits = b
    print(f"Generando RSA {bits} bits...")
    priv = generar_claves_rsa(bits)
    pub = priv.public_key()

    ruta_priv = input("Archivo para clave PRIVADA (ej. privada.pem): ").strip() or "privada.pem"
    ruta_pub  = input("Archivo para clave PÚBLICA (ej. publica.pem): ").strip() or "publica.pem"
    usar_pass = input("¿Cifrar la privada con contraseña? (s/n): ").strip().lower() == "s"
    passphrase = None
    if usar_pass:
        p1 = getpass.getpass("Contraseña de la clave privada: ")
        p2 = getpass.getpass("Repite la contraseña: ")
        if p1 != p2:
            print("No coinciden. Guardaré sin contraseña.")
        else:
            passphrase = p1

    guardar_privada_pem(priv, ruta_priv, passphrase)
    guardar_publica_pem(pub, ruta_pub)

def op_firmar_texto():
    ruta_priv = input("Ruta clave PRIVADA (PEM): ").strip()
    usar_pass = input("¿La privada tiene contraseña? (s/n): ").strip().lower() == "s"
    passphrase = getpass.getpass("Contraseña: ") if usar_pass else None
    priv = cargar_privada_pem(ruta_priv, passphrase)

    texto = input("Texto a firmar: ")
    firma = firmar_bytes(priv, texto.encode("utf-8"))
    print("\nFIRMA (Base64):")
    print(b64e(firma))

def op_verificar_texto():
    ruta_pub = input("Ruta clave PÚBLICA (PEM): ").strip()
    pub = cargar_publica_pem(ruta_pub)

    texto = input("Texto original: ")
    firma_b64 = input("Firma (Base64): ").strip()
    ok = verificar_bytes(pub, texto.encode("utf-8"), b64d(firma_b64))
    print("\nVerificación:", "VÁLIDA ✅" if ok else "INVÁLIDA ❌")

def op_firmar_archivo():
    ruta_priv = input("Ruta clave PRIVADA (PEM): ").strip()
    usar_pass = input("¿La privada tiene contraseña? (s/n): ").strip().lower() == "s"
    passphrase = getpass.getpass("Contraseña: ") if usar_pass else None
    priv = cargar_privada_pem(ruta_priv, passphrase)

    src = input("Archivo a firmar: ").strip()
    data = leer_bytes(src)
    firma = firmar_bytes(priv, data)

    # Guardamos firma en archivo .sig (Base64)
    dst = src + ".sig"
    escribir_bytes(dst, base64.b64encode(firma))
    print(f"\n[OK] Firma generada -> {dst}")

def op_verificar_archivo():
    ruta_pub = input("Ruta clave PÚBLICA (PEM): ").strip()
    pub = cargar_publica_pem(ruta_pub)

    src = input("Archivo original: ").strip()
    sig_path = input("Archivo de firma (.sig Base64): ").strip()
    data = leer_bytes(src)
    sig_b64 = leer_bytes(sig_path).decode("utf-8").strip()
    ok = verificar_bytes(pub, data, b64d(sig_b64))
    print("\nVerificación:", "VÁLIDA ✅" if ok else "INVÁLIDA ❌")

def op_demo_fallo():
    # Demostración: firmo un texto, lo altero y muestro que la verificación falla.
    print("Demo: firmar → alterar mensaje → verificar falla")
    ruta_priv = input("Ruta clave PRIVADA (PEM): ").strip()
    usar_pass = input("¿La privada tiene contraseña? (s/n): ").strip().lower() == "s"
    passphrase = getpass.getpass("Contraseña: ") if usar_pass else None
    priv = cargar_privada_pem(ruta_priv, passphrase)
    pub = priv.public_key()

    texto = input("Texto original: ")
    firma = firmar_bytes(priv, texto.encode("utf-8"))
    print("Firma (Base64):", b64e(firma))

    # Altero el texto (agrego un punto final si no tiene; si tiene, cambio una letra)
    if texto.endswith("."):
        texto_alterado = texto[:-1] + "!"
    else:
        texto_alterado = texto + "."
    print("Texto ALTERADO:", texto_alterado)

    ok1 = verificar_bytes(pub, texto.encode("utf-8"), firma)
    ok2 = verificar_bytes(pub, texto_alterado.encode("utf-8"), firma)
    print("Verificar ORIGINAL :", "VÁLIDA ✅" if ok1 else "INVÁLIDA ❌")
    print("Verificar ALTERADO :", "VÁLIDA ✅" if ok2 else "INVÁLIDA ❌")

# -------- Menú --------

def menu():
    print("\n=== FIRMA DIGITAL (RSA-PSS / SHA-256) ===")
    print("1) Generar par de claves")
    print("2) Firmar TEXTO")
    print("3) Verificar TEXTO")
    print("4) Firmar ARCHIVO")
    print("5) Verificar ARCHIVO")
    print("6) Demo: modificar mensaje y ver que la firma falle")
    print("7) Salir")
    return input("Elige una opción: ").strip()

def main():
    while True:
        op = menu()
        if   op == "1": op_generar_claves()
        elif op == "2": op_firmar_texto()
        elif op == "3": op_verificar_texto()
        elif op == "4": op_firmar_archivo()
        elif op == "5": op_verificar_archivo()
        elif op == "6": op_demo_fallo()
        elif op == "7":
            print("Saliendo. ¡Hasta luego!")
            break
        else:
            print("Opción no válida, intenta de nuevo.")

if __name__ == "__main__":
    main()