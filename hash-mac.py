# Autor: Andres
# Ejercicio: Hash (SHA-256) y HMAC (SHA-256) con menú en consola
# Librerías estándar: hashlib, hmac, os, base64

import hashlib
import hmac
import os
import base64

# ------------------ Utilidades comunes ------------------

def sha256_texto(texto: str) -> str:
    """Devuelve el hash SHA-256 en hex de un texto (UTF-8)."""
    h = hashlib.sha256()
    h.update(texto.encode("utf-8"))
    return h.hexdigest()

def sha256_archivo(ruta: str, chunk: int = 1 << 20) -> str:
    """Devuelve el hash SHA-256 en hex de un archivo (lectura por bloques)."""
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        while True:
            data = f.read(chunk)
            if not data:
                break
            h.update(data)
    return h.hexdigest()

def pedir_ruta(msg: str) -> str:
    return input(msg).strip()

def pedir_texto(msg: str) -> str:
    return input(msg).strip()

# ------------------ HASH: funciones del menú ------------------

def menu_hash_texto():
    texto = pedir_texto("Texto: ")
    digest = sha256_texto(texto)
    print("\n[SHA-256] Hash del texto (hex):")
    print(digest)

def menu_hash_archivo():
    ruta = pedir_ruta("Ruta del archivo: ")
    digest = sha256_archivo(ruta)
    print("\n[SHA-256] Hash del archivo (hex):")
    print(digest)

def menu_hash_cambio_contenido():
    print("\nDemostración de 'efecto avalancha':")
    t1 = pedir_texto("Texto 1: ")
    t2 = pedir_texto("Texto 2 (cámbialo mínimamente): ")
    h1 = sha256_texto(t1)
    h2 = sha256_texto(t2)
    print("\nHash 1:", h1)
    print("Hash 2:", h2)
    print("\nEl hash cambia completamente ante un cambio leve en el contenido.")

# ------------------ Integridad: comparar hashes de archivos ------------------

def archivos_identicos_por_hash(ruta1: str, ruta2: str) -> bool:
    """Compara dos archivos por su SHA-256."""
    return sha256_archivo(ruta1) == sha256_archivo(ruta2)

def menu_comparar_archivos():
    a = pedir_ruta("Archivo A: ")
    b = pedir_ruta("Archivo B: ")
    hA = sha256_archivo(a)
    hB = sha256_archivo(b)
    iguales = (hA == hB)
    print("\nHash(A):", hA)
    print("Hash(B):", hB)
    print("\nResultado:", "IDÉNTICOS" if iguales else "DISTINTOS")

# ------------------ HMAC (SHA-256) ------------------
# Claves se guardan en Base64 para facilidad de copia/pega.

def generar_clave_hmac(longitud_bytes: int = 32) -> bytes:
    """Genera una clave HMAC y la retorna en crudo (bytes)."""
    return os.urandom(longitud_bytes)

def guardar_clave_b64(ruta: str, key_raw: bytes):
    with open(ruta, "wb") as f:
        f.write(base64.urlsafe_b64encode(key_raw))
    print(f"Clave guardada en: {ruta}")

def cargar_clave_b64(ruta: str) -> bytes:
    with open(ruta, "rb") as f:
        data = f.read()
    return base64.urlsafe_b64decode(data)

def pedir_clave_hmac() -> bytes:
    print("\nClave HMAC:")
    print("1) Generar nueva clave")
    print("2) Usar clave existente (.key en Base64)")
    op = input("Elige opción: ").strip()
    if op == "1":
        key = generar_clave_hmac(32)  # 256 bits
        ruta = pedir_ruta("Guardar clave en (ej. hmac.key): ")
        guardar_clave_b64(ruta, key)
        return key
    else:
        ruta = pedir_ruta("Ruta de la clave (.key): ")
        return cargar_clave_b64(ruta)

def hmac_sha256_bytes(key: bytes, data: bytes) -> str:
    """Calcula HMAC-SHA256 y devuelve hex."""
    mac = hmac.new(key, data, hashlib.sha256)
    return mac.hexdigest()

def verificar_hmac_hex(key: bytes, data: bytes, mac_hex: str) -> bool:
    """Verifica HMAC (comparación constante). mac_hex es cadena hex."""
    mac_calc = hmac_sha256_bytes(key, data)
    return hmac.compare_digest(mac_calc, mac_hex)

# ---- HMAC: menú (texto) ----

def menu_hmac_texto_generar():
    key = pedir_clave_hmac()
    texto = pedir_texto("Texto: ")
    mac = hmac_sha256_bytes(key, texto.encode("utf-8"))
    print("\n[HMAC-SHA256] MAC del texto (hex):")
    print(mac)
    print("\nGuarda el MAC junto al mensaje para que el receptor lo verifique.")

def menu_hmac_texto_verificar():
    key = pedir_clave_hmac()
    texto = pedir_texto("Texto: ")
    mac_hex = pedir_texto("MAC (hex) a verificar: ")
    ok = verificar_hmac_hex(key, texto.encode("utf-8"), mac_hex)
    print("\nVerificación HMAC:", "VÁLIDA (intacto y auténtico)" if ok else "INVÁLIDA (modificado o clave incorrecta)")

# ---- HMAC: menú (archivo) ----

def menu_hmac_archivo_generar():
    key = pedir_clave_hmac()
    ruta = pedir_ruta("Archivo: ")
    data = open(ruta, "rb").read()
    mac = hmac_sha256_bytes(key, data)
    print("\n[HMAC-SHA256] MAC del archivo (hex):")
    print(mac)
    print("\nComparte el archivo + este MAC a quien conozca la clave para verificación.")

def menu_hmac_archivo_verificar():
    key = pedir_clave_hmac()
    ruta = pedir_ruta("Archivo: ")
    mac_hex = pedir_texto("MAC (hex) esperado: ")
    data = open(ruta, "rb").read()
    ok = verificar_hmac_hex(key, data, mac_hex)
    print("\nVerificación HMAC:", "VÁLIDA (intacto y auténtico)" if ok else "INVÁLIDA (modificado o clave incorrecta)")

# ------------------ Menú principal ------------------

def menu():
    print("\n=== HASH y HMAC (SHA-256) ===")
    print("1) Hash de TEXTO (SHA-256)")
    print("2) Hash de ARCHIVO (SHA-256)")
    print("3) Demostración: cómo cambia el hash si cambia el contenido")
    print("4) Comparar ARCHIVOS por hash (integridad)")
    print("5) HMAC TEXTO: generar")
    print("6) HMAC TEXTO: verificar")
    print("7) HMAC ARCHIVO: generar")
    print("8) HMAC ARCHIVO: verificar")
    print("9) Salir")
    return input("Elige opción: ").strip()

def main():
    while True:
        op = menu()
        if   op == "1": menu_hash_texto()
        elif op == "2": menu_hash_archivo()
        elif op == "3": menu_hash_cambio_contenido()
        elif op == "4": menu_comparar_archivos()
        elif op == "5": menu_hmac_texto_generar()
        elif op == "6": menu_hmac_texto_verificar()
        elif op == "7": menu_hmac_archivo_generar()
        elif op == "8": menu_hmac_archivo_verificar()
        elif op == "9":
            print("Saliendo. ¡Hasta luego!")
            break
        else:
            print("Opción no válida, intenta de nuevo.")

if __name__ == "__main__":
    main()