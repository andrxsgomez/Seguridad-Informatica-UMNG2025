# Autor: Andres
# Ejercicio: Autenticación con hash y sal (SHA-256 vía PBKDF2-HMAC)
# Consola: registrar / iniciar sesión / listar / ver registro (demo)

import os, json, base64, hashlib, hmac, getpass, re
from typing import Dict, Any

DB_FILE = "usuarios_db.json"
SALT_BYTES = 16          # 128 bits de sal por usuario
ITERACIONES = 120_000    # Iteraciones de PBKDF2 (balance entre seguridad y rendimiento)

# ------------------ Utilidades de almacenamiento ------------------

def cargar_db() -> Dict[str, Any]:
    """Carga la 'base' en JSON; si no existe o falla, inicia una nueva en memoria."""
    if not os.path.exists(DB_FILE):
        return {"algo": "pbkdf2_sha256", "iterations": ITERACIONES, "users": {}}
    try:
        with open(DB_FILE, "r", encoding="utf-8") as f:
            db = json.load(f)
        db.setdefault("algo", "pbkdf2_sha256")
        db.setdefault("iterations", ITERACIONES)
        db.setdefault("users", {})
        return db
    except Exception:
        # Si el archivo está corrupto, se empieza limpio. Tolerancia de Fallos.
        return {"algo": "pbkdf2_sha256", "iterations": ITERACIONES, "users": {}}

def guardar_db(db: Dict[str, Any]) -> None:
    """Guarda la base formateada para que se pueda leer fácil."""
    with open(DB_FILE, "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False, indent=2)

# ------------------ Hashing con sal (PBKDF2-HMAC-SHA256) ------------------

def gen_salt(n: int = SALT_BYTES) -> str:
    """Genero sal aleatoria y la devuelvo en Base64 (amigable para guardar)."""
    return base64.urlsafe_b64encode(os.urandom(n)).decode("utf-8")

def hash_password(password: str, salt_b64: str, iteraciones: int) -> str:
    """
    Derivo un hash con PBKDF2-HMAC-SHA256.
    - Entrada: password (str), salt (Base64), iteraciones (int)
    - Salida: hash en hex
    """
    salt = base64.urlsafe_b64decode(salt_b64.encode("utf-8"))
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iteraciones)
    return dk.hex()

def verificar_password(password: str, salt_b64: str, hash_hex_guardado: str, iteraciones: int) -> bool:
    """Recalculo el hash con la sal guardada y comparo en tiempo constante."""
    calc = hash_password(password, salt_b64, iteraciones)
    return hmac.compare_digest(calc, hash_hex_guardado)

# ------------------ Helpers de entrada ------------------

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,32}$")

def pedir_usuario_nuevo(users: Dict[str, Any]) -> str:
    """Pido un nombre de usuario válido y no repetido."""
    while True:
        username = input("Nuevo usuario (3–32, letras/números/_): ").strip()
        if not USERNAME_RE.match(username):
            print("Formato inválido. Usa 3–32 chars [a-zA-Z0-9_].")
            continue
        if username in users:
            print("Ese usuario ya existe.")
            continue
        return username

def pedir_usuario_existente(users: Dict[str, Any]) -> str:
    """Pido un usuario que exista en la 'base'."""
    username = input("Usuario: ").strip()
    if username not in users:
        print("Usuario no encontrado.")
        return ""
    return username

def pedir_password_doble() -> str:
    """Pido la contraseña dos veces y valido que no esté vacía."""
    pwd1 = getpass.getpass("Contraseña: ")
    pwd2 = getpass.getpass("Repite la contraseña: ")
    if not pwd1:
        print("La contraseña no puede estar vacía.")
        return ""
    if pwd1 != pwd2:
        print("Las contraseñas no coinciden.")
        return ""
    return pwd1

# ------------------ Operaciones del “sistema de usuarios” ------------------

def registrar_usuario(db: Dict[str, Any]) -> None:
    users = db["users"]
    username = pedir_usuario_nuevo(users)
    if not username:
        return
    pwd = pedir_password_doble()
    if not pwd:
        return

    salt_b64 = gen_salt()
    h = hash_password(pwd, salt_b64, db["iterations"])

    users[username] = {"salt": salt_b64, "hash": h}
    guardar_db(db)
    print("Usuario registrado con éxito (se guardó hash + sal).")

def iniciar_sesion(db: Dict[str, Any]) -> None:
    users = db["users"]
    username = pedir_usuario_existente(users)
    if not username:
        return
    pwd = getpass.getpass("Contraseña: ")

    rec = users[username]
    ok = verificar_password(pwd, rec["salt"], rec["hash"], db["iterations"])
    if ok:
        print("Inicio de sesión exitoso.")
    else:
        print("Credenciales inválidas.")

def listar_usuarios(db: Dict[str, Any]) -> None:
    users = db["users"]
    if not users:
        print("(No hay usuarios registrados.)")
        return
    print("Usuarios registrados:")
    for u in users.keys():
        print(" -", u)

def ver_registro_demo(db: Dict[str, Any]) -> None:
    """
    Muestro sal y hash guardados para un usuario (solo como demostración).
    Sirve para evidenciar que mismo password + sales distintas -> hashes distintos.
    """
    users = db["users"]
    if not users:
        print("(No hay usuarios registrados.)")
        return
    username = input("Usuario a inspeccionar: ").strip()
    rec = users.get(username)
    if not rec:
        print("No existe ese usuario.")
        return
    print("\n[Registro almacenado]")
    print("Usuario     :", username)
    print("Sal (Base64):", rec["salt"])
    print("Hash (hex)  :", rec["hash"])
    print(f"Algoritmo   : {db.get('algo')}   Iteraciones: {db.get('iterations')}")

# ------------------ Menú ------------------

def menu():
    print("\n=== AUTENTICACIÓN con HASH + SAL (PBKDF2-SHA256) ===")
    print("1) Registrar usuario")
    print("2) Iniciar sesión")
    print("3) Listar usuarios")
    print("4) Ver registro (demo)")
    print("5) Salir")
    return input("Elige una opción: ").strip()

def main():
    db = cargar_db()
    while True:
        op = menu()
        if op == "1":
            registrar_usuario(db)
        elif op == "2":
            iniciar_sesion(db)
        elif op == "3":
            listar_usuarios(db)
        elif op == "4":
            ver_registro_demo(db)
        elif op == "5":
            print("Saliendo. ¡Hasta luego!")
            break
        else:
            print("Opción no válida, intenta de nuevo.")

if __name__ == "__main__":
    main()