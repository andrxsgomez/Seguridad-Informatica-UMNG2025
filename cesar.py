# Andrés David Gómez Marín
# Ejercicio Cifrado César
# Programa en Python para cifrar, descifrar y romper un mensaje con ataque de fuerza bruta

# Definimos el alfabeto en mayúsculas y minúsculas (solo letras A–Z, a–z).
# Otros caracteres (espacios, tildes, ñ, signos) se dejan sin cambios.
ALPHA_UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALPHA_LO = "abcdefghijklmnopqrstuvwxyz"
ALPHA_LEN = 26

# Función interna: desplaza un carácter 'ch' por 'key' posiciones en el alfabeto.
def _shift_char(ch: str, key: int) -> str:
    if ch in ALPHA_UP:  # caso letra mayúscula
        i = ALPHA_UP.index(ch)
        return ALPHA_UP[(i + key) % ALPHA_LEN]
    if ch in ALPHA_LO:  # caso letra minúscula
        i = ALPHA_LO.index(ch)
        return ALPHA_LO[(i + key) % ALPHA_LEN]
    return ch  # cualquier otro caracter queda igual

# Función para cifrar texto con clave dada
def encrypt_caesar(plaintext: str, key: int) -> str:
    key = key % ALPHA_LEN
    return "".join(_shift_char(ch, key) for ch in plaintext)

# Función para descifrar texto con clave dada
def decrypt_caesar(ciphertext: str, key: int) -> str:
    key = key % ALPHA_LEN
    return "".join(_shift_char(ch, -key) for ch in ciphertext)

# Ataque de fuerza bruta: prueba todas las claves posibles (1..25)
def brute_force_caesar(ciphertext: str):
    for k in range(1, ALPHA_LEN):
        print(f"k={k:2d} -> {decrypt_caesar(ciphertext, k)}")

# Pedir un número entero al usuario de forma segura
def pedir_entero(msg: str) -> int:
    while True:
        try:
            return int(input(msg).strip())
        except ValueError:
            print("Por favor ingresa un número entero válido.")

# Programa principal con menú de opciones
def main():
    while True:
        print("\n=== CIFRADO CÉSAR ===")
        print("1) Cifrar texto")
        print("2) Descifrar texto (con clave)")
        print("3) Fuerza bruta (sin clave)")
        print("4) Salir")
        op = input("Elige una opción: ").strip()

        if op == "1":
            texto = input("Texto a cifrar: ")
            clave = pedir_entero("Clave (entero, ej. 3): ")
            resultado = encrypt_caesar(texto, clave)
            print("\n[OK] Cifrado con éxito usando Cifrado César.")
            print(f"    Método : Sustitución con desplazamiento +{clave % 26}")
            print(f"    Texto  : {texto}")
            print(f"    Cifrado: {resultado}")

        elif op == "2":
            texto = input("Texto a descifrar: ")
            clave = pedir_entero("Clave usada para cifrar: ")
            resultado = decrypt_caesar(texto, clave)
            print("\n[OK] Descifrado con éxito usando Cifrado César.")
            print(f"    Método   : Sustitución con desplazamiento -{clave % 26}")
            print(f"    Cifrado  : {texto}")
            print(f"    Descifrado: {resultado}")

        elif op == "3":
            texto = input("Texto cifrado (sin conocer la clave): ")
            print("\n[ATAQUE DE FUERZA BRUTA] Probando claves 1..25:")
            brute_force_caesar(texto)

        elif op == "4":
            print("¡Hasta luego!")
            break
        else:
            print("Opción no válida, intenta de nuevo.")

if __name__ == "__main__":
    main()