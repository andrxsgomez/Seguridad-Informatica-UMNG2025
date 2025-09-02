# Andrés David Gómez Marín
# Ejercicio Cifrado Vigenère — consola con cifrar, descifrar y fuerza bruta (exporta si L grande)

import itertools
import os

ALPHA_UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALPHA_LO = "abcdefghijklmnopqrstuvwxyz"
ALPHA_LEN = 26
ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"  # alfabeto para claves
MAX_PRINT = 2  # si L > MAX_PRINT, exporta a archivo en vez de imprimir en consola

# ------------------ Utilidades básicas ------------------

def _shift_for_key_char(kch: str) -> int:
    # Convierte letra de la clave a desplazamiento 0..25 (A/a=0, B/b=1, …)
    if kch in ALPHA_UP: return ALPHA_UP.index(kch)
    if kch in ALPHA_LO: return ALPHA_LO.index(kch)
    raise ValueError("La clave debe contener solo letras (A-Z, a-z).")

def _shift_char(ch: str, shift: int) -> str:
    # Desplaza letras preservando mayúsc/minúsc; deja intactos no alfabéticos
    if ch in ALPHA_UP:
        i = ALPHA_UP.index(ch); return ALPHA_UP[(i + shift) % ALPHA_LEN]
    if ch in ALPHA_LO:
        i = ALPHA_LO.index(ch); return ALPHA_LO[(i + shift) % ALPHA_LEN]
    return ch

def encrypt_vigenere(plaintext: str, key: str) -> str:
    # Cifra aplicando desplazamientos definidos por cada letra de la clave (que se repite)
    if not key.isalpha(): raise ValueError("La clave debe contener solo letras (A-Z, a-z).")
    res, j, klen = [], 0, len(key)
    for ch in plaintext:
        if ch.isalpha():
            shift = _shift_for_key_char(key[j % klen])
            res.append(_shift_char(ch, shift)); j += 1
        else:
            res.append(ch)
    return "".join(res)

def decrypt_vigenere(ciphertext: str, key: str) -> str:
    if not key.isalpha(): raise ValueError("La clave debe contener solo letras (A-Z, a-z).")
    res, j, klen = [], 0, len(key)
    for ch in ciphertext:
        if ch.isalpha():
            shift = _shift_for_key_char(key[j % klen])
            res.append(_shift_char(ch, -shift)); j += 1
        else:
            res.append(ch)
    return "".join(res)

def pedir_clave() -> str:
    while True:
        k = input("Clave alfabética (solo letras): ").strip()
        if k.isalpha(): return k
        print("La clave debe contener solo letras. Intenta de nuevo.")

def pedir_entero_pos(msg: str) -> int:
    while True:
        try:
            n = int(input(msg).strip())
            if n >= 1: return n
        except ValueError:
            pass
        print("Ingresa un entero ≥ 1.")

# ------------------ Exportadores ------------------

def _friendly_filename(base_without_ext: str, ext: str) -> str:
    """
    Genera nombres amigables: p. ej., 'vignere-fuerza-bruta-3.xlsx'.
    Si existe, crea '...-2', '...-3', etc.
    """
    candidate = f"{base_without_ext}{ext}"
    if not os.path.exists(candidate):
        return candidate
    i = 2
    while True:
        candidate = f"{base_without_ext}-{i}{ext}"
        if not os.path.exists(candidate):
            return candidate
        i += 1

def _export_xlsx(rows, preferred_filename_xlsx: str, fallback_filename_csv: str) -> str:
    """
    Intenta exportar a XLSX (xlsxwriter u openpyxl). Si no hay librerías, exporta CSV.
    rows: iterable/iterador de tuplas (L, key, plain)
    """
    # 1) xlsxwriter
    try:
        import xlsxwriter
        wb = xlsxwriter.Workbook(preferred_filename_xlsx)
        ws = wb.add_worksheet("BruteForce")
        ws.write_row(0, 0, ["L", "Clave", "Descifrado"])
        r = 1
        for L, key, plain in rows:
            ws.write_row(r, 0, [L, key, plain]); r += 1
        wb.close()
        return preferred_filename_xlsx
    except Exception:
        pass

    # 2) openpyxl
    try:
        from openpyxl import Workbook
        wb = Workbook()
        ws = wb.active
        ws.title = "BruteForce"
        ws.append(["L", "Clave", "Descifrado"])
        for L, key, plain in rows:
            ws.append([L, key, plain])
        wb.save(preferred_filename_xlsx)
        return preferred_filename_xlsx
    except Exception:
        pass

    # 3) Fallback CSV (sin dependencias)
    with open(fallback_filename_csv, "w", encoding="utf-8") as f:
        f.write("L,Clave,Descifrado\n")
        for L, key, plain in rows:
            safe_plain = '"' + plain.replace('"', '""') + '"'
            f.write(f"{L},{key},{safe_plain}\n")
    return fallback_filename_csv

# ------------------ Fuerza bruta ------------------

def brute_force_vigenere_console(ciphertext: str, max_key_len: int):
    # Imprime todas las combinaciones para L = 1..max_key_len (si L es pequeño)
    total = sum(ALPHA_LEN ** L for L in range(1, max_key_len + 1))
    print(f"\nIniciando fuerza bruta 1..{max_key_len} (≈ {total:,} combinaciones).")
    mostrados = 0
    for L in range(1, max_key_len + 1):
        for tup in itertools.product(ALPHA, repeat=L):
            key = "".join(tup)
            plain = decrypt_vigenere(ciphertext, key)
            print(f"[L={L}][KEY={key}] {plain}")
            mostrados += 1
    print(f"\nFinalizado. Resultados mostrados: {mostrados:,}")

def brute_force_vigenere_export(ciphertext: str, max_key_len: int):
    # Genera todas las combinaciones y exporta a archivo
    total = sum(ALPHA_LEN ** L for L in range(1, max_key_len + 1))
    print(f"\nL={max_key_len} es grande: exportando archivo para no saturar la consola, espere un momento…")
    base = f"vignere-fuerza-bruta-{max_key_len}"  # p.ej., 'vignere-fuerza-bruta-3'
    outfile_xlsx = _friendly_filename(base, ".xlsx")
    outfile_csv  = _friendly_filename(base, ".csv")

    def gen_rows():
        for L in range(1, max_key_len + 1):
            for tup in itertools.product(ALPHA, repeat=L):
                key = "".join(tup)
                plain = decrypt_vigenere(ciphertext, key)
                yield (L, key, plain)

    saved = _export_xlsx(gen_rows(), outfile_xlsx, outfile_csv)
    print(f"Archivo generado: {saved}")

# ------------------ Menú ------------------

def menu():
    print("\n=== CIFRADO VIGENÈRE ===")
    print("1) Cifrar texto")
    print("2) Descifrar texto")
    print("3) Fuerza bruta (todas las claves 1..L)")
    print("4) Salir")
    return input("Elige una opción: ").strip()

def main():
    while True:
        op = menu()

        if op == "1":
            texto = input("Texto a cifrar: ")
            clave = pedir_clave()
            try:
                cifrado = encrypt_vigenere(texto, clave)
                print("\nTexto cifrado con éxito.")
                print("Cifrado:", cifrado)
            except ValueError as e:
                print(f"Error: {e}")

        elif op == "2":
            texto = input("Texto a descifrar: ")
            clave = pedir_clave()
            try:
                descifrado = decrypt_vigenere(texto, clave)
                print("\nTexto descifrado con éxito.")
                print("Plano:", descifrado)
            except ValueError as e:
                print(f"Error: {e}")

        elif op == "3":
            texto = input("Texto cifrado para fuerza bruta: ")
            L = pedir_entero_pos("Longitud máxima de clave (L): ")
            if L <= MAX_PRINT:
                brute_force_vigenere_console(texto, L)
            else:
                brute_force_vigenere_export(texto, L)

        elif op == "4":
            print("Saliendo. ¡Hasta luego!")
            break
        else:
            print("Opción no válida, intenta de nuevo.")

if __name__ == "__main__":
    main()