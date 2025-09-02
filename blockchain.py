# Autor: Andres
# Ejercicio: Introducción Práctica a Blockchain (simulación básica)
# Menú: nueva cadena / añadir bloque / ver cadena / validar / modificar bloque / reencadenar (demo) / detalle / salir

import json, hashlib, datetime
from typing import List

# ------------------ Utilidades ------------------

def ahora_iso() -> str:
    """Timestamp legible y estable para hashing."""
    return datetime.datetime.now().isoformat(timespec="seconds")

def sha256_hex(data: bytes) -> str:
    """SHA-256 en hexadecimal."""
    return hashlib.sha256(data).hexdigest()

def to_canon_json(obj) -> bytes:
    """
    Serializa a JSON con orden y sin espacios extra para hashing determinista.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

# ------------------ Modelo de Bloque ------------------

class Block:
    """
    Bloque mínimo: index, timestamp, data, prev_hash y hash propio.
    'hash' se calcula como SHA-256(JSON canónico de los campos sin 'hash').
    """
    def __init__(self, index: int, timestamp: str, data: str, prev_hash: str):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.prev_hash = prev_hash
        self.hash = self.compute_hash()

    def body_for_hash(self) -> dict:
        # Estructura usada para calcular el hash (sin el campo 'hash')
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "prev_hash": self.prev_hash,
        }

    def compute_hash(self) -> str:
        """Calcula el hash del bloque de forma determinista."""
        return sha256_hex(to_canon_json(self.body_for_hash()))

# ------------------ Cadena de Bloques ------------------

class Blockchain:
    """
    Cadena simple: primer bloque génesis, luego se agregan bloques
    encadenando siempre con el hash del último bloque.
    """
    def __init__(self):
        self.chain: List[Block] = []
        self.create_genesis()

    def create_genesis(self):
        """Crea el primer bloque (génesis) con prev_hash fijo."""
        genesis = Block(index=0, timestamp=ahora_iso(), data="Genesis Block", prev_hash="0"*64)
        self.chain = [genesis]

    def last_block(self) -> Block:
        return self.chain[-1]

    def add_block(self, data: str) -> Block:
        """Añade un bloque nuevo enlazado al último."""
        b = Block(
            index=len(self.chain),
            timestamp=ahora_iso(),
            data=data,
            prev_hash=self.last_block().hash
        )
        self.chain.append(b)
        return b

    def is_valid(self, verbose: bool = True) -> bool:
        """
        Valida la cadena completa:
        - prev_hash de cada bloque coincide con el hash del anterior
        - hash almacenado corresponde al recálculo de su contenido
        """
        for i in range(1, len(self.chain)):
            prev = self.chain[i-1]
            cur = self.chain[i]
            # 1) Enlace correcto
            if cur.prev_hash != prev.hash:
                if verbose:
                    print(f"[X] Ruptura en bloque #{i}: prev_hash != hash del bloque anterior.")
                return False
            # 2) Hash propio consistente
            recalculado = cur.compute_hash()
            if cur.hash != recalculado:
                if verbose:
                    print(f"[X] Ruptura en bloque #{i}: hash almacenado != hash recalculado.")
                return False
        if verbose:
            print("[OK] Cadena válida.")
        return True

    def modify_block(self, index: int, new_data: str) -> bool:
        """
        Modifica el 'data' de un bloque (no se hace en blockchains reales).
        Recalcula SOLO su hash (dejando prev_hash de los siguientes intacto),
        para demostrar cómo se rompe la cadena.
        """
        if index <= 0 or index >= len(self.chain):
            print("Solo puedes modificar bloques del 1 al último (no el génesis).")
            return False
        blk = self.chain[index]
        blk.data = new_data
        blk.hash = blk.compute_hash()
        print(f"[!] Bloque #{index} modificado. Ahora valida la cadena para ver el efecto.")
        return True

    def rechain_from(self, start_index: int) -> None:
        """
        (Demo educativa) Reencadena y recalcula hashes desde 'start_index' hacia adelante.
        Muestra que, sin prueba de trabajo ni consenso, un atacante podría
        reescribir el pasado recalculando todo el sufijo.
        """
        if start_index < 1:
            start_index = 1
        for i in range(start_index, len(self.chain)):
            prev = self.chain[i-1]
            cur = self.chain[i]
            cur.prev_hash = prev.hash
            cur.hash = cur.compute_hash()
        print(f"[i] Reencadenado desde el bloque #{start_index}.")

# ------------------ Presentación / Menú ------------------

def print_block(b: Block):
    print(f"# {b.index} | ts={b.timestamp}")
    print(f"  data     : {b.data}")
    print(f"  prev_hash: {b.prev_hash}")
    print(f"  hash     : {b.hash}")

def ver_cadena(bc: Blockchain, detalle: bool = False):
    """
    Muestra la cadena. En modo detalle, recalcula el hash en vivo para
    visualizar que el almacenado debe coincidir.
    """
    print("\n=== CADENA ===")
    for b in bc.chain:
        if not detalle:
            print(f"#{b.index} | {b.timestamp} | data='{b.data}'")
            print(f"   prev_hash={b.prev_hash[:16]}...   hash={b.hash[:16]}...")
        else:
            recalc = b.compute_hash()
            ok = "OK" if recalc == b.hash else "MISMATCH"
            print_block(b)
            print(f"  hash(recalc): {recalc}  => [{ok}]")
        print("-" * 60)

def menu():
    print("\n=== BLOCKCHAIN (Simulación Básica) ===")
    print("1) Nueva cadena (génesis)")
    print("2) Añadir bloque")
    print("3) Ver cadena (resumen)")
    print("4) Ver cadena (detalle con recálculo)")
    print("5) Validar cadena")
    print("6) Modificar bloque (romper cadena)")
    print("7) Reencadenar desde índice (demo)")
    print("8) Ver detalle de un bloque")
    print("9) Salir")
    return input("Elige una opción: ").strip()

def pedir_int(msg: str) -> int:
    while True:
        try:
            return int(input(msg).strip())
        except ValueError:
            print("Ingresa un número válido.")

def main():
    bc = Blockchain()
    while True:
        op = menu()
        if op == "1":
            bc.create_genesis()
            print("[OK] Cadena reiniciada con bloque génesis.")
        elif op == "2":
            data = input("Datos del nuevo bloque: ").strip()
            b = bc.add_block(data)
            print("[OK] Bloque añadido:")
            print_block(b)
        elif op == "3":
            ver_cadena(bc, detalle=False)
        elif op == "4":
            ver_cadena(bc, detalle=True)
        elif op == "5":
            bc.is_valid(verbose=True)
        elif op == "6":
            idx = pedir_int("Índice del bloque a MODIFICAR (no 0): ")
            new_data = input("Nuevo 'data' para ese bloque: ").strip()
            bc.modify_block(idx, new_data)
        elif op == "7":
            idx = pedir_int("Reencadenar desde índice: ")
            bc.rechain_from(idx)
        elif op == "8":
            idx = pedir_int("Índice del bloque a ver: ")
            if 0 <= idx < len(bc.chain):
                print_block(bc.chain[idx])
            else:
                print("Índice fuera de rango.")
        elif op == "9":
            print("Saliendo. ¡Hasta luego!")
            break
        else:
            print("Opción no válida, intenta de nuevo.")

if __name__ == "__main__":
    main()