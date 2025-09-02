# Autor: Andres
# Ejercicio técnico: HTTPS con requests
# Menú: Probar HTTPS / Probar HTTP / Verificación de certificado / Salir
#
# Requisitos: pip install requests

import os
import requests, ssl, socket
from urllib.parse import urlparse, urlunparse

# --- Desactivar proxies del entorno solo para este proceso (evita 'no.access') ---
for env in ["HTTP_PROXY","HTTPS_PROXY","http_proxy","https_proxy","ALL_PROXY","all_proxy"]:
    os.environ.pop(env, None)

# ------------------ Utilidades de URL ------------------

def to_https(u: str) -> str:
    """Normaliza a https://<host>[/path][?query] sin duplicar esquemas."""
    if not u.lower().startswith(("http://", "https://")):
        u = "https://" + u
    p = urlparse(u)
    host = p.hostname or ""
    port = f":{p.port}" if p.port and p.port != 443 else ""
    path = p.path or "/"
    query = f"?{p.query}" if p.query else ""
    return f"https://{host}{port}{path}{query}"

def to_http(u: str) -> str:
    """Normaliza a http://<host>[/path][?query] sin duplicar esquemas."""
    if not u.lower().startswith(("http://", "https://")):
        u = "http://" + u
    p = urlparse(u)
    host = p.hostname or ""
    port = f":{p.port}" if p.port and p.port != 80 else ""
    path = p.path or "/"
    query = f"?{p.query}" if p.query else ""
    return f"http://{host}{port}{path}{query}"

# ------------------ Utilidades de impresión ------------------

def headers_interes(h):
    keys = [
        "server", "strict-transport-security", "content-security-policy",
        "x-content-type-options", "x-frame-options", "location", "alt-svc", "set-cookie"
    ]
    out = {}
    if not h: return out
    for k in keys:
        v = h.get(k)
        if v is not None:
            out[k] = v
    return out

def imprimir_headers(h):
    if not h:
        print("(sin headers relevantes)")
        return
    for k, v in h.items():
        print(f"  {k}: {v}")

def version_http(raw):
    return {10: "HTTP/1.0", 11: "HTTP/1.1"}.get(raw, f"HTTP/? ({raw})")

# ------------------ Peticiones con requests (sin proxies) ------------------

def hacer_request(url: str, verify_tls: bool = True, timeout: int = 12):
    """
    GET con 'requests', sin usar proxies del sistema (ni por variables de entorno).
    Maneja SSLError (certificados) y otras excepciones de red.
    """
    s = requests.Session()
    s.trust_env = False            # ignora variables del entorno
    s.proxies = {"http": None, "https": None}  # desactiva proxies explícitamente
    try:
        r = s.get(url, timeout=timeout, allow_redirects=True, verify=verify_tls, stream=True)
        return r
    except requests.exceptions.SSLError as e:
        print(f"[TLS] Error de certificado/validación: {e}")
    except requests.exceptions.RequestException as e:
        print(f"[REQ] Error de solicitud: {e}")
    return None

def mostrar_respuesta(r: requests.Response):
    print(f"\nURL final           : {r.url}")
    print(f"Estado HTTP         : {r.status_code} {r.reason}")
    try:
        httpv = version_http(getattr(r.raw, "version", None))
    except Exception:
        httpv = "Desconocida"
    print(f"Versión HTTP        : {httpv}")
    print(f"Redirecciones       : {len(r.history)}")
    hdrs = {k.lower(): v for k, v in r.headers.items()}
    print("Headers clave       :")
    imprimir_headers(headers_interes(hdrs))
    try:
        r.encoding = r.encoding or "utf-8"
        body = (r.text or "")[:200].replace("\n", " ")
        print(f"Contenido (snippet) : {body} ...")
    except Exception:
        print("Contenido (no texto) o no disponible.")

# ------------------ Inspección TLS/certificado con ssl ------------------

def inspeccionar_tls(https_url: str):
    """
    Abre conexión TLS y muestra:
    - versión TLS (p. ej. TLSv1.3)
    - cifrado
    - certificado: sujeto, emisor, fechas, SANs (si están)
    """
    p = urlparse(https_url)
    if p.scheme != "https":
        print("La inspección TLS aplica a URLs https://")
        return
    host = p.hostname
    port = p.port or 443

    ctx = ssl.create_default_context()  # verifica CA/hostname por defecto
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                print("\n=== Detalles TLS/Certificado ===")
                print(f"TLS versión     : {ssock.version()}")
                cipher = ssock.cipher()
                if cipher:
                    print(f"Cifrado         : {cipher[0]} ({cipher[2]} bits)")
                cert = ssock.getpeercert()  # dict legible
                if cert:
                    subj = ", ".join("=".join(x) for x in cert.get("subject", [("CN", "¿?")])[0])
                    issuer = ", ".join("=".join(x) for x in cert.get("issuer", [("CN", "¿?")])[0])
                    print(f"Subject         : {subj}")
                    print(f"Issuer          : {issuer}")
                    print(f"Válido desde    : {cert.get('notBefore')}")
                    print(f"Válido hasta    : {cert.get('notAfter')}")
                    sans = cert.get("subjectAltName") or []
                    dns = [v for (k, v) in sans if k == "DNS"]
                    if dns:
                        print("SANs (DNS)      : " + ", ".join(dns))
                print("\n(La verificación de certificado/hostname fue exitosa si esta conexión no falló)")
    except ssl.SSLCertVerificationError as e:
        print(f"[TLS] Fallo de verificación (cert/hostname/CA): {e}")
    except Exception as e:
        print(f"[TLS] Error conectando por TLS: {e}")

# ------------------ Opciones del menú ------------------

def opcion_https():
    u = input("Escribe una URL con HTTPS (ej. https://example.com): ").strip()
    url = to_https(u)
    r = hacer_request(url, verify_tls=True)
    if r:
        mostrar_respuesta(r)
        inspeccionar_tls(url)

def opcion_http():
    u = input("Escribe una URL sin HTTPS (ej. http://neverssl.com): ").strip()
    url = to_http(u)
    r = hacer_request(url, verify_tls=False)  # HTTP no usa TLS
    if r:
        mostrar_respuesta(r)
        if r.url.lower().startswith("https://"):
            print("\nNota: el sitio redirigió a HTTPS.")

def opcion_verificacion():
    """
    Demuestra verificación de certificados en HTTPS:
    - Con verify=True (seguro).
    - Con verify=False (solo demostración, NO usar en producción).
    """
    u = input("URL con HTTPS para verificación (ej. https://example.com): ").strip()
    url = to_https(u)

    print("\n1) Con verificación de certificado (seguro)")
    r = hacer_request(url, verify_tls=True)
    if r:
        print("✓ Certificado verificado y hostname coincide.")

    print("\n2) Sin verificación (NO recomendado; solo demostración)")
    r2 = hacer_request(url, verify_tls=False)
    if r2:
        print("⚠ Conexión permitida SIN verificar el certificado (solo para pruebas).")

    inspeccionar_tls(url)

# ------------------ Menú ------------------

def menu():
    print("\n=== LABORATORIO HTTPS ===")
    print("1) Probar sitio con HTTPS (headers y detalles TLS)")
    print("2) Probar sitio sin HTTPS (comparar diferencias)")
    print("3) Verificación de certificado (cómo se valida)")
    print("4) Salir")
    return input("Elige una opción: ").strip()

def main():
    while True:
        op = menu()
        if   op == "1": opcion_https()
        elif op == "2": opcion_http()
        elif op == "3": opcion_verificacion()
        elif op == "4":
            print("Saliendo. ¡Hasta luego!")
            break
        else:
            print("Opción no válida.")

if __name__ == "__main__":
    main()