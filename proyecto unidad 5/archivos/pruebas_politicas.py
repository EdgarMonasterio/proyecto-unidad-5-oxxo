"""
pruebas_politicas.py - Tres pruebas adicionales que comprueban politicas de la Fase 1.
Solo para el laboratorio: ataca unicamente la API propia en localhost.

  Politica 3  (Minimo privilegio)   token valido con permisos insuficientes -> 403
  Politica 8  (Manejo de secretos)  la aplicacion NO arranca sin JWT_SECRET
  Politica 10 (Limite de intentos)  la peticion 101 en un minuto -> 429

Uso (dentro de la carpeta del proyecto, con el entorno virtual activo y el archivo .env
que genero ejecutar_laboratorio.py):

    python pruebas_politicas.py

El script inicia y detiene la API por su cuenta (puerto 8000). No imprime secretos ni tokens.
Genera evidencia_politicas.txt; los eventos quedan en bitacora_seguridad.jsonl.
"""
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

AQUI = Path(__file__).resolve().parent
sys.path.insert(0, str(AQUI))
PUERTO = 8000
PUERTO_SIN_SECRETO = 8001
BASE = f"http://127.0.0.1:{PUERTO}"
VENTA_OK = {"tienda_id": 7, "referencia": "REF12345678", "monto_centavos": 15000}

resultados = []


def cargar_env() -> None:
    """Lee .env (lo creo ejecutar_laboratorio.py) hacia las variables de entorno de este proceso."""
    ruta = AQUI / ".env"
    if not ruta.exists():
        sys.exit("No existe .env. Ejecuta primero: py ejecutar_laboratorio.py")
    for linea in ruta.read_text(encoding="utf-8").splitlines():
        if linea.strip() and not linea.startswith("#") and "=" in linea:
            clave, valor = linea.split("=", 1)
            os.environ[clave.strip()] = valor.strip()


def peticion(metodo, ruta, cuerpo=None, token=None, extra=None, base=BASE):
    cab = {"Content-Type": "application/json", **(extra or {})}
    if token:
        cab["Authorization"] = f"Bearer {token}"
    datos = json.dumps(cuerpo).encode() if cuerpo is not None else None
    req = urllib.request.Request(base + ruta, data=datos, headers=cab, method=metodo)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


def cabeceras_venta() -> dict:
    return {
        "X-Timestamp": str(int(time.time())),
        "X-Nonce": secrets.token_urlsafe(16),
        "Idempotency-Key": secrets.token_urlsafe(16),
    }


def registrar(politica, prueba, esperado, obtenido, ok, nota="") -> None:
    resultados.append(ok)
    linea = f"[{'OK ' if ok else 'ERR'}] {politica:<12} {prueba:<46} esperado={esperado} obtenido={obtenido} {nota}".rstrip()
    print(linea)
    with open(AQUI / "evidencia_politicas.txt", "a", encoding="utf-8") as f:
        f.write(linea + "\n")


def puerto_abierto(puerto: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", puerto)) == 0


# --------------------------- Prueba 1: permisos insuficientes (403) ---------------------------
def prueba_403(base: str = BASE) -> None:
    import seguridad as seg

    cfg = seg.cargar_config()
    # Token FIRMADO Y VIGENTE, pero con un solo permiso: solo puede leer inventario.
    token = seg.emitir_token(cfg, "cajero-solo-lectura", ["inventario:leer"])
    estado, _, _ = peticion("GET", "/api/inventario/REFR-600", token=token, base=base)
    registrar("Politica 3", "token solo-lectura consulta inventario", 200, estado, estado == 200, "(el token es valido)")
    estado, _, _ = peticion("POST", "/api/ventas", VENTA_OK, token=token, extra=cabeceras_venta(), base=base)
    registrar("Politica 3", "mismo token intenta crear una venta", 403, estado, estado == 403, "(falta ventas:crear)")


# --------------------------- Prueba 2: arranque sin JWT_SECRET ---------------------------
def prueba_sin_secreto() -> None:
    entorno = {k: v for k, v in os.environ.items() if k not in ("JWT_SECRET", "JWT_SECRET_FILE")}
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(PUERTO_SIN_SECRETO)],
        cwd=AQUI, env=entorno, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
    )
    try:
        salida, _ = proc.communicate(timeout=30)
        codigo = proc.returncode
    except subprocess.TimeoutExpired:
        proc.kill()
        salida, _ = proc.communicate()
        codigo = "sigue corriendo"
    mensaje = next((l.strip() for l in reversed(salida.splitlines()) if "JWT_SECRET" in l), "")
    inicio = "Application startup complete" in salida
    ok = codigo not in (0, "sigue corriendo") and bool(mensaje) and not inicio
    print(f"      mensaje de la aplicacion: {mensaje or '(no aparecio el mensaje esperado)'}")
    registrar("Politica 8", "arranque sin la variable JWT_SECRET", "no inicia", f"codigo de salida {codigo}", ok)
    escucha = puerto_abierto(PUERTO_SIN_SECRETO)
    registrar("Politica 8", f"puerto {PUERTO_SIN_SECRETO} sin servicio activo", "cerrado", "abierto" if escucha else "cerrado", not escucha)


# --------------------------- Prueba 3: limite de 100 peticiones por minuto ---------------------------
def prueba_429(base: str = BASE) -> None:
    estado, _, cuerpo = peticion(
        "POST", "/auth/token",
        {"client_id": os.environ.get("PRUEBAS_CLIENT_ID", os.environ["API_CLIENT_ID"]),
         "client_secret": os.environ["PRUEBAS_CLIENT_SECRET"]}, base=base,
    )
    if estado != 200:
        sys.exit(f"No se pudo obtener token legitimo (estado {estado}).")
    token = json.loads(cuerpo)["access_token"]
    estados, espera = [], ""
    for _ in range(101):  # peticiones seguidas con el mismo token, dentro de un minuto
        est, cab, _ = peticion("GET", "/api/inventario/REFR-600", token=token, base=base)
        estados.append(est)
        if est == 429:
            espera = cab.get("Retry-After", "")
    primeras = estados[:100]
    registrar("Politica 10", "peticiones 1 a 100 con el mismo token", "100 x 200", f"{primeras.count(200)} x 200", all(e == 200 for e in primeras))
    registrar("Politica 10", "peticion 101 en el mismo minuto", 429, estados[100], estados[100] == 429, f"Retry-After={espera}s" if espera else "")


# --------------------------- Orquestacion ---------------------------
def main() -> int:
    cargar_env()
    (AQUI / "evidencia_politicas.txt").unlink(missing_ok=True)
    print("== Prueba: la aplicacion no inicia sin JWT_SECRET ==")
    prueba_sin_secreto()
    if puerto_abierto(PUERTO):
        print(f"[!] El puerto {PUERTO} ya esta en uso. Cierra la API que tengas corriendo y reintenta.")
        return 2
    log = open(AQUI / "api_politicas.log", "w", encoding="utf-8")
    api = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(PUERTO)],
        cwd=AQUI, env=dict(os.environ), stdout=log, stderr=subprocess.STDOUT,
    )
    try:
        for _ in range(60):
            if api.poll() is not None:
                print("[!] La API no arranco; revisa api_politicas.log")
                return 2
            if puerto_abierto(PUERTO):
                break
            time.sleep(0.5)
        else:
            print("[!] La API no respondio en 30 s.")
            return 2
        print("\n== Prueba: token valido con permisos insuficientes ==")
        prueba_403()
        print("\n== Prueba: limite de 100 peticiones por minuto ==")
        prueba_429()
    finally:
        api.terminate()
        try:
            api.wait(timeout=10)
        except subprocess.TimeoutExpired:
            api.kill()
        log.close()
    total, buenas = len(resultados), sum(resultados)
    resumen = f"\n{buenas}/{total} comprobaciones correctas. Evidencia en evidencia_politicas.txt"
    print(resumen)
    with open(AQUI / "evidencia_politicas.txt", "a", encoding="utf-8") as f:
        f.write(resumen.strip() + "\n")
    return 0 if buenas == total else 1


if __name__ == "__main__":
    sys.exit(main())
