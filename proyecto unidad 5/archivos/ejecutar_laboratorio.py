"""
ejecutar_laboratorio.py - Prepara y ejecuta TODA la prueba de la Fase 4 con un solo comando (Windows, Linux, Mac).

    pip install -r requirements.txt
    python ejecutar_laboratorio.py

Que hace:
  1. Si no existe .env, lo crea con secretos ALEATORIOS propios (nunca se suben: .env esta en .gitignore).
  2. Arranca la API en 127.0.0.1:8000 (solo localhost).
  3. Ejecuta pruebas_ilegitimas.py contra ella (el script solo acepta localhost).
  4. Detiene la API y deja la evidencia: evidencia_pruebas.txt y bitacora_seguridad.jsonl.
Para repetir la prueba: vuelve a ejecutar el comando (reinicia los contadores de fuerza bruta).
"""
import hashlib
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

AQUI = Path(__file__).resolve().parent
ENV = AQUI / ".env"
PUERTO = 8000


def leer_env() -> dict:
    datos = {}
    for linea in ENV.read_text(encoding="utf-8").splitlines():
        if linea.strip() and not linea.startswith("#") and "=" in linea:
            clave, valor = linea.split("=", 1)
            datos[clave.strip()] = valor.strip()
    return datos


def crear_env() -> None:
    cliente_secreto = secrets.token_urlsafe(24)
    ENV.write_text(
        "# Generado por ejecutar_laboratorio.py. NO subir al repositorio.\n"
        f"JWT_SECRET={secrets.token_urlsafe(48)}\n"
        "API_CLIENT_ID=cliente-lab\n"
        f"API_CLIENT_SECRET_SHA256={hashlib.sha256(cliente_secreto.encode()).hexdigest()}\n"
        f"PRUEBAS_CLIENT_SECRET={cliente_secreto}\n",
        encoding="utf-8",
    )
    try:
        os.chmod(ENV, 0o600)
    except OSError:
        pass
    print("[+] .env creado con secretos aleatorios (no se muestran).")


def puerto_abierto() -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", PUERTO)) == 0


def main() -> int:
    if not ENV.exists():
        crear_env()
    datos = leer_env()
    for requerido in ("JWT_SECRET", "API_CLIENT_ID", "API_CLIENT_SECRET_SHA256", "PRUEBAS_CLIENT_SECRET"):
        if requerido not in datos or "<" in datos[requerido]:
            print(f"[!] Falta {requerido} en .env (o sigue con el marcador). Borra .env y vuelve a ejecutar.")
            return 2
    if puerto_abierto():
        print(f"[!] El puerto {PUERTO} ya esta en uso. Cierra la API que tengas corriendo y reintenta.")
        return 2
    for viejo in ("bitacora_seguridad.jsonl", "evidencia_pruebas.txt", "tienda.db"):
        (AQUI / viejo).unlink(missing_ok=True)  # evidencia limpia en cada corrida

    entorno = {**os.environ, **datos}
    api = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(PUERTO)],
        cwd=AQUI, env=entorno,
    )
    try:
        for _ in range(60):
            if api.poll() is not None:
                print("[!] La API no arranco (revisa el error de arriba; falta pip install -r requirements.txt?).")
                return 2
            if puerto_abierto():
                break
            time.sleep(0.5)
        else:
            print("[!] La API no respondio en 30 s.")
            return 2
        print("[+] API arriba. Ejecutando pruebas ilegitimas...\n")
        entorno["PRUEBAS_CLIENT_ID"] = datos["API_CLIENT_ID"]
        entorno["PRUEBAS_CLIENT_SECRET"] = datos["PRUEBAS_CLIENT_SECRET"]
        codigo = subprocess.call([sys.executable, "pruebas_ilegitimas.py"], cwd=AQUI, env=entorno)
    finally:
        api.terminate()
        try:
            api.wait(timeout=10)
        except subprocess.TimeoutExpired:
            api.kill()
    print("\nEvidencia: evidencia_pruebas.txt y bitacora_seguridad.jsonl (toma captura de la terminal).")
    print("Resultado:", "TODO BLOQUEADO" if codigo == 0 else "HAY FALLAS: revisa las lineas [ERR]")
    return codigo


if __name__ == "__main__":
    sys.exit(main())
