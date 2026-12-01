"""
pruebas_ilegitimas.py - Pruebas de entradas ilegitimas contra la API PROPIA del equipo.

SOLO para el entorno de laboratorio: el script se niega a atacar cualquier host
que no sea localhost. Las credenciales se leen de variables de entorno.

Uso (con la API corriendo en otra terminal):
    export PRUEBAS_CLIENT_ID=<tu_client_id>
    export PRUEBAS_CLIENT_SECRET=<tu_secreto>
    python pruebas_ilegitimas.py [http://127.0.0.1:8000]

La prueba de fuerza bruta bloquea temporalmente al usuario "atacante-lab" (no al cliente
legitimo). Para repetir las pruebas, reinicia la API (los contadores viven en memoria).
Genera evidencia_pruebas.txt para adjuntar al repositorio junto con bitacora_seguridad.jsonl.
"""
import base64
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
if urllib.parse.urlparse(BASE).hostname not in ("127.0.0.1", "localhost"):
    sys.exit("Por seguridad, estas pruebas solo se ejecutan contra localhost (laboratorio).")

CLIENT_ID = os.environ.get("PRUEBAS_CLIENT_ID")
CLIENT_SECRET = os.environ.get("PRUEBAS_CLIENT_SECRET")
if not CLIENT_ID or not CLIENT_SECRET:
    sys.exit("Define PRUEBAS_CLIENT_ID y PRUEBAS_CLIENT_SECRET en el entorno.")

resultados = []


def peticion(metodo, ruta, cuerpo=None, cabeceras=None, bruto=None):
    datos = bruto if bruto is not None else (json.dumps(cuerpo).encode() if cuerpo is not None else None)
    cab = {"Content-Type": "application/json", **(cabeceras or {})}
    req = urllib.request.Request(BASE + ruta, data=datos, headers=cab, method=metodo)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


def registrar(ataque, entrada, esperado, obtenido, nota=""):
    ok = obtenido in (esperado if isinstance(esperado, tuple) else (esperado,))
    resultados.append((ataque, entrada, esperado, obtenido, "BLOQUEADO" if ok else "FALLA", nota))
    print(f"[{'OK ' if ok else 'ERR'}] {ataque:<22} {entrada:<48} esperado={esperado} obtenido={obtenido} {nota}")


def b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def cabeceras_venta(token, nonce=None, clave=None):
    return {
        "Authorization": f"Bearer {token}",
        "X-Timestamp": str(int(time.time())),
        "X-Nonce": nonce or secrets.token_urlsafe(16),
        "Idempotency-Key": clave or secrets.token_urlsafe(16),
    }


# --- Autenticacion legitima (para obtener un token valido) -------------------
estado, _, cuerpo = peticion("POST", "/auth/token", {"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET})
if estado != 200:
    sys.exit(f"No se pudo obtener token legitimo (estado {estado}). Revisa las variables de entorno.")
TOKEN = json.loads(cuerpo)["access_token"]
venta_ok = {"tienda_id": 7, "referencia": "REF12345678", "monto_centavos": 15000}
registrar("Control positivo", "venta valida con token", 201, peticion("POST", "/api/ventas", venta_ok, cabeceras_venta(TOKEN))[0])

# --- 1. Autenticacion -------------------------------------------------------
registrar("Sin token", "POST /api/ventas sin Authorization", 401,
          peticion("POST", "/api/ventas", venta_ok)[0])
cabeza, carga, firma = TOKEN.split(".")
firma_alterada = ("A" if firma[0] != "A" else "B") + firma[1:]
registrar("Token alterado", "firma modificada", 401,
          peticion("GET", "/api/inventario/REFR-600", cabeceras={"Authorization": f"Bearer {cabeza}.{carga}.{firma_alterada}"})[0])
carga_none = b64({"iss": "x", "aud": "x", "sub": "atacante", "iat": 1, "exp": int(time.time()) + 600, "scope": "ventas:crear"})
registrar("Token alg=none", "token sin firma", 401,
          peticion("GET", "/api/inventario/REFR-600", cabeceras={"Authorization": f"Bearer {b64({'alg': 'none', 'typ': 'JWT'})}.{carga_none}."})[0])

# --- 2. Inyeccion SQL y datos malformados -----------------------------------
registrar("Control positivo", "GET /api/inventario/REFR-600", 200,
          peticion("GET", "/api/inventario/REFR-600", cabeceras={"Authorization": f"Bearer {TOKEN}"})[0])
for etiqueta, sku in [("OR logico", "' OR '1'='1"), ("DROP TABLE", "x'; DROP TABLE inventario;--"), ("UNION", "' UNION SELECT 1,2,3--")]:
    ruta = "/api/inventario/" + urllib.parse.quote(sku, safe="")
    registrar("Inyeccion SQL", f"sku = {etiqueta}", 422, peticion("GET", ruta, cabeceras={"Authorization": f"Bearer {TOKEN}"})[0])

auth = {"Authorization": f"Bearer {TOKEN}"}
casos = {
    "cantidad negativa": {**venta_ok, "monto_centavos": -5},
    "tipo incorrecto (texto)": {**venta_ok, "monto_centavos": "15000"},
    "tienda fuera de rango": {**venta_ok, "tienda_id": 999},
    "campo extra no permitido": {**venta_ok, "es_admin": True},
    "referencia con simbolos": {**venta_ok, "referencia": "<script>alert(1)</script>"},
}
for etiqueta, cuerpo in casos.items():
    registrar("Datos malformados", etiqueta, 422, peticion("POST", "/api/ventas", cuerpo, cabeceras_venta(TOKEN))[0])
registrar("Datos malformados", "JSON roto", 422,
          peticion("POST", "/api/ventas", bruto=b'{"tienda_id": 7,', cabeceras=cabeceras_venta(TOKEN))[0])
registrar("Cuerpo gigante", "10 KB de datos", 413,
          peticion("POST", "/api/ventas", {**venta_ok, "relleno": "A" * 10000}, cabeceras_venta(TOKEN))[0])

# --- 3. Replay e idempotencia -------------------------------------------------
nonce, clave = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
h = cabeceras_venta(TOKEN, nonce, clave)
primero = peticion("POST", "/api/ventas", venta_ok, h)
registrar("Replay", "primer envio (legitimo)", 201, primero[0])
registrar("Replay", "mismo nonce reenviado", 409, peticion("POST", "/api/ventas", venta_ok, h)[0])
reintento = peticion("POST", "/api/ventas", venta_ok, cabeceras_venta(TOKEN, None, clave))
mismo_id = json.loads(reintento[2]).get("venta_id") == json.loads(primero[2]).get("venta_id")
registrar("Idempotencia", "reintento: no cobra dos veces", 200, reintento[0], "mismo venta_id" if mismo_id else "venta_id DISTINTO")
vieja = cabeceras_venta(TOKEN)
vieja["X-Timestamp"] = str(int(time.time()) - 3600)
registrar("Replay", "timestamp de hace 1 hora", 400, peticion("POST", "/api/ventas", venta_ok, vieja)[0])

# --- 4. Fuerza bruta (al final: bloquea temporalmente a 'atacante-lab') ------
estados = [peticion("POST", "/auth/token", {"client_id": "atacante-lab", "client_secret": f"intento{i}"})[0] for i in range(7)]
registrar("Fuerza bruta", "7 logins fallidos seguidos", (401, 429), estados[0], f"secuencia={estados}")
registrar("Fuerza bruta", "bloqueo tras 5 fallos (429)", 429, estados[-1])

# --- Evidencia ----------------------------------------------------------------
fallas = [r for r in resultados if r[4] == "FALLA"]
with open("evidencia_pruebas.txt", "w", encoding="utf-8") as f:
    f.write(f"Evidencia de pruebas de entradas ilegitimas - {time.strftime('%Y-%m-%d %H:%M:%S')} - objetivo {BASE}\n")
    for ataque, entrada, esperado, obtenido, resultado, nota in resultados:
        f.write(f"{resultado:<9} | {ataque:<20} | {entrada:<48} | esperado={esperado} obtenido={obtenido} {nota}\n")
print(f"\n{len(resultados) - len(fallas)}/{len(resultados)} comprobaciones correctas. Evidencia en evidencia_pruebas.txt")
sys.exit(1 if fallas else 0)
