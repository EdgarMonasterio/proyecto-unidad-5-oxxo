"""
app.py - API de pagos e inventario protegida (Caso 2: OXXO).
Ejecutar en laboratorio:  uvicorn app:app --host 127.0.0.1 --port 8000

Controles aplicados (ver seguridad.py):
  - Validacion de entradas por lista blanca (Pydantic) y consultas SQL parametrizadas.
  - Autenticacion por token JWT con scopes.
  - Secretos solo desde variables de entorno / archivos montados.
  - Registro de eventos en JSON sin datos sensibles.
  - Anti-replay (timestamp + nonce + Idempotency-Key).
  - Limite de peticiones (login 5 fallos / 15 min por usuario; API 100 / min por token).
"""
import sqlite3
import time
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Path, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictInt

import seguridad as seg

cfg = seg.cargar_config()  # si falta un secreto, la aplicacion no arranca
seg.configurar_bitacora(__import__("os").environ.get("LOG_FILE", "bitacora_seguridad.jsonl"))

limitador = seg.LimitadorPeticiones()
nonces = seg.AlmacenNonces()
idempotencia = seg.AlmacenIdempotencia()

MAX_CUERPO_BYTES = 4096
LIMITE_LOGIN_USUARIO = 5      # fallos por usuario en 15 minutos
LIMITE_LOGIN_IP = 20          # fallos por IP en 15 minutos
VENTANA_LOGIN_S = 900
LIMITE_API_POR_MIN = 100      # peticiones por token en 1 minuto

# Se desactiva la documentacion automatica para no exponer el esquema de la API.
app = FastAPI(title="API tienda", docs_url=None, redoc_url=None, openapi_url=None)


# ----------------------------- Base de datos (SQLite de laboratorio) ---------
def conexion() -> sqlite3.Connection:
    return sqlite3.connect(cfg.db_path)


def iniciar_db() -> None:
    with conexion() as con:
        con.execute("CREATE TABLE IF NOT EXISTS inventario (sku TEXT PRIMARY KEY, descripcion TEXT, existencias INTEGER)")
        con.execute(
            "CREATE TABLE IF NOT EXISTS ventas (id TEXT PRIMARY KEY, usuario TEXT, tienda_id INTEGER, "
            "referencia TEXT, monto_centavos INTEGER, creada INTEGER)"
        )
        if con.execute("SELECT COUNT(*) FROM inventario").fetchone()[0] == 0:
            con.executemany(
                "INSERT INTO inventario VALUES (?, ?, ?)",
                [("REFR-600", "Refresco 600 ml", 120), ("RECARGA-50", "Recarga 50 pesos", 999), ("AGUA-1L", "Agua 1 L", 80)],
            )


iniciar_db()


# ----------------------------- Esquemas de entrada (lista blanca) ------------
class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")  # campos desconocidos = rechazo
    client_id: str = Field(min_length=1, max_length=64)
    client_secret: str = Field(min_length=1, max_length=128)


class VentaIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tienda_id: StrictInt = Field(ge=1, le=30)                      # region piloto: 30 tiendas
    referencia: str = Field(pattern=seg.REFERENCIA_REGEX)          # referencia de pago
    monto_centavos: StrictInt = Field(ge=1, le=10_000_000)         # enteros: sin errores de redondeo


# ----------------------------- Utilidades ------------------------------------
def ip_de(request: Request) -> str:
    # Detras de un proxy/balanceador confiable se leeria X-Forwarded-For solo de ese proxy.
    return request.client.host if request.client else "desconocida"


def rechazar(status: int, mensaje: str, evento: str, request: Request, **campos) -> None:
    seg.registrar_evento(evento, "WARNING", ip=ip_de(request), ruta=request.url.path, **campos)
    raise HTTPException(status_code=status, detail=mensaje)


def requiere_scope(scope: str):
    """Dependencia: exige token valido con el scope indicado y aplica limite por token."""

    def dependencia(request: Request, authorization: str | None = Header(default=None)) -> dict:
        if not authorization or not authorization.startswith("Bearer "):
            rechazar(401, "No autorizado", "auth_fallida", request, motivo="sin_token")
        try:
            claims = seg.validar_token(cfg, authorization[7:].strip(), scope)
        except seg.ErrorAuth as error:
            texto = "No autorizado" if error.status == 401 else "Prohibido"
            rechazar(error.status, texto, "auth_fallida", request, motivo=error.motivo)
        espera = limitador.permitir(f"api:{claims['sub']}", LIMITE_API_POR_MIN, 60)
        if espera:
            seg.registrar_evento("limite_api_excedido", "WARNING", usuario=claims["sub"], ip=ip_de(request))
            raise HTTPException(429, "Demasiadas peticiones", headers={"Retry-After": str(espera)})
        return claims

    return dependencia


# ----------------------------- Middleware y manejo de errores ----------------
@app.middleware("http")
async def controles_http(request: Request, call_next):
    inicio = time.time()
    id_peticion = uuid.uuid4().hex[:12]
    longitud = request.headers.get("content-length", "")
    if longitud.isdigit() and int(longitud) > MAX_CUERPO_BYTES:
        seg.registrar_evento("cuerpo_demasiado_grande", "WARNING", ip=ip_de(request), ruta=request.url.path,
                             bytes=int(longitud), request_id=id_peticion)
        return JSONResponse(status_code=413, content={"detail": "Solicitud demasiado grande"})
    try:
        respuesta = await call_next(request)
    except Exception:
        seg.registrar_evento("error_interno", "ERROR", ip=ip_de(request), ruta=request.url.path, request_id=id_peticion)
        return JSONResponse(status_code=500, content={"detail": "Error interno"})
    respuesta.headers["X-Content-Type-Options"] = "nosniff"
    respuesta.headers["Cache-Control"] = "no-store"
    seg.registrar_evento(
        "peticion", metodo=request.method, ruta=request.url.path, estado=respuesta.status_code,
        ip=ip_de(request), ms=round((time.time() - inicio) * 1000), request_id=id_peticion,
    )
    return respuesta


@app.exception_handler(RequestValidationError)
async def validacion_fallida(request: Request, error: RequestValidationError):
    # Al cliente: mensaje generico. A la bitacora: solo los campos que fallaron (nunca los valores).
    campos = [".".join(str(parte) for parte in e["loc"]) for e in error.errors()]
    seg.registrar_evento("validacion_fallida", "WARNING", ip=ip_de(request), ruta=request.url.path, campos=campos)
    return JSONResponse(status_code=422, content={"detail": "Solicitud invalida"})


# ----------------------------- Endpoints -------------------------------------
@app.post("/auth/token")
def obtener_token(datos: LoginIn, request: Request):
    ip = ip_de(request)
    clave_usuario = f"login_u:{datos.client_id.lower()}"
    clave_ip = f"login_ip:{ip}"
    espera = max(
        limitador.espera(clave_usuario, LIMITE_LOGIN_USUARIO, VENTANA_LOGIN_S),
        limitador.espera(clave_ip, LIMITE_LOGIN_IP, VENTANA_LOGIN_S),
    )
    if espera:
        seg.registrar_evento("fuerza_bruta_bloqueada", "WARNING", ip=ip, usuario=datos.client_id, espera_s=espera)
        raise HTTPException(429, "Demasiados intentos", headers={"Retry-After": str(espera)})
    if not seg.verificar_cliente(cfg, datos.client_id, datos.client_secret):
        limitador.registrar(clave_usuario)  # solo se cuentan los intentos fallidos
        limitador.registrar(clave_ip)
        seg.registrar_evento("login_fallido", "WARNING", ip=ip, usuario=datos.client_id)
        raise HTTPException(401, "Credenciales invalidas")
    token = seg.emitir_token(cfg, datos.client_id, ["ventas:crear", "inventario:leer"])
    seg.registrar_evento("login_exitoso", ip=ip, usuario=datos.client_id)
    return {"access_token": token, "token_type": "bearer", "expires_in": cfg.ttl_token_s}


@app.get("/api/inventario/{sku}")
def consultar_inventario(
    request: Request,
    sku: str = Path(pattern=seg.SKU_REGEX),  # lista blanca: letras mayusculas, digitos y guion
    claims: dict = Depends(requiere_scope("inventario:leer")),
):
    with conexion() as con:
        # Consulta parametrizada: el valor nunca se concatena al texto SQL.
        fila = con.execute("SELECT sku, descripcion, existencias FROM inventario WHERE sku = ?", (sku,)).fetchone()
    if fila is None:
        raise HTTPException(404, "No encontrado")
    return {"sku": fila[0], "descripcion": fila[1], "existencias": fila[2]}


@app.post("/api/ventas", status_code=201)
def crear_venta(
    venta: VentaIn,
    request: Request,
    response: Response,
    claims: dict = Depends(requiere_scope("ventas:crear")),
    x_timestamp: str | None = Header(default=None),
    x_nonce: str | None = Header(default=None),
    idempotency_key: str | None = Header(default=None),
):
    usuario = claims["sub"]
    # 1) Timestamp: la peticion solo vale unos minutos.
    if not seg.timestamp_vigente(x_timestamp):
        rechazar(400, "Peticion fuera de vigencia", "replay_timestamp_invalido", request, usuario=usuario)
    # 2) Nonce: cada peticion lleva uno nuevo; si se repite es un replay.
    if not x_nonce or not seg.IDENTIFICADOR_RE.match(x_nonce):
        rechazar(400, "Nonce invalido", "nonce_invalido", request, usuario=usuario)
    if not nonces.registrar(f"{usuario}:{x_nonce}"):
        rechazar(409, "Peticion repetida", "replay_detectado", request, usuario=usuario)
    # 3) Idempotency-Key: un reintento legitimo no cobra dos veces.
    if not idempotency_key or not seg.IDENTIFICADOR_RE.match(idempotency_key):
        rechazar(400, "Idempotency-Key invalida", "idempotency_key_invalida", request, usuario=usuario)
    huella = seg.hash_cuerpo(venta.model_dump_json())
    clave = f"{usuario}:{idempotency_key}"
    with idempotencia.bloqueo:
        previa = idempotencia.obtener(clave)
        if previa:
            if previa[0] != huella:
                rechazar(422, "Idempotency-Key usada con otro contenido", "idempotency_conflicto", request, usuario=usuario)
            response.status_code = 200
            response.headers["Idempotent-Replay"] = "true"
            seg.registrar_evento("venta_idempotente", usuario=usuario, venta_id=previa[1]["venta_id"])
            return previa[1]
        venta_id = uuid.uuid4().hex
        with conexion() as con:
            con.execute(
                "INSERT INTO ventas VALUES (?, ?, ?, ?, ?, ?)",
                (venta_id, usuario, venta.tienda_id, venta.referencia, venta.monto_centavos, int(time.time())),
            )
        respuesta = {"venta_id": venta_id, "estado": "registrada"}
        idempotencia.guardar(clave, huella, respuesta)
    # La referencia de pago completa no se registra: solo identificadores y monto.
    seg.registrar_evento("venta_registrada", usuario=usuario, venta_id=venta_id,
                         tienda_id=venta.tienda_id, monto_centavos=venta.monto_centavos)
    return respuesta
