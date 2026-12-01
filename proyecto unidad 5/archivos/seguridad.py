"""
seguridad.py - Controles de seguridad reutilizables (Caso 2: OXXO, API de pagos e inventario).

Controles incluidos:
  1. Secretos desde variables de entorno o archivos montados (nunca en el codigo).
  2. Autenticacion por token JWT (firma, emisor, audiencia, expiracion y scope).
  3. Registro de eventos en formato JSON, sin tokens ni datos sensibles.
  4. Anti-replay: timestamp, nonce de un solo uso e Idempotency-Key.
  5. Limite de peticiones (ventana deslizante) contra fuerza bruta y abuso.

Fuentes: OWASP JWT Cheat Sheet, OWASP Logging Cheat Sheet, OWASP Secrets Management
Cheat Sheet, OWASP Authentication Cheat Sheet, RFC 8725 (ver bibliografia del reporte).
"""
import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass

import jwt  # PyJWT

# ---------------------------------------------------------------------------
# Constantes de validacion (lista blanca: solo se acepta lo que se define aqui)
# ---------------------------------------------------------------------------
SKU_REGEX = r"^[A-Z0-9-]{3,32}$"
REFERENCIA_REGEX = r"^[A-Z0-9]{8,24}$"
IDENTIFICADOR_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")  # nonce e Idempotency-Key
ALGORITMO_JWT = "HS256"          # algoritmo fijo: nunca se acepta el que diga el token
VENTANA_TIMESTAMP_S = 300        # una peticion firmada solo vale 5 minutos


class ConfigError(RuntimeError):
    """Falta un secreto o la configuracion es insegura: la app no debe arrancar."""


class ErrorAuth(Exception):
    """Fallo de autenticacion (401) o autorizacion (403)."""

    def __init__(self, status: int, motivo: str):
        super().__init__(motivo)
        self.status = status
        self.motivo = motivo


# ---------------------------------------------------------------------------
# 1. Secretos y configuracion
# ---------------------------------------------------------------------------
def leer_secreto(nombre: str, longitud_minima: int = 1) -> str:
    """
    Lee un secreto de NOMBRE_FILE (archivo montado por Docker/Kubernetes Secrets)
    o, si no existe, de la variable de entorno NOMBRE. No hay valores por defecto:
    si falta, la aplicacion no arranca.
    """
    ruta = os.environ.get(f"{nombre}_FILE")
    if ruta:
        try:
            with open(ruta, "r", encoding="utf-8") as archivo:
                valor = archivo.read().strip()
        except OSError as error:
            raise ConfigError(f"No se pudo leer el archivo del secreto {nombre}") from error
    else:
        valor = os.environ.get(nombre, "").strip()
    if len(valor) < longitud_minima:
        raise ConfigError(f"Secreto {nombre} ausente o demasiado corto (minimo {longitud_minima})")
    return valor


@dataclass(frozen=True)
class Config:
    jwt_secret: str
    emisor: str
    audiencia: str
    client_id: str
    client_secret_sha256: str
    db_path: str
    ttl_token_s: int


def cargar_config() -> Config:
    return Config(
        jwt_secret=leer_secreto("JWT_SECRET", longitud_minima=32),
        emisor=os.environ.get("JWT_ISSUER", "https://auth.tienda.mx"),
        audiencia=os.environ.get("JWT_AUDIENCE", "api-tpv"),
        client_id=leer_secreto("API_CLIENT_ID", longitud_minima=3),
        client_secret_sha256=leer_secreto("API_CLIENT_SECRET_SHA256", longitud_minima=64),
        db_path=os.environ.get("DB_PATH", "tienda.db"),
        ttl_token_s=int(os.environ.get("TOKEN_TTL_SECONDS", "900")),  # 15 minutos
    )


# ---------------------------------------------------------------------------
# 2. Autenticacion por token (JWT)
# ---------------------------------------------------------------------------
def emitir_token(cfg: Config, sujeto: str, scopes: list[str]) -> str:
    ahora = int(time.time())
    claims = {
        "iss": cfg.emisor,
        "aud": cfg.audiencia,
        "sub": sujeto,
        "scope": " ".join(scopes),
        "iat": ahora,
        "exp": ahora + cfg.ttl_token_s,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, cfg.jwt_secret, algorithm=ALGORITMO_JWT)


def validar_token(cfg: Config, token: str, scope_requerido: str) -> dict:
    """Valida firma, algoritmo, emisor, audiencia, expiracion y scope."""
    try:
        claims = jwt.decode(
            token,
            cfg.jwt_secret,
            algorithms=[ALGORITMO_JWT],  # rechaza "alg: none" y otros algoritmos
            audience=cfg.audiencia,
            issuer=cfg.emisor,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.ExpiredSignatureError:
        raise ErrorAuth(401, "token_expirado")
    except jwt.InvalidTokenError:
        raise ErrorAuth(401, "token_invalido")
    if scope_requerido not in str(claims.get("scope", "")).split():
        raise ErrorAuth(403, "scope_insuficiente")
    return claims


def verificar_cliente(cfg: Config, client_id: str, client_secret: str) -> bool:
    """
    Compara credenciales en tiempo constante. En el laboratorio se guarda el SHA-256
    del secreto del cliente; en produccion se usaria un gestor de identidades
    (OAuth 2.0) y hashes con Argon2 o bcrypt.
    """
    hash_recibido = hashlib.sha256(client_secret.encode("utf-8")).hexdigest()
    id_ok = hmac.compare_digest(client_id.encode("utf-8"), cfg.client_id.encode("utf-8"))
    secreto_ok = hmac.compare_digest(hash_recibido, cfg.client_secret_sha256.lower())
    return id_ok and secreto_ok


# ---------------------------------------------------------------------------
# 3. Registro de eventos (sin tokens, secretos ni datos de tarjeta)
# ---------------------------------------------------------------------------
CAMPOS_PROHIBIDOS = {
    "authorization", "token", "access_token", "jwt", "password", "contrasena",
    "client_secret", "secret", "tarjeta", "card", "cvv", "pin", "cookie",
}
_bitacora = logging.getLogger("bitacora_seguridad")


def configurar_bitacora(ruta_archivo: str | None = None) -> None:
    """Escribe en la salida estandar y, opcionalmente, en un archivo .jsonl."""
    if _bitacora.handlers:
        return
    _bitacora.setLevel(logging.INFO)
    _bitacora.propagate = False
    formato = logging.Formatter("%(message)s")
    destinos = [logging.StreamHandler()]
    if ruta_archivo:
        destinos.append(logging.FileHandler(ruta_archivo, encoding="utf-8"))
    for destino in destinos:
        destino.setFormatter(formato)
        _bitacora.addHandler(destino)


def registrar_evento(evento: str, nivel: str = "INFO", **campos) -> None:
    """Un evento = una linea JSON. json.dumps escapa saltos de linea (evita log injection)."""
    seguro = {}
    for clave, valor in campos.items():
        if clave.lower() in CAMPOS_PROHIBIDOS:
            seguro[clave] = "[omitido]"
        elif isinstance(valor, str):
            seguro[clave] = valor[:200]  # limita el tamano de datos controlados por el cliente
        else:
            seguro[clave] = valor
    registro = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "nivel": nivel, "evento": evento, **seguro}
    _bitacora.log(getattr(logging, nivel, logging.INFO), json.dumps(registro, ensure_ascii=False, default=str))


# ---------------------------------------------------------------------------
# 4. Limite de peticiones (fuerza bruta / abuso)
# ---------------------------------------------------------------------------
class LimitadorPeticiones:
    """Ventana deslizante en memoria. En produccion: Redis compartido entre replicas."""

    def __init__(self) -> None:
        self._eventos: dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._candado = threading.Lock()

    def _espera(self, clave: str, limite: int, ventana_s: int, ahora: float) -> int:
        cola = self._eventos[clave]
        while cola and cola[0] <= ahora - ventana_s:
            cola.popleft()
        if len(cola) >= limite:
            return max(1, int(cola[0] + ventana_s - ahora) + 1)
        return 0

    def espera(self, clave: str, limite: int, ventana_s: int) -> int:
        """Segundos que faltan para poder reintentar (0 = permitido). No registra el evento."""
        with self._candado:
            return self._espera(clave, limite, ventana_s, time.time())

    def registrar(self, clave: str) -> None:
        with self._candado:
            self._eventos[clave].append(time.time())

    def permitir(self, clave: str, limite: int, ventana_s: int) -> int:
        """Revisa y registra en una sola operacion. Devuelve 0 si pasa o los segundos de espera."""
        with self._candado:
            ahora = time.time()
            espera = self._espera(clave, limite, ventana_s, ahora)
            if espera == 0:
                self._eventos[clave].append(ahora)
            return espera


# ---------------------------------------------------------------------------
# 5. Anti-replay: timestamp, nonce e idempotencia
# ---------------------------------------------------------------------------
def timestamp_vigente(valor: str | None) -> bool:
    """El timestamp (segundos epoch) debe estar dentro de la ventana permitida."""
    if not valor or not valor.isdigit():
        return False
    return abs(time.time() - int(valor)) <= VENTANA_TIMESTAMP_S


class AlmacenNonces:
    """Recuerda cada nonce durante el doble de la ventana de timestamp; un nonce solo sirve una vez."""

    def __init__(self, ttl_s: int = 2 * VENTANA_TIMESTAMP_S) -> None:
        self._vistos: dict[str, float] = {}
        self._ttl = ttl_s
        self._candado = threading.Lock()

    def registrar(self, clave: str) -> bool:
        """True si el nonce es nuevo; False si ya se uso (replay)."""
        with self._candado:
            ahora = time.time()
            for k in [k for k, exp in self._vistos.items() if exp <= ahora]:
                del self._vistos[k]
            if clave in self._vistos:
                return False
            self._vistos[clave] = ahora + self._ttl
            return True


class AlmacenIdempotencia:
    """Guarda el resultado de cada Idempotency-Key para no ejecutar dos veces el mismo cobro."""

    def __init__(self, ttl_s: int = 24 * 3600) -> None:
        self._datos: dict[str, tuple[str, dict, float]] = {}
        self._ttl = ttl_s
        self.bloqueo = threading.Lock()  # el llamador lo usa para que revisar+guardar sea atomico

    def obtener(self, clave: str):
        registro = self._datos.get(clave)
        if registro and registro[2] > time.time():
            return registro[0], registro[1]
        return None

    def guardar(self, clave: str, hash_cuerpo: str, respuesta: dict) -> None:
        self._datos[clave] = (hash_cuerpo, respuesta, time.time() + self._ttl)


def hash_cuerpo(contenido: str) -> str:
    return hashlib.sha256(contenido.encode("utf-8")).hexdigest()
