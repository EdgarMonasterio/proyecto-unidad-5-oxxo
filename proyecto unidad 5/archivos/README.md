# API protegida - Caso 2 OXXO (laboratorio)

## Ejecutar
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # define valores propios; .env esta en .gitignore
set -a; source .env; set +a # carga las variables de entorno
uvicorn app:app --host 127.0.0.1 --port 8000
```

## Probar entradas ilegitimas (otra terminal, solo localhost)
```bash
export PRUEBAS_CLIENT_ID=<mismo API_CLIENT_ID>
export PRUEBAS_CLIENT_SECRET=<secreto cuyo SHA-256 pusiste en .env>
python pruebas_ilegitimas.py
```
Genera `evidencia_pruebas.txt`; la bitacora de la API queda en `bitacora_seguridad.jsonl`.
Reinicia la API para repetir la prueba de fuerza bruta.

## Con Docker
Crea la carpeta `secrets/` (esta en .gitignore) con `jwt_secret.txt`, `api_client_id.txt` y
`api_client_secret_sha256.txt`, y ejecuta `docker compose up --build`.

## Limitaciones conocidas
Nonces, contadores de limite e idempotencia viven en memoria (en produccion: Redis compartido).
El limite de tamano usa Content-Length (en produccion tambien se limita en el proxy/ingress).
El hash del secreto del cliente es SHA-256 de laboratorio (en produccion: gestor de identidades/OAuth 2.0).

## Ejecucion en laboratorio (Windows)
Con el entorno virtual activo, dentro de la carpeta del proyecto:
```
py ejecutar_laboratorio.py     # crea .env aleatorio, inicia la API, corre las 21 comprobaciones y la detiene
py pruebas_politicas.py        # 3 pruebas extra: 403 por permisos, arranque sin JWT_SECRET y 429 al pasar 100 peticiones/min
```
Generan `evidencia_pruebas.txt`, `evidencia_politicas.txt` y `bitacora_seguridad.jsonl`. No subir `.env` ni `.venv`.
