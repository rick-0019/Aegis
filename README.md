# 🛡️ Aegis — Bóveda Zero-Knowledge (DEK/KEK)

Gestor local de contraseñas y datos personales construido en **Python (Flask + SQLite)** con cifrado autenticado de grado bancario (**AES-256-GCM**) y derivación de claves resistente a fuerza bruta (**Argon2id**).

## Arquitectura de Seguridad

- **Cero texto plano en SQLite (`boveda_segura.db`):**
  - Incluso tu email/alias de cuenta se busca mediante `Argon2id` con salt de bóveda y se almacena cifrado con tu `DEK`.
  - Todos los campos de cada credencial (`servicio`, `usuario`, `password`, `url`, `nota`) se cifran individualmente con **AES-256-GCM**, un **nonce único de 12 bytes** por campo y **AAD** (Associated Authenticated Data) vinculado a tu cuenta y columna.
- **Separación de Login y Cifrado (Envelope Encryption DEK/KEK):**
  - `hash_login`: Argon2id PHC (`$argon2id$...`) independiente.
  - `DEK`: clave aleatoria pura de 256 bits (`os.urandom(32)`), envuelta dos veces con AES-256-GCM:
    1. Con `KEK_password` derivada de tu contraseña maestra (`salt_kek`).
    2. Con `KEK_recovery` derivada de tu **Recovery Key** de 128 bits (`salt_rec`).
  - Cambiar la contraseña maestra o recuperar la cuenta re-envuelve solo 32 bytes sin tocar ninguna credencial.
- **Blind Index (HMAC-SHA256):** búsqueda SQL indexada por servicio o usuario usando subclaves derivadas por dominio desde la `DEK`.
- **Protección en memoria y red:**
  - La `DEK` vive exclusivamente en RAM y se sobrescribe con ceros (`zeroize`) al bloquear sesión o tras **10 minutos de inactividad**.
  - Servidor restringido a `127.0.0.1`, protección **CSRF** en todos los `POST` y cabeceras `Cache-Control: no-store`.

## Instalación y Uso Local

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

También podés hacer doble clic en `iniciar_boveda.bat` para levantar el servidor local y abrir `http://127.0.0.1:5000`.

## Estrategia de Respaldo Ante Rotura de Disco (Regla 3-2-1)

Como `boveda_segura.db` es 100% autocontenido y no contiene ningún dato legible sin tu clave:

1. Usá el botón **💾 Backup .db** dentro de la app (usa `sqlite3.backup()` para garantizar copias sin corrupción).
2. Guardá copias del `.db` en **Google Drive / OneDrive** y en un **pendrive**.
3. Anotá tu **Recovery Key** únicamente en **papel** en un lugar seguro de tu casa (**nunca** en la misma nube que el `.db`).

Si se rompe el disco: clonás este repositorio, descargás tu último `.db` de la nube, iniciás sesión con tu contraseña maestra (o Recovery Key) y recuperás todas tus claves intactas.

## Pruebas Automatizadas

```powershell
.\.venv\Scripts\python.exe -m unittest test_vault.py -v
```
