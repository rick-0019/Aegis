"""
Aegis — Gestor Local de Claves Zero-Knowledge (DEK/KEK) en Flask + SQLite.

Características de seguridad:
- Cero texto plano en SQLite (ni emails, ni servicios, ni usuarios, ni claves, ni notas).
- Archivo `boveda_segura.db` 100% autocontenido y seguro para respaldar en Drive/OneDrive/USB.
- DEK (256 bits) exclusiva en RAM con auto-bloqueo por inactividad y limpieza con ceros (zeroize).
- Protección CSRF en todos los formularios POST y cabeceras HTTP de seguridad (`no-store`).
- Backup en caliente seguro mediante `sqlite3.Connection.backup()`.
"""

from __future__ import annotations

import io
import os
import secrets
import sqlite3
import tempfile
import threading
import time
from datetime import datetime
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from crypto_engine import (
    AAD_USER_EMAIL,
    CryptoAuthError,
    WrappedKeyBundle,
    build_field_aad,
    compute_blind_index,
    compute_email_lookup_hash,
    decrypt_field,
    encrypt_field,
    generate_dek,
    generate_recovery_key,
    generate_salt,
    generate_strong_password,
    hash_login_password,
    normalize_email,
    split_gcm_ciphertext_and_tag,
    to_b64,
    unwrap_dek_for_password,
    unwrap_dek_for_recovery,
    verify_login_password,
    wrap_dek_for_password,
    wrap_dek_for_recovery,
    zeroize_bytearray,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "boveda_segura.db"

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["DATABASE"] = str(DEFAULT_DB_PATH)
app.config["VAULT_IDLE_TIMEOUT_SECONDS"] = int(
    os.environ.get("VAULT_IDLE_TIMEOUT_SECONDS", "600")  # 10 minutos por defecto
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Strict"

# ---------------------------------------------------------------------------
# Almacén exclusivo en RAM para DEKs activas con expiración por inactividad
# ---------------------------------------------------------------------------
_DEK_LOCK = threading.Lock()
_ACTIVE_DEKS: dict[str, dict[str, Any]] = {}


def _purge_expired_deks_locked(now: float) -> None:
    """Elimina y sobrescribe con ceros cualquier DEK cuya sesión haya expirado."""
    timeout = app.config["VAULT_IDLE_TIMEOUT_SECONDS"]
    expired_sids = [
        sid
        for sid, entry in _ACTIVE_DEKS.items()
        if (now - entry["last_activity"]) > timeout
    ]
    for sid in expired_sids:
        entry = _ACTIVE_DEKS.pop(sid, None)
        if entry is not None:
            zeroize_bytearray(entry["dek"])


def store_dek_in_ram(dek: bytes) -> str:
    """Guarda la DEK en un bytearray mutable en RAM bajo un token de sesión opaco."""
    vault_sid = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _DEK_LOCK:
        _purge_expired_deks_locked(now)
        _ACTIVE_DEKS[vault_sid] = {"dek": bytearray(dek), "last_activity": now}
    return vault_sid


def get_active_dek(touch: bool = True) -> bytes | None:
    """Recupera la DEK en RAM si sigue vigente; si expiró, la destruye y devuelve None."""
    vault_sid = session.get("vault_sid")
    if not vault_sid:
        return None
    now = time.monotonic()
    with _DEK_LOCK:
        _purge_expired_deks_locked(now)
        entry = _ACTIVE_DEKS.get(vault_sid)
        if entry is None:
            return None
        if touch:
            entry["last_activity"] = now
        return bytes(entry["dek"])


def get_remaining_idle_seconds() -> int:
    """Devuelve cuántos segundos faltan para el auto-bloqueo de la sesión actual."""
    vault_sid = session.get("vault_sid")
    if not vault_sid:
        return 0
    timeout = app.config["VAULT_IDLE_TIMEOUT_SECONDS"]
    now = time.monotonic()
    with _DEK_LOCK:
        entry = _ACTIVE_DEKS.get(vault_sid)
        if entry is None:
            return 0
        remaining = int(timeout - (now - entry["last_activity"]))
        return max(0, remaining)


def clear_active_session() -> None:
    """Destruye la DEK en RAM sobrescribiéndola con ceros y limpia la sesión."""
    vault_sid = session.get("vault_sid")
    if vault_sid:
        with _DEK_LOCK:
            entry = _ACTIVE_DEKS.pop(vault_sid, None)
            if entry is not None:
                zeroize_bytearray(entry["dek"])
    session.clear()


def count_active_deks_in_ram() -> int:
    """Cuenta cuántas DEKs vigentes siguen desbloqueadas en memoria."""
    now = time.monotonic()
    with _DEK_LOCK:
        _purge_expired_deks_locked(now)
        return len(_ACTIVE_DEKS)


# ---------------------------------------------------------------------------
# Protección CSRF y cabeceras HTTP de seguridad
# ---------------------------------------------------------------------------
def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@app.before_request
def enforce_csrf() -> None:
    if request.method == "POST":
        expected = session.get("csrf_token")
        provided = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not expected or not provided or not secrets.compare_digest(expected, provided):
            abort(403, description="Token CSRF inválido o faltante.")


@app.after_request
def apply_security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    # Evita que el navegador guarde en caché de disco páginas con claves descifradas
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


# ---------------------------------------------------------------------------
# Conexión y esquema SQLite (v2 — cero metadatos en texto plano)
# ---------------------------------------------------------------------------
def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(app.config["DATABASE"])
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_error: BaseException | None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Crea tablas, índices y el salt de búsqueda de la bóveda si aún no existen."""
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS vault_meta (
            clave TEXT PRIMARY KEY,
            valor BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email_lookup_hash TEXT UNIQUE NOT NULL,
            nonce_email BLOB NOT NULL,
            email_cifrado BLOB NOT NULL,
            hash_login TEXT NOT NULL,
            salt_kek BLOB NOT NULL,
            nonce_kek BLOB NOT NULL,
            dek_cifrada BLOB NOT NULL,
            salt_rec BLOB NOT NULL,
            nonce_rec BLOB NOT NULL,
            dek_cifrada_rec BLOB NOT NULL,
            creado_en TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS credenciales (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            nonce_servicio BLOB NOT NULL,
            servicio_cifrado BLOB NOT NULL,
            nonce_usuario BLOB NOT NULL,
            usuario_cifrado BLOB NOT NULL,
            nonce_password BLOB NOT NULL,
            password_cifrada BLOB NOT NULL,
            nonce_url BLOB NOT NULL,
            url_cifrada BLOB NOT NULL,
            nonce_nota BLOB NOT NULL,
            nota_cifrada BLOB NOT NULL,
            servicio_blind_index TEXT NOT NULL,
            usuario_blind_index TEXT NOT NULL,
            creado_en TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            actualizado_en TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_cred_servicio_blind
            ON credenciales (usuario_id, servicio_blind_index);
        CREATE INDEX IF NOT EXISTS idx_cred_usuario_blind
            ON credenciales (usuario_id, usuario_blind_index);
        """
    )
    row = conn.execute(
        "SELECT valor FROM vault_meta WHERE clave = 'email_lookup_salt'"
    ).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO vault_meta (clave, valor) VALUES ('email_lookup_salt', ?)",
            (generate_salt(),),
        )
    conn.commit()
    conn.close()


def get_vault_lookup_salt(db: sqlite3.Connection) -> bytes:
    row = db.execute(
        "SELECT valor FROM vault_meta WHERE clave = 'email_lookup_salt'"
    ).fetchone()
    if row is None:
        raise RuntimeError("Falta email_lookup_salt en vault_meta.")
    return bytes(row["valor"])


# ---------------------------------------------------------------------------
# Decorador de autenticación + variables globales de plantillas
# ---------------------------------------------------------------------------
def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if "user_id" not in session or get_active_dek(touch=True) is None:
            had_session = "user_id" in session
            clear_active_session()
            if had_session:
                flash(
                    "Tu bóveda se bloqueó automáticamente por inactividad o reinicio del servidor. Iniciá sesión nuevamente.",
                    "warning",
                )
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


@app.context_processor
def inject_globals() -> dict[str, Any]:
    unlocked = "user_id" in session and get_active_dek(touch=False) is not None
    return {
        "csrf_token": get_csrf_token,
        "current_user_email": session.get("email_display") if unlocked else None,
        "vault_unlocked": unlocked,
        "idle_timeout_minutes": max(1, app.config["VAULT_IDLE_TIMEOUT_SECONDS"] // 60),
        "remaining_idle_seconds": get_remaining_idle_seconds() if unlocked else 0,
    }


# ---------------------------------------------------------------------------
# Autenticación, Registro y Ciclo de Vida de Claves
# ---------------------------------------------------------------------------
@app.route("/")
def index() -> Any:
    if "user_id" in session and get_active_dek(touch=False) is not None:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/registro", methods=["GET", "POST"])
def registro() -> Any:
    if request.method == "POST":
        email_raw = request.form.get("email", "").strip()
        email = normalize_email(email_raw)
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if len(email) < 3:
            flash("Ingresá un email o alias de usuario válido (mínimo 3 caracteres).", "danger")
            return render_template("registro.html")

        if len(password) < 10:
            flash("La contraseña maestra debe tener al menos 10 caracteres.", "danger")
            return render_template("registro.html")

        if password != confirm:
            flash("Las contraseñas no coinciden.", "danger")
            return render_template("registro.html")

        db = get_db()
        lookup_salt = get_vault_lookup_salt(db)
        email_lookup_hash = compute_email_lookup_hash(email, lookup_salt)

        existing = db.execute(
            "SELECT id FROM usuarios WHERE email_lookup_hash = ?",
            (email_lookup_hash,),
        ).fetchone()
        if existing:
            flash("Ya existe una bóveda registrada con ese identificador.", "danger")
            return render_template("registro.html")

        # 1. Hash independiente para login (Argon2id PHC)
        hash_login = hash_login_password(password)

        # 2. DEK aleatoria pura de 256 bits
        dek = generate_dek()

        # 3. Cifrar el propio email con la DEK (cero texto plano en SQLite)
        enc_email = encrypt_field(dek, email, AAD_USER_EMAIL)

        # 4. Envolver DEK con contraseña maestra
        pwd_bundle = wrap_dek_for_password(dek, password)

        # 5. Generar Recovery Key y envolver segunda copia de la MISMA DEK
        recovery_key = generate_recovery_key()
        rec_bundle = wrap_dek_for_recovery(dek, recovery_key)

        cursor = db.execute(
            """
            INSERT INTO usuarios (
                email_lookup_hash, nonce_email, email_cifrado,
                hash_login,
                salt_kek, nonce_kek, dek_cifrada,
                salt_rec, nonce_rec, dek_cifrada_rec
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                email_lookup_hash,
                enc_email.nonce,
                enc_email.ciphertext,
                hash_login,
                pwd_bundle.salt,
                pwd_bundle.nonce,
                pwd_bundle.ciphertext,
                rec_bundle.salt,
                rec_bundle.nonce,
                rec_bundle.ciphertext,
            ),
        )
        db.commit()
        user_id = cursor.lastrowid

        clear_active_session()
        session["user_id"] = user_id
        session["email_display"] = email
        session["vault_sid"] = store_dek_in_ram(dek)
        get_csrf_token()

        return render_template(
            "recovery_once.html",
            email=email,
            recovery_key=recovery_key,
        )

    return render_template("registro.html")


@app.route("/login", methods=["GET", "POST"])
def login() -> Any:
    if request.method == "POST":
        email = normalize_email(request.form.get("email", ""))
        password = request.form.get("password", "")

        db = get_db()
        lookup_salt = get_vault_lookup_salt(db)
        email_lookup_hash = compute_email_lookup_hash(email, lookup_salt)

        user = db.execute(
            "SELECT * FROM usuarios WHERE email_lookup_hash = ?",
            (email_lookup_hash,),
        ).fetchone()

        if user is None or not verify_login_password(user["hash_login"], password):
            flash("Credenciales inválidas.", "danger")
            return render_template("login.html")

        pwd_bundle = WrappedKeyBundle(
            salt=user["salt_kek"],
            nonce=user["nonce_kek"],
            ciphertext=user["dek_cifrada"],
        )
        try:
            dek = unwrap_dek_for_password(pwd_bundle, password)
            email_descifrado = decrypt_field(
                dek, user["nonce_email"], user["email_cifrado"], AAD_USER_EMAIL
            )
        except CryptoAuthError:
            flash(
                "Error criptográfico: falló la verificación de integridad AEAD al desbloquear la DEK.",
                "danger",
            )
            return render_template("login.html")

        clear_active_session()
        session["user_id"] = user["id"]
        session["email_display"] = email_descifrado
        session["vault_sid"] = store_dek_in_ram(dek)
        get_csrf_token()

        flash("Bóveda desbloqueada en RAM. Auto-bloqueo activo por inactividad.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout() -> Any:
    clear_active_session()
    flash("Bóveda bloqueada. Tu DEK fue sobrescrita con ceros en RAM.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Dashboard de Credenciales (CRUD cifrado + Blind Index + Generador)
# ---------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard() -> Any:
    user_id = session["user_id"]
    dek = get_active_dek(touch=True)
    assert dek is not None

    buscar = request.args.get("buscar", "").strip()
    tipo_busqueda = request.args.get("tipo", "servicio")
    if tipo_busqueda not in ("servicio", "usuario"):
        tipo_busqueda = "servicio"

    computed_blind_index: str | None = None
    db = get_db()

    if buscar:
        computed_blind_index = compute_blind_index(dek, buscar, domain=tipo_busqueda)
        col = "servicio_blind_index" if tipo_busqueda == "servicio" else "usuario_blind_index"
        rows = db.execute(
            f"""
            SELECT * FROM credenciales
            WHERE usuario_id = ? AND {col} = ?
            ORDER BY id DESC
            """,
            (user_id, computed_blind_index),
        ).fetchall()
    else:
        rows = db.execute(
            """
            SELECT * FROM credenciales
            WHERE usuario_id = ?
            ORDER BY id DESC
            """,
            (user_id,),
        ).fetchall()

    credenciales: list[dict[str, Any]] = []
    for row in rows:
        try:
            servicio = decrypt_field(
                dek, row["nonce_servicio"], row["servicio_cifrado"], build_field_aad(user_id, "servicio")
            )
            usuario = decrypt_field(
                dek, row["nonce_usuario"], row["usuario_cifrado"], build_field_aad(user_id, "usuario")
            )
            password = decrypt_field(
                dek, row["nonce_password"], row["password_cifrada"], build_field_aad(user_id, "password")
            )
            url_sitio = decrypt_field(
                dek, row["nonce_url"], row["url_cifrada"], build_field_aad(user_id, "url")
            )
            nota = decrypt_field(
                dek, row["nonce_nota"], row["nota_cifrada"], build_field_aad(user_id, "nota")
            )
            integridad_ok = True
        except CryptoAuthError:
            servicio = "[ERROR DE INTEGRIDAD AEAD]"
            usuario = "[DATO ALTERADO]"
            password = ""
            url_sitio = ""
            nota = "El tag de autenticación AES-256-GCM no coincide."
            integridad_ok = False

        credenciales.append(
            {
                "id": row["id"],
                "servicio": servicio,
                "usuario": usuario,
                "password": password,
                "url": url_sitio,
                "nota": nota,
                "creado_en": row["creado_en"],
                "actualizado_en": row["actualizado_en"],
                "integridad_ok": integridad_ok,
            }
        )

    total_count = db.execute(
        "SELECT COUNT(*) FROM credenciales WHERE usuario_id = ?", (user_id,)
    ).fetchone()[0]

    return render_template(
        "dashboard.html",
        credenciales=credenciales,
        buscar=buscar,
        tipo_busqueda=tipo_busqueda,
        computed_blind_index=computed_blind_index,
        total_count=total_count,
    )


@app.route("/credenciales/nueva", methods=["POST"])
@login_required
def nueva_credencial() -> Any:
    user_id = session["user_id"]
    dek = get_active_dek(touch=True)
    assert dek is not None

    servicio = request.form.get("servicio", "").strip()
    usuario = request.form.get("usuario", "").strip()
    password = request.form.get("password", "")
    url_sitio = request.form.get("url", "").strip()
    nota = request.form.get("nota", "").strip()

    if not servicio or not usuario or not password:
        flash("Completá al menos Servicio, Usuario y Contraseña.", "danger")
        return redirect(url_for("dashboard"))

    enc_servicio = encrypt_field(dek, servicio, build_field_aad(user_id, "servicio"))
    enc_usuario = encrypt_field(dek, usuario, build_field_aad(user_id, "usuario"))
    enc_password = encrypt_field(dek, password, build_field_aad(user_id, "password"))
    enc_url = encrypt_field(dek, url_sitio, build_field_aad(user_id, "url"))
    enc_nota = encrypt_field(dek, nota, build_field_aad(user_id, "nota"))

    servicio_bi = compute_blind_index(dek, servicio, domain="servicio")
    usuario_bi = compute_blind_index(dek, usuario, domain="usuario")

    db = get_db()
    db.execute(
        """
        INSERT INTO credenciales (
            usuario_id,
            nonce_servicio, servicio_cifrado,
            nonce_usuario, usuario_cifrado,
            nonce_password, password_cifrada,
            nonce_url, url_cifrada,
            nonce_nota, nota_cifrada,
            servicio_blind_index, usuario_blind_index
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            enc_servicio.nonce,
            enc_servicio.ciphertext,
            enc_usuario.nonce,
            enc_usuario.ciphertext,
            enc_password.nonce,
            enc_password.ciphertext,
            enc_url.nonce,
            enc_url.ciphertext,
            enc_nota.nonce,
            enc_nota.ciphertext,
            servicio_bi,
            usuario_bi,
        ),
    )
    db.commit()

    flash(f"Credencial para '{servicio}' cifrada con AES-256-GCM y guardada.", "success")
    return redirect(url_for("dashboard"))


@app.route("/credenciales/<int:cred_id>/editar", methods=["POST"])
@login_required
def editar_credencial(cred_id: int) -> Any:
    user_id = session["user_id"]
    dek = get_active_dek(touch=True)
    assert dek is not None

    servicio = request.form.get("servicio", "").strip()
    usuario = request.form.get("usuario", "").strip()
    password = request.form.get("password", "")
    url_sitio = request.form.get("url", "").strip()
    nota = request.form.get("nota", "").strip()

    if not servicio or not usuario or not password:
        flash("Servicio, Usuario y Contraseña no pueden quedar vacíos.", "danger")
        return redirect(url_for("dashboard"))

    # Cada edición genera nonces completamente nuevos (jamás se reutiliza un nonce GCM)
    enc_servicio = encrypt_field(dek, servicio, build_field_aad(user_id, "servicio"))
    enc_usuario = encrypt_field(dek, usuario, build_field_aad(user_id, "usuario"))
    enc_password = encrypt_field(dek, password, build_field_aad(user_id, "password"))
    enc_url = encrypt_field(dek, url_sitio, build_field_aad(user_id, "url"))
    enc_nota = encrypt_field(dek, nota, build_field_aad(user_id, "nota"))

    servicio_bi = compute_blind_index(dek, servicio, domain="servicio")
    usuario_bi = compute_blind_index(dek, usuario, domain="usuario")

    db = get_db()
    cursor = db.execute(
        """
        UPDATE credenciales
        SET nonce_servicio = ?, servicio_cifrado = ?,
            nonce_usuario = ?, usuario_cifrado = ?,
            nonce_password = ?, password_cifrada = ?,
            nonce_url = ?, url_cifrada = ?,
            nonce_nota = ?, nota_cifrada = ?,
            servicio_blind_index = ?, usuario_blind_index = ?,
            actualizado_en = CURRENT_TIMESTAMP
        WHERE id = ? AND usuario_id = ?
        """,
        (
            enc_servicio.nonce,
            enc_servicio.ciphertext,
            enc_usuario.nonce,
            enc_usuario.ciphertext,
            enc_password.nonce,
            enc_password.ciphertext,
            enc_url.nonce,
            enc_url.ciphertext,
            enc_nota.nonce,
            enc_nota.ciphertext,
            servicio_bi,
            usuario_bi,
            cred_id,
            user_id,
        ),
    )
    db.commit()

    if cursor.rowcount == 0:
        flash("No se encontró la credencial solicitada.", "warning")
    else:
        flash(f"Credencial '{servicio}' actualizada y re-cifrada con nuevos nonces.", "success")
    return redirect(url_for("dashboard"))


@app.route("/credenciales/<int:cred_id>/eliminar", methods=["POST"])
@login_required
def eliminar_credencial(cred_id: int) -> Any:
    user_id = session["user_id"]
    db = get_db()
    db.execute(
        "DELETE FROM credenciales WHERE id = ? AND usuario_id = ?",
        (cred_id, user_id),
    )
    db.commit()
    flash("Credencial eliminada de la bóveda.", "info")
    return redirect(url_for("dashboard"))


@app.route("/api/generar-password")
@login_required
def api_generar_password() -> Any:
    try:
        length = int(request.args.get("length", "20"))
    except ValueError:
        length = 20
    return jsonify({"password": generate_strong_password(length)})


# ---------------------------------------------------------------------------
# Backup Seguro en Caliente (sqlite3.backup)
# ---------------------------------------------------------------------------
@app.route("/backup/descargar", methods=["POST"])
@login_required
def descargar_backup() -> Any:
    """
    Crea una copia consistente en caliente de `boveda_segura.db` usando la API
    nativa `sqlite3.Connection.backup()` y la descarga lista para guardar en
    Google Drive, OneDrive o un pendrive.
    """
    fd, tmp_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        src = get_db()
        dst = sqlite3.connect(tmp_path)
        try:
            src.backup(dst)
        finally:
            dst.close()

        with open(tmp_path, "rb") as f:
            data = f.read()
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"aegis_backup_{stamp}.db"
    return send_file(
        io.BytesIO(data),
        as_attachment=True,
        download_name=filename,
        mimetype="application/x-sqlite3",
    )


# ---------------------------------------------------------------------------
# Cambio de Contraseña (Re-wrapping O(1) de la misma DEK)
# ---------------------------------------------------------------------------
@app.route("/cambiar-password", methods=["GET", "POST"])
@login_required
def cambiar_password() -> Any:
    user_id = session["user_id"]

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(new_password) < 10:
            flash("La nueva contraseña maestra debe tener al menos 10 caracteres.", "danger")
            return render_template("cambiar_password.html")

        if new_password != confirm_password:
            flash("Las contraseñas nuevas no coinciden.", "danger")
            return render_template("cambiar_password.html")

        db = get_db()
        user = db.execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
        if user is None or not verify_login_password(user["hash_login"], current_password):
            flash("La contraseña actual es incorrecta.", "danger")
            return render_template("cambiar_password.html")

        old_bundle = WrappedKeyBundle(
            salt=user["salt_kek"],
            nonce=user["nonce_kek"],
            ciphertext=user["dek_cifrada"],
        )
        try:
            dek_verificada = unwrap_dek_for_password(old_bundle, current_password)
        except CryptoAuthError:
            flash("No se pudo verificar la DEK con la contraseña actual.", "danger")
            return render_template("cambiar_password.html")

        new_hash_login = hash_login_password(new_password)
        new_pwd_bundle = wrap_dek_for_password(dek_verificada, new_password)

        db.execute(
            """
            UPDATE usuarios
            SET hash_login = ?, salt_kek = ?, nonce_kek = ?, dek_cifrada = ?
            WHERE id = ?
            """,
            (
                new_hash_login,
                new_pwd_bundle.salt,
                new_pwd_bundle.nonce,
                new_pwd_bundle.ciphertext,
                user_id,
            ),
        )
        db.commit()

        flash(
            "Contraseña maestra actualizada. Se re-envolvió tu DEK con un nuevo salt y nonce sin tocar ninguna credencial.",
            "success",
        )
        return redirect(url_for("dashboard"))

    return render_template("cambiar_password.html")


# ---------------------------------------------------------------------------
# Recuperación con Recovery Key (olvido de contraseña maestra)
# ---------------------------------------------------------------------------
@app.route("/recuperar", methods=["GET", "POST"])
def recuperar() -> Any:
    if request.method == "POST":
        email = normalize_email(request.form.get("email", ""))
        recovery_key = request.form.get("recovery_key", "").strip()
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(new_password) < 10:
            flash("La nueva contraseña maestra debe tener al menos 10 caracteres.", "danger")
            return render_template("recuperar.html")

        if new_password != confirm_password:
            flash("Las contraseñas nuevas no coinciden.", "danger")
            return render_template("recuperar.html")

        db = get_db()
        lookup_salt = get_vault_lookup_salt(db)
        email_lookup_hash = compute_email_lookup_hash(email, lookup_salt)
        user = db.execute(
            "SELECT * FROM usuarios WHERE email_lookup_hash = ?",
            (email_lookup_hash,),
        ).fetchone()

        if user is None:
            flash("No se pudo recuperar la bóveda. Verificá identificador y Recovery Key.", "danger")
            return render_template("recuperar.html")

        rec_bundle = WrappedKeyBundle(
            salt=user["salt_rec"],
            nonce=user["nonce_rec"],
            ciphertext=user["dek_cifrada_rec"],
        )
        try:
            dek_recuperada = unwrap_dek_for_recovery(rec_bundle, recovery_key)
        except CryptoAuthError:
            flash("No se pudo recuperar la bóveda. Verificá identificador y Recovery Key.", "danger")
            return render_template("recuperar.html")

        new_hash_login = hash_login_password(new_password)
        new_pwd_bundle = wrap_dek_for_password(dek_recuperada, new_password)

        db.execute(
            """
            UPDATE usuarios
            SET hash_login = ?, salt_kek = ?, nonce_kek = ?, dek_cifrada = ?
            WHERE id = ?
            """,
            (
                new_hash_login,
                new_pwd_bundle.salt,
                new_pwd_bundle.nonce,
                new_pwd_bundle.ciphertext,
                user["id"],
            ),
        )
        db.commit()

        flash(
            "Bóveda recuperada con éxito. Iniciá sesión con tu nueva contraseña maestra.",
            "success",
        )
        return redirect(url_for("login"))

    return render_template("recuperar.html")


# ---------------------------------------------------------------------------
# Inspector de Base de Datos Cruda (protegido tras login)
# ---------------------------------------------------------------------------
@app.route("/inspector")
@login_required
def inspector() -> Any:
    user_id = session["user_id"]
    db = get_db()
    lookup_salt = get_vault_lookup_salt(db)

    raw_users_rows = db.execute(
        "SELECT * FROM usuarios WHERE id = ?", (user_id,)
    ).fetchall()
    raw_cred_rows = db.execute(
        "SELECT * FROM credenciales WHERE usuario_id = ? ORDER BY id DESC",
        (user_id,),
    ).fetchall()

    raw_users = []
    for u in raw_users_rows:
        email_ct, email_tag = split_gcm_ciphertext_and_tag(u["email_cifrado"])
        dek_ct, dek_tag = split_gcm_ciphertext_and_tag(u["dek_cifrada"])
        rec_ct, rec_tag = split_gcm_ciphertext_and_tag(u["dek_cifrada_rec"])
        raw_users.append(
            {
                "id": u["id"],
                "email_lookup_hash": u["email_lookup_hash"],
                "nonce_email_b64": to_b64(u["nonce_email"]),
                "email_ct_b64": to_b64(email_ct),
                "email_tag_b64": to_b64(email_tag),
                "hash_login": u["hash_login"],
                "salt_kek_b64": to_b64(u["salt_kek"]),
                "nonce_kek_b64": to_b64(u["nonce_kek"]),
                "dek_ct_b64": to_b64(dek_ct),
                "dek_tag_b64": to_b64(dek_tag),
                "salt_rec_b64": to_b64(u["salt_rec"]),
                "nonce_rec_b64": to_b64(u["nonce_rec"]),
                "rec_ct_b64": to_b64(rec_ct),
                "rec_tag_b64": to_b64(rec_tag),
                "creado_en": u["creado_en"],
            }
        )

    raw_creds = []
    for r in raw_cred_rows:
        s_ct, s_tag = split_gcm_ciphertext_and_tag(r["servicio_cifrado"])
        u_ct, u_tag = split_gcm_ciphertext_and_tag(r["usuario_cifrado"])
        p_ct, p_tag = split_gcm_ciphertext_and_tag(r["password_cifrada"])
        n_ct, n_tag = split_gcm_ciphertext_and_tag(r["nota_cifrada"])
        raw_creds.append(
            {
                "id": r["id"],
                "nonce_servicio_b64": to_b64(r["nonce_servicio"]),
                "servicio_ct_b64": to_b64(s_ct),
                "servicio_tag_b64": to_b64(s_tag),
                "nonce_usuario_b64": to_b64(r["nonce_usuario"]),
                "usuario_ct_b64": to_b64(u_ct),
                "usuario_tag_b64": to_b64(u_tag),
                "nonce_password_b64": to_b64(r["nonce_password"]),
                "password_ct_b64": to_b64(p_ct),
                "password_tag_b64": to_b64(p_tag),
                "nonce_nota_b64": to_b64(r["nonce_nota"]),
                "nota_ct_b64": to_b64(n_ct),
                "nota_tag_b64": to_b64(n_tag),
                "servicio_blind_index": r["servicio_blind_index"],
                "usuario_blind_index": r["usuario_blind_index"],
                "actualizado_en": r["actualizado_en"],
            }
        )

    return render_template(
        "inspector.html",
        raw_users=raw_users,
        raw_creds=raw_creds,
        lookup_salt_b64=to_b64(lookup_salt),
        db_path=app.config["DATABASE"],
        active_deks_count=count_active_deks_in_ram(),
    )


init_db()

if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="127.0.0.1", port=5000, debug=debug_mode, use_reloader=False)
