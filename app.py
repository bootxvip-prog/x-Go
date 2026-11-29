from __future__ import annotations

import hmac
import io
import os
import re
import secrets
import sqlite3
import uuid
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
    url_for,
)
from flask_login import LoginManager, current_user, login_required, login_user, logout_user
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_socketio import SocketIO, join_room
from PIL import Image, ImageOps, UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash

from models import (
    User,
    close_db,
    create_conversation,
    create_notification,
    create_user,
    get_conversation,
    get_db,
    get_user,
    get_user_by_username,
    get_user_settings,
    init_db,
    list_friends,
    list_pending_requests,
    record_message,
    register_close_db,
    set_friend_request,
    user_is_blocked,
    user_is_friend,
)

login_manager = LoginManager()
socketio = SocketIO()
limiter = Limiter(key_func=get_remote_address, default_limits=[])
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,24}$")
MAX_MESSAGE_LENGTH = 5000
PASSWORD_HASH_METHOD = "pbkdf2:sha256:600000"
MAX_UPLOAD_SIZE = 100 * 1024 * 1024
ALLOWED_MEDIA_TYPES = {
    ".jpg": ("image/jpeg", "JPEG"),
    ".jpeg": ("image/jpeg", "JPEG"),
    ".png": ("image/png", "PNG"),
    ".webp": ("image/webp", "WEBP"),
    ".gif": ("image/gif", "GIF"),
    ".mp4": ("video/mp4", "MP4"),
    ".webm": ("video/webm", "WEBM"),
    ".mov": ("video/quicktime", "MOV"),
    ".mp3": ("audio/mpeg", "MP3"),
    ".wav": ("audio/wav", "WAV"),
    ".ogg": ("audio/ogg", "OGG"),
    ".weba": ("audio/webm", "WEBM"),
    ".m4a": ("audio/mp4", "M4A"),
    ".pdf": ("application/pdf", "PDF"),
    ".doc": ("application/msword", "DOC"),
    ".docx": (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "DOCX",
    ),
    ".xls": ("application/vnd.ms-excel", "XLS"),
    ".xlsx": (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "XLSX",
    ),
    ".zip": ("application/zip", "ZIP"),
    ".txt": ("text/plain", "TXT"),
}


def close_socket_db(handler: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(handler)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        try:
            return handler(*args, **kwargs)
        finally:
            close_db()

    return wrapped


def save_avatar(upload: Any, user_id: int, upload_dir: Path) -> str:
    if not upload.filename:
        raise ValueError("اختر صورة أولاً.")
    content = upload.stream.read(5 * 1024 * 1024 + 1)
    if len(content) > 5 * 1024 * 1024:
        raise ValueError("يجب ألا يتجاوز حجم صورة الملف الشخصي 5 ميجابايت.")
    try:
        with Image.open(io.BytesIO(content)) as source:
            if source.format not in {"JPEG", "PNG", "WEBP"}:
                raise ValueError("الصيغ المدعومة للصور هي JPEG وPNG وWebP.")
            if source.width > 12000 or source.height > 12000 or source.width * source.height > 25_000_000:
                raise ValueError("أبعاد الصورة كبيرة جداً.")
            image = ImageOps.exif_transpose(source)
            image.thumbnail((512, 512))
            if image.mode not in {"RGB", "RGBA"}:
                image = image.convert("RGB")
            elif image.mode == "RGBA":
                image = image.convert("RGB")
            output = io.BytesIO()
            image.save(output, format="WEBP", quality=86, method=6)
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ValueError("تعذر قراءة الصورة المختارة.") from exc

    upload_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{user_id}-{uuid.uuid4().hex}.webp"
    (upload_dir / filename).write_bytes(output.getvalue())
    return filename


def disconnect_user_sockets(db: sqlite3.Connection, user_id: int) -> None:
    connections = db.execute(
        "SELECT sid FROM socket_connections WHERE user_id = ?", (user_id,)
    ).fetchall()
    for connection in connections:
        socketio.server.disconnect(connection["sid"], namespace="/")
    db.execute("DELETE FROM socket_connections WHERE user_id = ?", (user_id,))


def save_media(upload: Any, user_id: int, media_dir: Path) -> dict[str, Any]:
    original_name = Path((upload.filename or "").replace("\\", "/")).name
    original_name = "".join(
        char for char in original_name if char.isprintable() and char not in "/\\"
    )[:180]
    suffix = Path(original_name).suffix.lower()
    media_type = ALLOWED_MEDIA_TYPES.get(suffix)
    if not original_name or not media_type:
        raise ValueError("نوع الملف غير مدعوم.")
    stream = upload.stream
    stream.seek(0, os.SEEK_END)
    byte_size = stream.tell()
    stream.seek(0)
    if byte_size <= 0 or byte_size > MAX_UPLOAD_SIZE:
        raise ValueError("يجب أن يكون حجم الملف أقل من 100 ميجابايت وأكبر من صفر.")
    header = stream.read(16)
    stream.seek(0)
    mime_type, signature = media_type
    if signature in {"JPEG", "PNG", "WEBP", "GIF"}:
        try:
            with Image.open(stream) as image:
                if image.format != signature:
                    raise ValueError("محتوى الصورة لا يطابق امتداد الملف.")
                if image.width * image.height > 50_000_000:
                    raise ValueError("أبعاد الصورة كبيرة جداً.")
                image.verify()
        except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
            raise ValueError("تعذر التحقق من ملف الصورة.") from exc
    elif signature == "PDF" and not header.startswith(b"%PDF-"):
        raise ValueError("ملف PDF غير صالح.")
    elif signature in {"ZIP", "DOCX", "XLSX"} and not header.startswith(b"PK"):
        raise ValueError("ملف ZIP أو Office غير صالح.")
    elif signature in {"DOC", "XLS"} and not header.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        raise ValueError("ملف Office غير صالح.")
    elif signature in {"MP4", "MOV", "M4A"} and header[4:8] != b"ftyp":
        raise ValueError("ملف الفيديو أو الصوت غير صالح.")
    elif signature == "WEBM" and not header.startswith(b"\x1a\x45\xdf\xa3"):
        raise ValueError("ملف WebM غير صالح.")
    elif signature == "WAV" and (
        not header.startswith(b"RIFF") or header[8:12] != b"WAVE"
    ):
        raise ValueError("ملف WAV غير صالح.")
    elif signature == "OGG" and not header.startswith(b"OggS"):
        raise ValueError("ملف OGG غير صالح.")
    elif signature == "MP3" and not (
        header.startswith(b"ID3") or (len(header) > 1 and header[0] == 0xFF)
    ):
        raise ValueError("ملف MP3 غير صالح.")
    elif signature == "TXT":
        sample = stream.read(4096)
        stream.seek(0)
        if b"\x00" in sample:
            raise ValueError("ملف النص غير صالح.")
    media_dir.mkdir(parents=True, exist_ok=True)
    stored_name = f"{uuid.uuid4().hex}{suffix}"
    upload.save(media_dir / stored_name)
    return {
        "original_name": original_name,
        "stored_name": stored_name,
        "mime_type": mime_type,
        "byte_size": byte_size,
        "owner_id": user_id,
    }


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.environ.get(
            "DATABASE_PATH", str(Path(app.instance_path) / "xgo.sqlite3")
        ),
        SEND_FILE_MAX_AGE_DEFAULT=60 * 60,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
        PERMANENT_SESSION_LIFETIME=60 * 60,
        MAX_CONTENT_LENGTH=101 * 1024 * 1024,
        FORCE_HTTPS=os.environ.get("FLASK_ENV") == "production",
        RATELIMIT_STORAGE_URI=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
    )
    if test_config:
        app.config.update(test_config)
    if os.environ.get("FLASK_ENV") == "production" and not os.environ.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY must be configured in production.")

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    upload_dir = Path(app.config["DATABASE"]).parent / "uploads"
    media_dir = upload_dir / "media"
    init_db(app)
    limiter.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "login"
    login_manager.login_message = "سجّل الدخول للمتابعة."
    login_manager.login_message_category = "info"
    socketio.init_app(
        app,
        async_mode="threading",
        cors_allowed_origins="*",
        ping_timeout=20,
        ping_interval=5,
    )

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        try:
            return get_user(int(user_id))
        except ValueError:
            return None

    def socket_session_is_valid() -> bool:
        if not current_user.is_authenticated:
            return False
        fresh_user = get_user(int(current_user.id))
        return bool(
            fresh_user
            and session.get("auth_version") == fresh_user.session_version
        )

    def accessible_conversation(
        db: sqlite3.Connection, conversation_id: int, user_id: int
    ) -> tuple[sqlite3.Row, int] | None:
        conversation = get_conversation(db, conversation_id)
        if not conversation or user_id not in (
            conversation["user_low"],
            conversation["user_high"],
        ):
            return None
        peer_id = (
            conversation["user_high"]
            if conversation["user_low"] == user_id
            else conversation["user_low"]
        )
        if user_is_blocked(db, user_id, peer_id) or user_is_blocked(
            db, peer_id, user_id
        ):
            return None
        if not user_is_friend(db, user_id, peer_id) and get_user_settings(
            peer_id
        )["message_policy"] != "everyone":
            return None
        return conversation, peer_id

    @app.context_processor
    def inject_csrf_token() -> dict[str, Any]:
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        preferences = (
            get_user_settings(current_user.id)
            if current_user.is_authenticated
            else {"theme": "light", "font_size": 16, "wallpaper": "default"}
        )
        unread_notifications = 0
        if current_user.is_authenticated:
            unread_notifications = get_db().execute(
                "SELECT COUNT(*) FROM notifications WHERE user_id = ? AND read_at IS NULL",
                (current_user.id,),
            ).fetchone()[0]
        return {
            "csrf_token": session["csrf_token"],
            "preferences": preferences,
            "unread_notifications": unread_notifications,
        }

    @app.before_request
    def protect_forms() -> None:
        if current_user.is_authenticated and session.get(
            "auth_version"
        ) != current_user.session_version:
            logout_user()
            session.clear()
            flash("تم إنهاء جلستك لأنها لم تعد صالحة. سجّل الدخول مجدداً.", "info")
            return redirect(url_for("login"))
        if app.config["FORCE_HTTPS"] and not request.is_secure:
            return redirect(request.url.replace("http://", "https://", 1), code=308)
        if request.method == "POST":
            data = request.get_json(silent=True) if request.is_json else None
            json_csrf_token = data.get("csrf_token", "") if isinstance(data, dict) else ""
            submitted = request.form.get("csrf_token", json_csrf_token)
            expected = session.get("csrf_token", "")
            if not submitted or not expected or not hmac.compare_digest(
                submitted, expected
            ):
                if request.path == "/register":
                    app.logger.warning(
                        "registration attempt rejected username=%s ip=%s reason=invalid_csrf",
                        request.form.get("username", "").strip(),
                        request.remote_addr or "unknown",
                    )
                abort(400, description="رمز حماية النموذج غير صالح.")

    @app.after_request
    def set_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(self), microphone=(self), geolocation=(self)")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' https://cdn.socket.io; "
            "style-src 'self' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: blob:; media-src 'self' blob:; "
            "connect-src 'self' ws: wss:; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        )
        if request.endpoint == "static":
            response.headers["Cache-Control"] = "public, max-age=3600"
        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    @app.get("/")
    def index():
        return redirect(url_for("chat")) if current_user.is_authenticated else redirect(
            url_for("login")
        )

    @app.route("/register", methods=["GET", "POST"])
    @limiter.limit("50 per minute", methods=["POST"])
    def register():
        if current_user.is_authenticated:
            return redirect(url_for("chat"))
        auth_errors: dict[str, str] = {}
        form_values = {"username": "", "display_name": ""}
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            display_name = request.form.get("display_name", "").strip()
            password = request.form.get("password", "")
            form_values = {"username": username, "display_name": display_name}
            if not USERNAME_PATTERN.fullmatch(username):
                auth_errors["username"] = (
                    "اسم المستخدم يجب أن يتكون من 3 إلى 24 حرفاً أو رقماً أو _."
                )
            if not display_name or len(display_name) > 50:
                auth_errors["display_name"] = (
                    "أدخل اسم عرض لا يتجاوز 50 حرفاً."
                    if display_name
                    else "أدخل اسم العرض."
                )
            if (
                len(password) < 12
                or not any(char.islower() for char in password)
                or not any(char.isupper() for char in password)
                or not any(char.isdigit() for char in password)
                or not any(not char.isalnum() for char in password)
            ):
                auth_errors["password"] = (
                    "password must be 12+ chars with uppercase, lowercase, number, symbol"
                )
            if not auth_errors and get_user_by_username(username):
                auth_errors["username"] = "اسم المستخدم مستخدم بالفعل."
            if not auth_errors:
                try:
                    user = create_user(username, display_name, password)
                except sqlite3.IntegrityError:
                    auth_errors["username"] = "اسم المستخدم مستخدم بالفعل."
                else:
                    app.logger.info(
                        "registration attempt username=%s ip=%s reason=none",
                        username,
                        request.remote_addr or "unknown",
                    )
                    session.clear()
                    login_user(user)
                    session["csrf_token"] = secrets.token_urlsafe(32)
                    session["auth_version"] = user.session_version
                    session.permanent = True
                    return redirect(url_for("chat"))
            reason = ",".join(auth_errors)
            app.logger.warning(
                "registration attempt rejected username=%s ip=%s reason=%s",
                username,
                request.remote_addr or "unknown",
                reason,
            )
        return render_template(
            "register.html",
            auth_errors=auth_errors,
            form_values=form_values,
        )

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit("50 per minute", methods=["POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("chat"))
        auth_errors: dict[str, str] = {}
        username_value = ""
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            username_value = username
            user = get_user_by_username(username)
            if user and check_password_hash(user.password_hash, password):
                session.clear()
                login_user(user, remember=False, fresh=True)
                session["csrf_token"] = secrets.token_urlsafe(32)
                session["auth_version"] = user.session_version
                session.permanent = True
                return redirect(url_for("chat"))
            auth_errors["password"] = "اسم المستخدم أو كلمة المرور غير صحيحة."
        return render_template(
            "login.html",
            auth_errors=auth_errors,
            username_value=username_value,
        )

    @app.post("/logout")
    @login_required
    def logout():
        logout_user()
        session.clear()
        return redirect(url_for("login"))

    @app.get("/settings")
    @app.post("/settings")
    @login_required
    def settings():
        db = get_db()
        preferences = get_user_settings(current_user.id)
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            display_name = request.form.get("display_name", "").strip()
            about = request.form.get("about", "").strip()
            status_text = request.form.get("status_text", "").strip()
            font_size_value = request.form.get("font_size", "16")
            settings_values = {
                "profile_visibility": request.form.get("profile_visibility"),
                "last_seen_visibility": request.form.get("last_seen_visibility"),
                "status_audience": request.form.get("status_audience"),
                "message_policy": request.form.get("message_policy"),
                "wallpaper": request.form.get("wallpaper"),
                "theme": request.form.get("theme"),
                "auto_download": request.form.get("auto_download"),
            }
            allowed = {
                "profile_visibility": {"everyone", "friends", "nobody"},
                "last_seen_visibility": {"everyone", "friends", "nobody"},
                "status_audience": {"everyone", "friends", "nobody"},
                "message_policy": {"everyone", "friends"},
                "wallpaper": {"default", "plain", "nature", "dark"},
                "theme": {"light", "dark", "system"},
                "auto_download": {"always", "wifi", "never"},
            }
            if (
                not USERNAME_PATTERN.fullmatch(username)
                or not display_name
                or len(display_name) > 50
                or len(about) > 280
                or len(status_text) > 80
            ):
                flash("تحقق من اسم المستخدم والاسم والنبذة والحالة.", "error")
            elif any(settings_values[key] not in choices for key, choices in allowed.items()):
                flash("إحدى قيم الإعدادات غير صالحة.", "error")
            else:
                try:
                    font_size = int(font_size_value)
                except ValueError:
                    font_size = 0
                if not 13 <= font_size <= 22:
                    flash("حجم الخط يجب أن يكون بين 13 و22.", "error")
                elif (
                    db.execute(
                        "SELECT 1 FROM users WHERE username = ? COLLATE NOCASE AND id != ?",
                        (username, current_user.id),
                    ).fetchone()
                    is not None
                ):
                    flash("اسم المستخدم مستخدم بالفعل.", "error")
                else:
                    avatar = request.files.get("avatar")
                    avatar_path = None
                    if avatar and avatar.filename:
                        try:
                            avatar_path = save_avatar(avatar, current_user.id, upload_dir)
                        except ValueError as exc:
                            flash(str(exc), "error")
                            return redirect(url_for("settings"))
                    db.execute(
                        """UPDATE users SET username = ?, display_name = ?,
                                  about = ?, status_text = ?,
                                  avatar_path = COALESCE(?, avatar_path)
                           WHERE id = ?""",
                        (
                            username,
                            display_name,
                            about,
                            status_text,
                            avatar_path,
                            current_user.id,
                        ),
                    )
                    db.execute(
                        """UPDATE user_settings SET
                               profile_visibility = ?, last_seen_visibility = ?,
                               status_audience = ?, message_policy = ?,
                               notifications_enabled = ?, notification_sound = ?,
                               notification_vibration = ?, desktop_notifications = ?,
                               notification_preview = ?, wallpaper = ?, font_size = ?,
                               theme = ?, auto_download = ?,
                               updated_at = CURRENT_TIMESTAMP
                           WHERE user_id = ?""",
                        (
                            settings_values["profile_visibility"],
                            settings_values["last_seen_visibility"],
                            settings_values["status_audience"],
                            settings_values["message_policy"],
                            int(request.form.get("notifications_enabled") == "on"),
                            int(request.form.get("notification_sound") == "on"),
                            int(request.form.get("notification_vibration") == "on"),
                            int(request.form.get("desktop_notifications") == "on"),
                            int(request.form.get("notification_preview") == "on"),
                            settings_values["wallpaper"],
                            font_size,
                            settings_values["theme"],
                            settings_values["auto_download"],
                            current_user.id,
                        ),
                    )
                    db.commit()
                    if avatar_path and current_user.avatar_path:
                        previous = Path(current_user.avatar_path)
                        if (
                            previous.name == current_user.avatar_path
                            and previous.name.startswith(f"{current_user.id}-")
                        ):
                            (upload_dir / previous.name).unlink(missing_ok=True)
                    flash("تم حفظ إعداداتك.", "success")
                    return redirect(url_for("settings"))
        return render_template(
            "settings.html",
            user=current_user,
            preferences=preferences,
            blocked_users=db.execute(
                """SELECT u.id, u.username, u.display_name FROM blocks b
                   JOIN users u ON u.id = b.blocked_id
                   WHERE b.blocker_id = ? ORDER BY u.username""",
                (current_user.id,),
            ).fetchall(),
        )

    @app.post("/settings/password")
    @login_required
    def change_password():
        old_password = request.form.get("old_password", "")
        new_password = request.form.get("new_password", "")
        confirmation = request.form.get("confirm_password", "")
        if not check_password_hash(current_user.password_hash, old_password):
            flash("كلمة المرور الحالية غير صحيحة.", "error")
        elif (
            len(new_password) < 12
            or not any(char.islower() for char in new_password)
            or not any(char.isupper() for char in new_password)
            or not any(char.isdigit() for char in new_password)
            or not any(not char.isalnum() for char in new_password)
        ):
            flash("كلمة المرور الجديدة يجب أن تحقق متطلبات القوة.", "error")
        elif new_password != confirmation:
            flash("تأكيد كلمة المرور غير مطابق.", "error")
        else:
            db = get_db()
            db.execute(
                """UPDATE users SET password_hash = ?,
                           session_version = session_version + 1
                   WHERE id = ?""",
                (generate_password_hash(new_password, method=PASSWORD_HASH_METHOD), current_user.id),
            )
            db.commit()
            disconnect_user_sockets(db, current_user.id)
            db.commit()
            user = get_user(current_user.id)
            session.clear()
            login_user(user, fresh=True)
            session["csrf_token"] = secrets.token_urlsafe(32)
            session["auth_version"] = user.session_version
            session.permanent = True
            flash("تم تغيير كلمة المرور وإنهاء الجلسات الأخرى.", "success")
        return redirect(url_for("settings"))

    @app.post("/settings/logout-all")
    @login_required
    def logout_all_devices():
        db = get_db()
        db.execute(
            "UPDATE users SET session_version = session_version + 1 WHERE id = ?",
            (current_user.id,),
        )
        db.commit()
        disconnect_user_sockets(db, current_user.id)
        db.commit()
        logout_user()
        session.clear()
        flash("تم إنهاء جميع الجلسات. سجّل الدخول مجدداً.", "success")
        return redirect(url_for("login"))

    @app.post("/settings/delete-account")
    @login_required
    def delete_account():
        password = request.form.get("password", "")
        confirmation = request.form.get("confirmation", "")
        if not check_password_hash(current_user.password_hash, password):
            flash("كلمة المرور غير صحيحة؛ لم يُحذف الحساب.", "error")
            return redirect(url_for("settings"))
        if confirmation != "DELETE":
            flash("اكتب DELETE حرفياً لتأكيد حذف الحساب.", "error")
            return redirect(url_for("settings"))
        user_id = current_user.id
        avatar_path = current_user.avatar_path
        db = get_db()
        disconnect_user_sockets(db, user_id)
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        db.commit()
        logout_user()
        session.clear()
        if avatar_path and Path(avatar_path).name == avatar_path:
            (upload_dir / avatar_path).unlink(missing_ok=True)
        flash("تم حذف الحساب وبياناته.", "success")
        return redirect(url_for("register"))

    @app.get("/avatar/<int:user_id>")
    @login_required
    def avatar(user_id: int):
        user = get_user(user_id)
        if not user or not user.avatar_path:
            abort(404)
        preferences = get_user_settings(user_id)
        if user.id != current_user.id and (
            preferences["profile_visibility"] == "nobody"
            or (
                preferences["profile_visibility"] == "friends"
                and not user_is_friend(get_db(), current_user.id, user.id)
            )
            or user_is_blocked(get_db(), current_user.id, user.id)
            or user_is_blocked(get_db(), user.id, current_user.id)
        ):
            abort(404)
        if Path(user.avatar_path).name != user.avatar_path:
            abort(404)
        return send_from_directory(
            upload_dir, user.avatar_path, mimetype="image/webp", max_age=3600
        )

    @app.get("/notifications")
    @login_required
    def notifications():
        db = get_db()
        db.execute(
            """UPDATE notifications SET read_at = CURRENT_TIMESTAMP
               WHERE user_id = ? AND read_at IS NULL""",
            (current_user.id,),
        )
        db.commit()
        entries = db.execute(
            """SELECT n.id, n.kind, n.message, n.created_at, n.read_at,
                      u.username AS actor_username
               FROM notifications n LEFT JOIN users u ON u.id = n.actor_id
               WHERE n.user_id = ? ORDER BY n.id DESC LIMIT 100""",
            (current_user.id,),
        ).fetchall()
        return render_template("notifications.html", entries=entries)

    @app.get("/calls")
    @login_required
    def call_history():
        history = get_db().execute(
            """SELECT c.id, c.conversation_id, c.kind, c.status, c.started_at, c.duration_seconds,
                      c.caller_id, other.username, other.display_name
               FROM calls c
               JOIN users other ON other.id = CASE
                   WHEN c.caller_id = ? THEN c.recipient_id ELSE c.caller_id END
               WHERE c.caller_id = ? OR c.recipient_id = ?
               ORDER BY c.started_at DESC LIMIT 100""",
            (current_user.id, current_user.id, current_user.id),
        ).fetchall()
        return render_template("calls.html", history=history)

    @app.get("/groups")
    @app.post("/groups")
    @login_required
    def groups():
        db = get_db()
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            description = request.form.get("description", "").strip()
            raw_member_ids = request.form.getlist("members")
            try:
                member_ids = sorted({int(value) for value in raw_member_ids})
            except ValueError:
                abort(400)
            if not 2 <= len(name) <= 60 or len(description) > 500 or not member_ids:
                flash("اسم المجموعة 2-60 حرفاً، والوصف حتى 500 حرف، وأضف صديقاً واحداً على الأقل.", "error")
            elif len(member_ids) > 99:
                flash("الحد الأقصى عند إنشاء المجموعة هو 99 عضواً إضافياً.", "error")
            elif any(
                member_id == current_user.id
                or not get_user(member_id)
                or not user_is_friend(db, current_user.id, member_id)
                or user_is_blocked(db, current_user.id, member_id)
                or user_is_blocked(db, member_id, current_user.id)
                for member_id in member_ids
            ):
                flash("يمكن إضافة أصدقائك فقط إلى المجموعة.", "error")
            else:
                cursor = db.execute(
                    """INSERT INTO chat_groups (name, description, owner_id, invite_token)
                       VALUES (?, ?, ?, ?)""",
                    (name, description, current_user.id, secrets.token_urlsafe(24)),
                )
                group_id = int(cursor.lastrowid)
                db.execute(
                    "INSERT INTO group_members (group_id, user_id, role) VALUES (?, ?, 'owner')",
                    (group_id, current_user.id),
                )
                for member_id in member_ids:
                    db.execute(
                        """INSERT INTO group_members (group_id, user_id, role)
                           VALUES (?, ?, 'member')""",
                        (group_id, member_id),
                    )
                    create_notification(
                        db,
                        member_id,
                        current_user.id,
                        "group_invite",
                        f"أضافك {current_user.display_name} إلى مجموعة {name}.",
                    )
                    socketio.emit(
                        "notification:new",
                        {
                            "kind": "group_invite",
                            "message": f"أضافك {current_user.display_name} إلى مجموعة {name}.",
                        },
                        room=f"user:{member_id}",
                    )
                db.commit()
                flash("تم إنشاء المجموعة.", "success")
                return redirect(url_for("group_chat", group_id=group_id))
        groups_list = db.execute(
            """SELECT g.id, g.name, g.description, g.invite_token, m.role,
                      latest.body AS last_message, latest.created_at AS last_message_at
               FROM group_members m JOIN chat_groups g ON g.id = m.group_id
               LEFT JOIN group_messages latest ON latest.id = (
                   SELECT gm.id FROM group_messages gm
                   WHERE gm.group_id = g.id AND gm.deleted_at IS NULL
                   ORDER BY gm.id DESC LIMIT 1
               )
               WHERE m.user_id = ? ORDER BY COALESCE(latest.id, 0) DESC, g.name COLLATE NOCASE""",
            (current_user.id,),
        ).fetchall()
        return render_template(
            "groups.html", groups_list=groups_list, friends=list_friends(current_user.id)
        )

    @app.get("/groups/<int:group_id>")
    @login_required
    def group_chat(group_id: int):
        db = get_db()
        group = db.execute(
            """SELECT g.*, m.role, m.is_muted
               FROM chat_groups g JOIN group_members m ON m.group_id = g.id
               WHERE g.id = ? AND m.user_id = ?""",
            (group_id, current_user.id),
        ).fetchone()
        if not group:
            abort(404)
        members = db.execute(
            """SELECT u.id, u.username, u.display_name, m.role, m.is_muted
               FROM group_members m JOIN users u ON u.id = m.user_id
               WHERE m.group_id = ? ORDER BY
                   CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END,
                   u.display_name COLLATE NOCASE""",
            (group_id,),
        ).fetchall()
        messages = db.execute(
            """SELECT gm.id, gm.sender_id, gm.body, gm.reply_to_id, gm.is_pinned,
                      gm.created_at, u.display_name, u.username,
                      reply.body AS reply_body, reply_sender.display_name AS reply_name
               FROM group_messages gm JOIN users u ON u.id = gm.sender_id
               LEFT JOIN group_messages reply ON reply.id = gm.reply_to_id
               LEFT JOIN users reply_sender ON reply_sender.id = reply.sender_id
               WHERE gm.group_id = ? AND gm.deleted_at IS NULL
               ORDER BY gm.id DESC LIMIT 100""",
            (group_id,),
        ).fetchall()
        return render_template(
            "group_chat.html",
            group=group,
            members=members,
            messages=list(reversed(messages)),
            friends=list_friends(current_user.id),
            invite_path=url_for("group_invite", token=group["invite_token"]),
        )

    @app.post("/groups/<int:group_id>/members")
    @login_required
    def group_members(group_id: int):
        db = get_db()
        actor = db.execute(
            "SELECT role FROM group_members WHERE group_id = ? AND user_id = ?",
            (group_id, current_user.id),
        ).fetchone()
        group = db.execute(
            "SELECT owner_id, name FROM chat_groups WHERE id = ?", (group_id,)
        ).fetchone()
        if not group or not actor or actor["role"] not in {"owner", "admin"}:
            abort(403)
        action = request.form.get("action")
        try:
            target_id = int(request.form.get("user_id", ""))
        except ValueError:
            abort(400)
        target = db.execute(
            "SELECT role FROM group_members WHERE group_id = ? AND user_id = ?",
            (group_id, target_id),
        ).fetchone()
        if action == "add":
            if (
                target
                or not get_user(target_id)
                or not user_is_friend(db, current_user.id, target_id)
                or user_is_blocked(db, current_user.id, target_id)
                or user_is_blocked(db, target_id, current_user.id)
            ):
                abort(400)
            db.execute(
                "INSERT INTO group_members (group_id, user_id, role) VALUES (?, ?, 'member')",
                (group_id, target_id),
            )
            create_notification(
                db,
                target_id,
                current_user.id,
                "group_invite",
                f"أضافك {current_user.display_name} إلى مجموعة {group['name']}.",
            )
            socketio.emit(
                "notification:new",
                {"kind": "group_invite", "message": f"أضافك إلى مجموعة {group['name']}."},
                room=f"user:{target_id}",
            )
        elif action in {"remove", "mute", "unmute", "promote", "demote"}:
            if not target or target_id == group["owner_id"]:
                abort(400)
            if actor["role"] != "owner" and target["role"] != "member":
                abort(403)
            if action == "remove":
                db.execute(
                    "DELETE FROM group_members WHERE group_id = ? AND user_id = ?",
                    (group_id, target_id),
                )
            elif action in {"mute", "unmute"}:
                db.execute(
                    "UPDATE group_members SET is_muted = ? WHERE group_id = ? AND user_id = ?",
                    (int(action == "mute"), group_id, target_id),
                )
            elif actor["role"] != "owner":
                abort(403)
            elif action == "promote":
                db.execute(
                    """UPDATE group_members SET role = 'admin'
                       WHERE group_id = ? AND user_id = ? AND role = 'member'""",
                    (group_id, target_id),
                )
            else:
                db.execute(
                    """UPDATE group_members SET role = 'member'
                       WHERE group_id = ? AND user_id = ? AND role = 'admin'""",
                    (group_id, target_id),
                )
        else:
            abort(400)
        db.commit()
        return redirect(url_for("group_chat", group_id=group_id))

    @app.post("/groups/<int:group_id>/settings")
    @login_required
    def edit_group(group_id: int):
        db = get_db()
        membership = db.execute(
            "SELECT role FROM group_members WHERE group_id = ? AND user_id = ?",
            (group_id, current_user.id),
        ).fetchone()
        if not membership or membership["role"] not in {"owner", "admin"}:
            abort(403)
        name = request.form.get("name", "").strip()
        description = request.form.get("description", "").strip()
        if not 2 <= len(name) <= 60 or len(description) > 500:
            abort(400)
        db.execute(
            "UPDATE chat_groups SET name = ?, description = ? WHERE id = ?",
            (name, description, group_id),
        )
        db.commit()
        return redirect(url_for("group_chat", group_id=group_id))

    @app.post("/groups/<int:group_id>/leave")
    @login_required
    def leave_group(group_id: int):
        db = get_db()
        membership = db.execute(
            "SELECT role FROM group_members WHERE group_id = ? AND user_id = ?",
            (group_id, current_user.id),
        ).fetchone()
        if not membership:
            abort(404)
        if membership["role"] == "owner":
            flash("مالك المجموعة لا يمكنه المغادرة قبل حذف المجموعة.", "error")
            return redirect(url_for("group_chat", group_id=group_id))
        db.execute(
            "DELETE FROM group_members WHERE group_id = ? AND user_id = ?",
            (group_id, current_user.id),
        )
        db.commit()
        return redirect(url_for("groups"))

    @app.post("/groups/<int:group_id>/delete")
    @login_required
    def delete_group(group_id: int):
        db = get_db()
        cursor = db.execute(
            "DELETE FROM chat_groups WHERE id = ? AND owner_id = ?",
            (group_id, current_user.id),
        )
        db.commit()
        if not cursor.rowcount:
            abort(403)
        return redirect(url_for("groups"))

    @app.route("/invite/<token>", methods=["GET", "POST"])
    @login_required
    def group_invite(token: str):
        db = get_db()
        group = db.execute(
            "SELECT id, name, description FROM chat_groups WHERE invite_token = ?",
            (token,),
        ).fetchone()
        if not group:
            abort(404)
        if request.method == "POST":
            db.execute(
                """INSERT OR IGNORE INTO group_members (group_id, user_id, role)
                   VALUES (?, ?, 'member')""",
                (group["id"], current_user.id),
            )
            db.commit()
            return redirect(url_for("group_chat", group_id=group["id"]))
        is_member = db.execute(
            "SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?",
            (group["id"], current_user.id),
        ).fetchone()
        return render_template("group_invite.html", group=group, is_member=bool(is_member))

    @app.post("/groups/<int:group_id>/messages/<int:message_id>/moderate")
    @login_required
    def moderate_group_message(group_id: int, message_id: int):
        db = get_db()
        membership = db.execute(
            "SELECT role FROM group_members WHERE group_id = ? AND user_id = ?",
            (group_id, current_user.id),
        ).fetchone()
        message = db.execute(
            "SELECT sender_id FROM group_messages WHERE id = ? AND group_id = ?",
            (message_id, group_id),
        ).fetchone()
        action = request.form.get("action")
        if not membership or not message:
            abort(404)
        if action == "delete" and (
            message["sender_id"] == current_user.id
            or membership["role"] in {"owner", "admin"}
        ):
            db.execute(
                """UPDATE group_messages SET body = '', deleted_at = CURRENT_TIMESTAMP
                   WHERE id = ?""",
                (message_id,),
            )
            event = "group:message:deleted"
        elif action == "pin" and membership["role"] in {"owner", "admin"}:
            db.execute(
                "UPDATE group_messages SET is_pinned = 1 WHERE id = ?",
                (message_id,),
            )
            event = "group:message:pinned"
        elif action == "unpin" and membership["role"] in {"owner", "admin"}:
            db.execute(
                "UPDATE group_messages SET is_pinned = 0 WHERE id = ?",
                (message_id,),
            )
            event = "group:message:pinned"
        else:
            abort(403)
        db.commit()
        for member in db.execute(
            "SELECT user_id FROM group_members WHERE group_id = ?", (group_id,)
        ).fetchall():
            socketio.emit(event, {"group_id": group_id, "message_id": message_id}, room=f"user:{member['user_id']}")
        return redirect(url_for("group_chat", group_id=group_id))

    @socketio.on("group:message:send")
    @close_socket_db
    def socket_send_group_message(data: Any):
        if not socket_session_is_valid() or not isinstance(data, dict):
            return {"ok": False, "error": "غير مسموح."}
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return {"ok": False, "error": "انتهت صلاحية الطلب. حدّث الصفحة."}
        try:
            group_id = int(data.get("group_id"))
        except (TypeError, ValueError):
            return {"ok": False, "error": "المجموعة غير صالحة."}
        body = data.get("body")
        if not isinstance(body, str):
            return {"ok": False, "error": "نص الرسالة غير صالح."}
        body = body.strip()
        if not body or len(body) > MAX_MESSAGE_LENGTH:
            return {"ok": False, "error": "اكتب رسالة لا تتجاوز 5000 حرف."}
        db = get_db()
        membership = db.execute(
            """SELECT is_muted FROM group_members
               WHERE group_id = ? AND user_id = ?""",
            (group_id, current_user.id),
        ).fetchone()
        if not membership:
            return {"ok": False, "error": "لست عضواً في هذه المجموعة."}
        if membership["is_muted"]:
            return {"ok": False, "error": "تم كتمك في هذه المجموعة."}
        try:
            reply_to_id = (
                int(data["reply_to_id"]) if data.get("reply_to_id") is not None else None
            )
        except (TypeError, ValueError):
            return {"ok": False, "error": "الرد غير صالح."}
        if reply_to_id is not None and not db.execute(
            "SELECT 1 FROM group_messages WHERE id = ? AND group_id = ?",
            (reply_to_id, group_id),
        ).fetchone():
            return {"ok": False, "error": "الرسالة المردود عليها غير موجودة."}
        cursor = db.execute(
            """INSERT INTO group_messages (group_id, sender_id, body, reply_to_id)
               VALUES (?, ?, ?, ?)""",
            (group_id, current_user.id, body, reply_to_id),
        )
        db.commit()
        created_at = db.execute(
            "SELECT created_at FROM group_messages WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()["created_at"]
        message = {
            "id": cursor.lastrowid,
            "group_id": group_id,
            "sender_id": current_user.id,
            "sender_name": current_user.display_name,
            "sender_username": current_user.username,
            "body": body,
            "reply_to_id": reply_to_id,
            "created_at": created_at,
        }
        members = db.execute(
            """SELECT m.user_id, m.is_muted, u.username
               FROM group_members m JOIN users u ON u.id = m.user_id
               WHERE m.group_id = ?""",
            (group_id,),
        ).fetchall()
        mentioned_usernames = {
            username.casefold()
            for username in re.findall(r"@([A-Za-z0-9_]{3,24})", body)
        }
        for member in members:
            socketio.emit("group:message:new", message, room=f"user:{member['user_id']}")
            if member["user_id"] == current_user.id:
                continue
            kind = (
                "group_mention"
                if member["username"].casefold() in mentioned_usernames
                else "group_message"
            )
            text = (
                f"ذكرك {current_user.display_name} في مجموعة."
                if kind == "group_mention"
                else f"رسالة جديدة من {current_user.display_name} في مجموعة."
            )
            create_notification(db, member["user_id"], current_user.id, kind, text)
            socketio.emit(
                "notification:new",
                {"kind": kind, "message": text},
                room=f"user:{member['user_id']}",
            )
        return {"ok": True, "message": message}

    @socketio.on("group:typing")
    @close_socket_db
    def socket_group_typing(data: Any):
        if not socket_session_is_valid() or not isinstance(data, dict):
            return
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return
        try:
            group_id = int(data.get("group_id"))
        except (TypeError, ValueError):
            return
        db = get_db()
        membership = db.execute(
            "SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?",
            (group_id, current_user.id),
        ).fetchone()
        if not membership:
            return
        for member in db.execute(
            "SELECT user_id FROM group_members WHERE group_id = ? AND user_id != ?",
            (group_id, current_user.id),
        ).fetchall():
            socketio.emit(
                "group:typing",
                {
                    "group_id": group_id,
                    "display_name": current_user.display_name,
                },
                room=f"user:{member['user_id']}",
            )

    @socketio.on("call:start")
    @close_socket_db
    def socket_start_call(data: Any):
        if not socket_session_is_valid() or not isinstance(data, dict):
            return {"ok": False, "error": "غير مسموح."}
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return {"ok": False, "error": "انتهت صلاحية الطلب. حدّث الصفحة."}
        try:
            conversation_id = int(data.get("conversation_id"))
        except (TypeError, ValueError):
            return {"ok": False, "error": "المحادثة غير صالحة."}
        kind = data.get("kind")
        if kind not in {"audio", "video"}:
            return {"ok": False, "error": "نوع المكالمة غير مدعوم."}
        db = get_db()
        access = accessible_conversation(db, conversation_id, current_user.id)
        if not access:
            return {"ok": False, "error": "لا يمكن الاتصال بهذا المستخدم."}
        _, recipient_id = access
        db.execute("BEGIN IMMEDIATE")
        active_call = db.execute(
            """SELECT 1 FROM calls
               WHERE status IN ('ringing', 'active')
                 AND (caller_id IN (?, ?) OR recipient_id IN (?, ?)) LIMIT 1""",
            (current_user.id, recipient_id, current_user.id, recipient_id),
        ).fetchone()
        if active_call:
            db.rollback()
            return {"ok": False, "error": "أحد الطرفين يجري مكالمة أخرى."}
        call_id = secrets.token_urlsafe(24)
        db.execute(
            """INSERT INTO calls (id, conversation_id, caller_id, recipient_id, kind, status)
               VALUES (?, ?, ?, ?, ?, 'ringing')""",
            (call_id, conversation_id, current_user.id, recipient_id, kind),
        )
        db.commit()
        caller = current_user.display_name
        socketio.emit(
            "call:incoming",
            {
                "call_id": call_id,
                "conversation_id": conversation_id,
                "kind": kind,
                "caller_id": current_user.id,
                "caller_name": caller,
            },
            room=f"user:{recipient_id}",
        )
        notification_message = (
            f"مكالمة {('فيديو' if kind == 'video' else 'صوتية')} واردة من {caller}."
        )
        create_notification(
            db,
            recipient_id,
            current_user.id,
            "incoming_call",
            notification_message,
        )
        socketio.emit(
            "notification:new",
            {"kind": "incoming_call", "message": notification_message},
            room=f"user:{recipient_id}",
        )
        return {"ok": True, "call_id": call_id}

    @socketio.on("call:signal")
    @close_socket_db
    def socket_call_signal(data: Any):
        if not socket_session_is_valid() or not isinstance(data, dict):
            return {"ok": False}
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return {"ok": False}
        call_id = data.get("call_id")
        signal = data.get("signal")
        if (
            not isinstance(call_id, str)
            or not isinstance(signal, dict)
            or len(str(signal)) > 200_000
            or signal.get("type") not in {"offer", "answer", "candidate"}
        ):
            return {"ok": False}
        db = get_db()
        call = db.execute(
            "SELECT caller_id, recipient_id, status FROM calls WHERE id = ?",
            (call_id,),
        ).fetchone()
        if (
            not call
            or current_user.id not in (call["caller_id"], call["recipient_id"])
            or call["status"] not in {"ringing", "active"}
        ):
            return {"ok": False}
        peer_id = (
            call["recipient_id"]
            if call["caller_id"] == current_user.id
            else call["caller_id"]
        )
        socketio.emit(
            "call:signal",
            {"call_id": call_id, "signal": signal},
            room=f"user:{peer_id}",
        )
        return {"ok": True}

    @socketio.on("call:answer")
    @close_socket_db
    def socket_answer_call(data: Any):
        if not socket_session_is_valid() or not isinstance(data, dict):
            return {"ok": False}
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return {"ok": False}
        call_id = data.get("call_id")
        if not isinstance(call_id, str):
            return {"ok": False}
        db = get_db()
        call = db.execute(
            """SELECT caller_id FROM calls
               WHERE id = ? AND recipient_id = ? AND status = 'ringing'""",
            (call_id, current_user.id),
        ).fetchone()
        if not call:
            return {"ok": False}
        db.execute(
            """UPDATE calls SET status = 'active', answered_at = CURRENT_TIMESTAMP
               WHERE id = ?""",
            (call_id,),
        )
        db.commit()
        socketio.emit(
            "call:accepted", {"call_id": call_id}, room=f"user:{call['caller_id']}"
        )
        return {"ok": True}

    @socketio.on("call:reject")
    @close_socket_db
    def socket_reject_call(data: Any):
        if not socket_session_is_valid() or not isinstance(data, dict):
            return {"ok": False}
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return {"ok": False}
        call_id = data.get("call_id")
        if not isinstance(call_id, str):
            return {"ok": False}
        db = get_db()
        call = db.execute(
            """SELECT caller_id FROM calls
               WHERE id = ? AND recipient_id = ? AND status = 'ringing'""",
            (call_id, current_user.id),
        ).fetchone()
        if not call:
            return {"ok": False}
        db.execute(
            "UPDATE calls SET status = 'declined', ended_at = CURRENT_TIMESTAMP WHERE id = ?",
            (call_id,),
        )
        db.commit()
        socketio.emit("call:rejected", {"call_id": call_id}, room=f"user:{call['caller_id']}")
        return {"ok": True}

    @socketio.on("call:missed")
    @close_socket_db
    def socket_missed_call(data: Any):
        if not socket_session_is_valid() or not isinstance(data, dict):
            return {"ok": False}
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return {"ok": False}
        call_id = data.get("call_id")
        if not isinstance(call_id, str):
            return {"ok": False}
        db = get_db()
        call = db.execute(
            """SELECT recipient_id, caller_id FROM calls
               WHERE id = ? AND caller_id = ? AND status = 'ringing'""",
            (call_id, current_user.id),
        ).fetchone()
        if not call:
            return {"ok": False}
        db.execute(
            "UPDATE calls SET status = 'missed', ended_at = CURRENT_TIMESTAMP WHERE id = ?",
            (call_id,),
        )
        db.commit()
        message = f"لم يرد {get_user(call['recipient_id']).display_name} على مكالمتك."
        create_notification(db, current_user.id, call["recipient_id"], "call_missed", message)
        socketio.emit(
            "call:missed",
            {"call_id": call_id, "message": message},
            room=f"user:{current_user.id}",
        )
        socketio.emit(
            "call:missed",
            {"call_id": call_id, "message": "لديك مكالمة فائتة."},
            room=f"user:{call['recipient_id']}",
        )
        socketio.emit(
            "notification:new",
            {"kind": "call_missed", "message": "لديك مكالمة فائتة."},
            room=f"user:{call['recipient_id']}",
        )
        return {"ok": True}

    @socketio.on("call:end")
    @close_socket_db
    def socket_end_call(data: Any):
        if not socket_session_is_valid() or not isinstance(data, dict):
            return {"ok": False}
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return {"ok": False}
        call_id = data.get("call_id")
        if not isinstance(call_id, str):
            return {"ok": False}
        db = get_db()
        call = db.execute(
            """SELECT caller_id, recipient_id, status FROM calls
               WHERE id = ? AND (caller_id = ? OR recipient_id = ?)""",
            (call_id, current_user.id, current_user.id),
        ).fetchone()
        if not call or call["status"] not in {"ringing", "active"}:
            return {"ok": False}
        status = "completed" if call["status"] == "active" else "cancelled"
        db.execute(
            """UPDATE calls SET status = ?, ended_at = CURRENT_TIMESTAMP,
                   duration_seconds = CASE WHEN answered_at IS NULL THEN 0
                       ELSE CAST((julianday(CURRENT_TIMESTAMP) - julianday(answered_at)) * 86400 AS INTEGER)
                   END
               WHERE id = ?""",
            (status, call_id),
        )
        db.commit()
        peer_id = (
            call["recipient_id"]
            if call["caller_id"] == current_user.id
            else call["caller_id"]
        )
        socketio.emit("call:ended", {"call_id": call_id}, room=f"user:{peer_id}")
        return {"ok": True}
    @app.post("/media/upload")
    @login_required
    def upload_media():
        file = request.files.get("file")
        if not file or not file.filename:
            abort(400, description="اختر ملفاً لإرساله.")
        try:
            conversation_id = int(request.form.get("conversation_id", ""))
        except ValueError:
            abort(400, description="المحادثة غير صالحة.")
        db = get_db()
        access = accessible_conversation(db, conversation_id, current_user.id)
        if not access:
            abort(403)
        try:
            saved = save_media(file, current_user.id, media_dir)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        cursor = db.execute(
            """INSERT INTO media_files
                   (owner_id, conversation_id, original_name, stored_name,
                    mime_type, byte_size)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                current_user.id,
                conversation_id,
                saved["original_name"],
                saved["stored_name"],
                saved["mime_type"],
                saved["byte_size"],
            ),
        )
        db.commit()
        return jsonify(
            {
                "ok": True,
                "media_id": cursor.lastrowid,
                "name": saved["original_name"],
                "size": saved["byte_size"],
                "mime_type": saved["mime_type"],
                "url": url_for("download_media", media_id=cursor.lastrowid),
            }
        )

    @app.get("/media/<int:media_id>")
    @login_required
    def download_media(media_id: int):
        db = get_db()
        media = db.execute(
            "SELECT * FROM media_files WHERE id = ?", (media_id,)
        ).fetchone()
        if not media:
            abort(404)
        if media["conversation_id"] is not None:
            if not accessible_conversation(
                db, media["conversation_id"], current_user.id
            ):
                abort(404)
        elif media["group_id"] is not None:
            member = db.execute(
                "SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?",
                (media["group_id"], current_user.id),
            ).fetchone()
            if not member:
                abort(404)
        elif media["owner_id"] != current_user.id:
            abort(404)
        if Path(media["stored_name"]).name != media["stored_name"]:
            abort(404)
        inline = media["mime_type"].startswith(("image/", "video/", "audio/"))
        return send_from_directory(
            media_dir,
            media["stored_name"],
            mimetype=media["mime_type"],
            as_attachment=not inline,
            download_name=media["original_name"],
            max_age=0,
        )

    @app.get("/users")
    @login_required
    def search_users():
        query = request.args.get("q", "").strip()[:50]
        results = []
        if query:
            rows = get_db().execute(
                """
                SELECT u.id, u.username, u.display_name, u.about, u.avatar_path,
                       pref.message_policy,
                       EXISTS(SELECT 1 FROM friendships f
                              WHERE (f.user_low = ? AND f.user_high = u.id)
                                 OR (f.user_high = ? AND f.user_low = u.id)) AS is_friend
                FROM users u JOIN user_settings pref ON pref.user_id = u.id
                WHERE u.id != ? AND (u.username LIKE ? OR u.display_name LIKE ?)
                  AND (
                      pref.profile_visibility = 'everyone'
                      OR EXISTS (
                          SELECT 1 FROM friendships f
                          WHERE (f.user_low = ? AND f.user_high = u.id)
                             OR (f.user_high = ? AND f.user_low = u.id)
                      )
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM blocks b
                      WHERE (b.blocker_id = ? AND b.blocked_id = u.id)
                         OR (b.blocker_id = u.id AND b.blocked_id = ?)
                  )
                ORDER BY u.username LIMIT 50
                """,
                (
                    current_user.id,
                    current_user.id,
                    current_user.id,
                    f"%{query}%",
                    f"%{query}%",
                    current_user.id,
                    current_user.id,
                    current_user.id,
                    current_user.id,
                ),
            ).fetchall()
            results = rows
        return render_template("users.html", query=query, results=results)

    @app.get("/users/suggest")
    @login_required
    def suggest_users():
        query = request.args.get("q", "").strip()[:50]
        if not query:
            return jsonify(results=[])

        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        rows = get_db().execute(
            """
            SELECT u.id, u.username, u.display_name, u.avatar_path,
                   pref.message_policy,
                   EXISTS(SELECT 1 FROM friendships f
                          WHERE (f.user_low = ? AND f.user_high = u.id)
                             OR (f.user_high = ? AND f.user_low = u.id)) AS is_friend
            FROM users u JOIN user_settings pref ON pref.user_id = u.id
            WHERE u.id != ? AND (u.username LIKE ? ESCAPE '\\'
                                 OR u.display_name LIKE ? ESCAPE '\\')
              AND (
                  pref.profile_visibility = 'everyone'
                  OR EXISTS (
                      SELECT 1 FROM friendships f
                      WHERE (f.user_low = ? AND f.user_high = u.id)
                         OR (f.user_high = ? AND f.user_low = u.id)
                  )
              )
              AND NOT EXISTS (
                  SELECT 1 FROM blocks b
                  WHERE (b.blocker_id = ? AND b.blocked_id = u.id)
                     OR (b.blocker_id = u.id AND b.blocked_id = ?)
              )
            ORDER BY u.username LIMIT 12
            """,
            (
                current_user.id,
                current_user.id,
                current_user.id,
                f"{escaped}%",
                f"{escaped}%",
                current_user.id,
                current_user.id,
                current_user.id,
                current_user.id,
            ),
        ).fetchall()
        return jsonify(
            results=[
                {
                    "username": row["username"],
                    "display_name": row["display_name"],
                    "avatar_url": url_for("avatar", user_id=row["id"])
                    if row["avatar_path"]
                    else None,
                    "profile_url": url_for("profile", username=row["username"]),
                    "chat_url": url_for("start_conversation", user_id=row["id"])
                    if row["is_friend"] or row["message_policy"] == "everyone"
                    else None,
                }
                for row in rows
            ]
        )

    @app.get("/start/<int:user_id>")
    @login_required
    def start_conversation(user_id: int):
        if user_id == current_user.id:
            abort(404)
        db = get_db()
        peer = get_user(user_id)
        if not peer:
            abort(404)
        if user_is_blocked(db, current_user.id, user_id) or user_is_blocked(
            db, user_id, current_user.id
        ):
            abort(403)
        if not user_is_friend(db, current_user.id, user_id) and get_user_settings(
            user_id
        )["message_policy"] != "everyone":
            abort(403)
        conversation_id = create_conversation(db, current_user.id, user_id)
        return redirect(url_for("chat", conversation_id=conversation_id))

    @app.post("/friends/request/<int:user_id>")
    @login_required
    def send_friend_request(user_id: int):
        if user_id == current_user.id or not get_user(user_id):
            abort(404)
        db = get_db()
        if user_is_blocked(db, current_user.id, user_id) or user_is_blocked(
            db, user_id, current_user.id
        ):
            flash("لا يمكن إرسال طلب لهذا المستخدم.", "error")
        elif user_is_friend(db, current_user.id, user_id):
            flash("هذا المستخدم موجود بالفعل في قائمة أصدقائك.", "info")
        else:
            reverse_request = db.execute(
                """SELECT 1 FROM friend_requests
                   WHERE sender_id = ? AND receiver_id = ? AND status = 'pending'""",
                (user_id, current_user.id),
            ).fetchone()
            if reverse_request:
                set_friend_request(user_id, current_user.id, "accepted")
                create_conversation(db, current_user.id, user_id)
                create_notification(
                    db,
                    user_id,
                    current_user.id,
                    "friend_accepted",
                    f"قبل {current_user.display_name} طلب الصداقة.",
                )
                socketio.emit(
                    "notification:new",
                    {"kind": "friend_accepted", "message": f"قبل {current_user.display_name} طلب الصداقة."},
                    room=f"user:{user_id}",
                )
                flash("تم قبول طلب الصداقة المتبادل.", "success")
            else:
                set_friend_request(current_user.id, user_id, "pending")
                create_notification(
                    db,
                    user_id,
                    current_user.id,
                    "friend_request",
                    f"أرسل {current_user.display_name} طلب صداقة.",
                )
                socketio.emit(
                    "notification:new",
                    {"kind": "friend_request", "message": f"أرسل {current_user.display_name} طلب صداقة."},
                    room=f"user:{user_id}",
                )
                flash("تم إرسال طلب الصداقة.", "success")
        return redirect(url_for("search_users", q=request.form.get("q", "")))

    @app.get("/friends/requests")
    @login_required
    def friend_requests():
        requests_list = list_pending_requests(current_user.id)
        return render_template("friend_requests.html", requests_list=requests_list)

    @app.post("/friends/respond/<int:user_id>")
    @login_required
    def respond_to_friend_request(user_id: int):
        action = request.form.get("action")
        if action not in {"accept", "reject"}:
            abort(400)
        db = get_db()
        incoming = db.execute(
            """SELECT id FROM friend_requests
               WHERE sender_id = ? AND receiver_id = ? AND status = 'pending'""",
            (user_id, current_user.id),
        ).fetchone()
        if not incoming:
            abort(404)
        set_friend_request(
            user_id,
            current_user.id,
            "accepted" if action == "accept" else "rejected",
        )
        if action == "accept":
            create_conversation(db, user_id, current_user.id)
            create_notification(
                db,
                user_id,
                current_user.id,
                "friend_accepted",
                f"قبل {current_user.display_name} طلب الصداقة.",
            )
            socketio.emit(
                "notification:new",
                {"kind": "friend_accepted", "message": f"قبل {current_user.display_name} طلب الصداقة."},
                room=f"user:{user_id}",
            )
            flash("أصبحتما صديقين ويمكنكما بدء المحادثة.", "success")
        else:
            flash("تم رفض طلب الصداقة.", "info")
        return redirect(url_for("friend_requests"))

    @app.post("/friends/block/<int:user_id>")
    @login_required
    def block_user(user_id: int):
        if user_id == current_user.id or not get_user(user_id):
            abort(404)
        db = get_db()
        db.execute(
            """INSERT OR IGNORE INTO blocks (blocker_id, blocked_id)
               VALUES (?, ?)""",
            (current_user.id, user_id),
        )
        db.execute(
            """DELETE FROM friendships
               WHERE user_low = MIN(?, ?) AND user_high = MAX(?, ?)""",
            (current_user.id, user_id, current_user.id, user_id),
        )
        db.execute(
            """DELETE FROM friend_requests
               WHERE (sender_id = ? AND receiver_id = ?)
                  OR (sender_id = ? AND receiver_id = ?)""",
            (current_user.id, user_id, user_id, current_user.id),
        )
        db.commit()
        flash("تم حظر المستخدم.", "success")
        return redirect(url_for("chat"))

    @app.post("/friends/unblock/<int:user_id>")
    @login_required
    def unblock_user(user_id: int):
        if not get_user(user_id):
            abort(404)
        get_db().execute(
            "DELETE FROM blocks WHERE blocker_id = ? AND blocked_id = ?",
            (current_user.id, user_id),
        )
        get_db().commit()
        flash("تم إلغاء الحظر.", "success")
        return redirect(url_for("profile"))

    @app.get("/profile")
    @app.get("/profile/<username>")
    @login_required
    def profile(username: str | None = None):
        user = current_user if username is None else get_user_by_username(username)
        if not user:
            abort(404)
        if user.id != current_user.id:
            db = get_db()
            preferences = get_user_settings(user.id)
            if user_is_blocked(db, current_user.id, user.id) or user_is_blocked(
                db, user.id, current_user.id
            ):
                abort(404)
            if preferences["profile_visibility"] == "nobody" or (
                preferences["profile_visibility"] == "friends"
                and not user_is_friend(db, current_user.id, user.id)
            ):
                abort(404)
        blocked_users = []
        if user.id == current_user.id:
            blocked_users = get_db().execute(
                """SELECT u.id, u.username, u.display_name FROM blocks b
                   JOIN users u ON u.id = b.blocked_id
                   WHERE b.blocker_id = ? ORDER BY u.username""",
                (current_user.id,),
            ).fetchall()
        return render_template(
            "profile.html",
            user=user,
            is_self=user.id == current_user.id,
            blocked_users=blocked_users,
        )

    @app.post("/profile")
    @login_required
    def update_profile():
        display_name = request.form.get("display_name", "").strip()
        about = request.form.get("about", "").strip()
        status_text = request.form.get("status_text", "").strip()
        if (
            not display_name
            or len(display_name) > 50
            or len(about) > 280
            or len(status_text) > 80
        ):
            flash("تحقق من الاسم (1-50 حرفاً) والنبذة (حتى 280 حرفاً).", "error")
        else:
            get_db().execute(
                "UPDATE users SET display_name = ?, about = ?, status_text = ? WHERE id = ?",
                (display_name, about, status_text, current_user.id),
            )
            get_db().commit()
            flash("تم تحديث ملفك الشخصي.", "success")
        return redirect(url_for("profile"))

    @app.get("/status")
    @login_required
    def status():
        db = get_db()
        posts = db.execute(
            """SELECT u.id AS user_id, u.username, u.display_name, u.avatar_path,
                      s.id AS status_id, s.text, s.created_at,
                      (SELECT COUNT(*) FROM status_views v
                       WHERE v.status_id = s.id) AS view_count
               FROM statuses s JOIN users u ON u.id = s.user_id
               WHERE s.expires_at > CURRENT_TIMESTAMP
                 AND s.user_id = ?
               ORDER BY s.created_at DESC""",
            (current_user.id,),
        ).fetchall()
        friends_statuses = db.execute(
            """SELECT u.id AS user_id, u.username, u.display_name, u.avatar_path,
                      s.id AS status_id, s.text, s.created_at
               FROM statuses s
               JOIN users u ON u.id = s.user_id
               JOIN user_settings pref ON pref.user_id = u.id
               WHERE u.id != ?
                 AND s.expires_at > CURRENT_TIMESTAMP
                 AND (
                     pref.status_audience = 'everyone'
                     OR (pref.status_audience = 'friends' AND EXISTS (
                         SELECT 1 FROM friendships f
                         WHERE (f.user_low = ? AND f.user_high = u.id)
                            OR (f.user_high = ? AND f.user_low = u.id)
                     ))
                 )
                 AND NOT EXISTS (
                     SELECT 1 FROM blocks b
                     WHERE (b.blocker_id = ? AND b.blocked_id = u.id)
                        OR (b.blocker_id = u.id AND b.blocked_id = ?)
                 )
               ORDER BY s.created_at DESC""",
            (
                current_user.id,
                current_user.id,
                current_user.id,
                current_user.id,
                current_user.id,
            ),
        ).fetchall()
        return render_template(
            "status.html", own_statuses=posts, friends_statuses=friends_statuses
        )

    @app.post("/status")
    @login_required
    def create_status():
        text = request.form.get("text", "").strip()
        if not text or len(text) > 700:
            flash("الحالة النصية يجب أن تتراوح بين حرف واحد و700 حرف.", "error")
            return redirect(url_for("status"))
        db = get_db()
        db.execute(
            """INSERT INTO statuses (user_id, text, expires_at)
               VALUES (?, ?, datetime('now', '+24 hours'))""",
            (current_user.id, text),
        )
        db.commit()
        flash("نُشرت حالتك لمدة 24 ساعة.", "success")
        return redirect(url_for("status"))

    @app.post("/status/<int:status_id>/view")
    @login_required
    def view_status(status_id: int):
        db = get_db()
        status_row = db.execute(
            """SELECT s.user_id, pref.status_audience
               FROM statuses s JOIN user_settings pref ON pref.user_id = s.user_id
               WHERE s.id = ? AND s.expires_at > CURRENT_TIMESTAMP""",
            (status_id,),
        ).fetchone()
        if not status_row:
            abort(404)
        if status_row["user_id"] != current_user.id:
            if (
                status_row["status_audience"] == "nobody"
                or (
                    status_row["status_audience"] != "everyone"
                    and not user_is_friend(db, current_user.id, status_row["user_id"])
                )
                or user_is_blocked(db, current_user.id, status_row["user_id"])
                or user_is_blocked(db, status_row["user_id"], current_user.id)
            ):
                abort(404)
            view_result = db.execute(
                """INSERT OR IGNORE INTO status_views (status_id, viewer_id)
                   VALUES (?, ?)""",
                (status_id, current_user.id),
            )
            db.commit()
            if view_result.rowcount:
                create_notification(
                    db,
                    status_row["user_id"],
                    current_user.id,
                    "status_view",
                    f"شاهد {current_user.display_name} حالتك.",
                )
        return redirect(url_for("status"))

    @app.get("/status/<int:status_id>/views")
    @login_required
    def status_views(status_id: int):
        db = get_db()
        status_row = db.execute(
            "SELECT user_id FROM statuses WHERE id = ?", (status_id,)
        ).fetchone()
        if not status_row or status_row["user_id"] != current_user.id:
            abort(404)
        viewers = db.execute(
            """SELECT u.display_name, u.username, v.viewed_at
               FROM status_views v JOIN users u ON u.id = v.viewer_id
               WHERE v.status_id = ? ORDER BY v.viewed_at DESC""",
            (status_id,),
        ).fetchall()
        return render_template("status_views.html", viewers=viewers)

    @app.post("/status/<int:status_id>/delete")
    @login_required
    def delete_status(status_id: int):
        cursor = get_db().execute(
            "DELETE FROM statuses WHERE id = ? AND user_id = ?",
            (status_id, current_user.id),
        )
        get_db().commit()
        if cursor.rowcount == 0:
            abort(404)
        flash("تم حذف الحالة.", "success")
        return redirect(url_for("status"))

    @app.get("/chat")
    @app.get("/chat/<int:conversation_id>")
    @login_required
    def chat(conversation_id: int | None = None):
        db = get_db()
        conversations = db.execute(
            """
            SELECT c.id AS conversation_id, u.id AS user_id, u.username,
                   u.display_name, u.about, u.avatar_path, latest.body AS last_message,
                   latest.created_at AS last_message_at,
                   EXISTS(SELECT 1 FROM socket_connections online WHERE online.user_id = u.id)
                       AS is_online,
                   (SELECT COUNT(*) FROM messages unread
                    WHERE unread.conversation_id = c.id
                      AND unread.sender_id = u.id AND unread.read_at IS NULL) AS unread_count
            FROM conversations c
            JOIN users u ON u.id = CASE
                WHEN c.user_low = ? THEN c.user_high ELSE c.user_low END
            LEFT JOIN messages latest ON latest.id = (
                SELECT m.id FROM messages m
                WHERE m.conversation_id = c.id ORDER BY m.id DESC LIMIT 1
            )
            WHERE (c.user_low = ? OR c.user_high = ?)
              AND (
                  EXISTS (
                      SELECT 1 FROM friendships f
                      WHERE f.user_low = c.user_low AND f.user_high = c.user_high
                  ) OR EXISTS (
                      SELECT 1 FROM user_settings policy
                      WHERE policy.user_id = u.id AND policy.message_policy = 'everyone'
                  )
              )
              AND NOT EXISTS (
                  SELECT 1 FROM blocks b
                  WHERE (b.blocker_id = ? AND b.blocked_id = u.id)
                     OR (b.blocker_id = u.id AND b.blocked_id = ?)
              )
            ORDER BY COALESCE(latest.id, 0) DESC, u.display_name COLLATE NOCASE
            """,
            (
                current_user.id,
                current_user.id,
                current_user.id,
                current_user.id,
                current_user.id,
            ),
        ).fetchall()
        selected = None
        messages = []
        if conversation_id is not None:
            selected = get_conversation(db, conversation_id)
            if not selected or current_user.id not in (
                selected["user_low"],
                selected["user_high"],
            ):
                abort(404)
            peer_id = (
                selected["user_high"]
                if selected["user_low"] == current_user.id
                else selected["user_low"]
            )
            if user_is_blocked(db, current_user.id, peer_id) or user_is_blocked(
                db, peer_id, current_user.id
            ) or (
                not user_is_friend(db, current_user.id, peer_id)
                and get_user_settings(peer_id)["message_policy"] != "everyone"
            ):
                abort(403)
            messages = db.execute(
                """
                SELECT m.id, m.sender_id, m.body, m.created_at, m.delivered_at,
                       m.read_at, u.display_name AS sender_name,
                       media.id AS media_id, media.original_name AS media_name,
                       media.mime_type AS media_mime
                FROM messages m JOIN users u ON u.id = m.sender_id
                LEFT JOIN media_files media ON media.id = m.media_file_id
                WHERE m.conversation_id = ? ORDER BY m.id DESC LIMIT 50
                """,
                (conversation_id,),
            ).fetchall()
            messages = list(reversed(messages))
            peer = get_user(peer_id)
            peer_preferences = get_user_settings(peer_id)
            peer.is_online = (
                db.execute(
                    "SELECT 1 FROM socket_connections WHERE user_id = ? LIMIT 1",
                    (peer_id,),
                ).fetchone()
                is not None
            )
            db.execute(
                """UPDATE messages SET read_at = CURRENT_TIMESTAMP
                   WHERE conversation_id = ? AND sender_id = ? AND read_at IS NULL""",
                (conversation_id, peer_id),
            )
            db.execute(
                """UPDATE notifications SET read_at = CURRENT_TIMESTAMP
                   WHERE user_id = ? AND kind = 'message' AND read_at IS NULL
                     AND actor_id = ?""",
                (current_user.id, peer_id),
            )
            db.commit()
            socketio.emit(
                "messages:read",
                {"conversation_id": conversation_id},
                room=f"user:{peer_id}",
            )
        return render_template(
            "chat.html",
            conversations=conversations,
            selected=selected,
            peer=peer if conversation_id is not None else None,
            peer_preferences=peer_preferences if conversation_id is not None else None,
            messages=messages,
            friends=list_friends(current_user.id),
            pending_count=len(list_pending_requests(current_user.id)),
        )

    @socketio.on("connect")
    @close_socket_db
    def socket_connect(auth: Any = None):
        if (
            not socket_session_is_valid()
            or not isinstance(auth, dict)
            or not hmac.compare_digest(
                str(auth.get("csrfToken", "")), str(session.get("csrf_token", ""))
            )
        ):
            return False
        join_room(f"user:{current_user.id}")
        db = get_db()
        db.execute(
            "INSERT OR REPLACE INTO socket_connections (sid, user_id) VALUES (?, ?)",
            (request.sid, current_user.id),
        )
        db.commit()
        for friend in list_friends(current_user.id):
            if not user_is_blocked(db, current_user.id, friend["id"]) and not user_is_blocked(
                db, friend["id"], current_user.id
            ):
                socketio.emit(
                    "presence:update",
                    {"user_id": current_user.id, "is_online": True},
                    room=f"user:{friend['id']}",
                )
        return True

    @socketio.on("disconnect")
    @close_socket_db
    def socket_disconnect():
        if not current_user.is_authenticated:
            return
        db = get_db()
        db.execute("DELETE FROM socket_connections WHERE sid = ?", (request.sid,))
        still_online = db.execute(
            "SELECT 1 FROM socket_connections WHERE user_id = ? LIMIT 1",
            (current_user.id,),
        ).fetchone()
        if not still_online:
            active_calls = db.execute(
                """SELECT id, caller_id, recipient_id, status FROM calls
                   WHERE status IN ('ringing', 'active')
                     AND (caller_id = ? OR recipient_id = ?)""",
                (current_user.id, current_user.id),
            ).fetchall()
            for call in active_calls:
                if call["status"] == "active":
                    status = "completed"
                elif call["recipient_id"] == current_user.id:
                    status = "missed"
                else:
                    status = "cancelled"
                db.execute(
                    """UPDATE calls SET status = ?, ended_at = CURRENT_TIMESTAMP,
                           duration_seconds = CASE WHEN answered_at IS NULL THEN 0
                               ELSE CAST((julianday(CURRENT_TIMESTAMP) - julianday(answered_at)) * 86400 AS INTEGER)
                           END
                       WHERE id = ? AND status IN ('ringing', 'active')""",
                    (status, call["id"]),
                )
                peer_id = (
                    call["recipient_id"]
                    if call["caller_id"] == current_user.id
                    else call["caller_id"]
                )
                if status == "missed":
                    message = f"لم يرد {current_user.display_name} على مكالمتك."
                    create_notification(db, call["caller_id"], current_user.id, "call_missed", message)
                    socketio.emit(
                        "call:missed",
                        {"call_id": call["id"], "message": message},
                        room=f"user:{call['caller_id']}",
                    )
                    socketio.emit(
                        "notification:new",
                        {"kind": "call_missed", "message": message},
                        room=f"user:{call['caller_id']}",
                    )
                else:
                    socketio.emit("call:ended", {"call_id": call["id"]}, room=f"user:{peer_id}")
            db.execute(
                "UPDATE users SET last_seen_at = CURRENT_TIMESTAMP WHERE id = ?",
                (current_user.id,),
            )
            for friend in list_friends(current_user.id):
                socketio.emit(
                    "presence:update",
                    {"user_id": current_user.id, "is_online": False},
                    room=f"user:{friend['id']}",
                )
        db.commit()

    def create_and_send_message(data: Any) -> dict[str, Any]:
        if not isinstance(data, dict):
            return {"ok": False, "error": "غير مسموح."}
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return {"ok": False, "error": "انتهت صلاحية الطلب. حدّث الصفحة."}
        try:
            conversation_id = int(data.get("conversation_id"))
        except (TypeError, ValueError):
            return {"ok": False, "error": "محادثة غير صالحة."}
        body = data.get("body")
        if not isinstance(body, str):
            return {"ok": False, "error": "نص الرسالة غير صالح."}
        body = body.strip()
        if len(body) > MAX_MESSAGE_LENGTH:
            return {"ok": False, "error": "يجب أن تكون الرسالة بين حرف واحد و5000 حرف."}
        db = get_db()
        access = accessible_conversation(db, conversation_id, current_user.id)
        if not access:
            return {"ok": False, "error": "المحادثة غير موجودة."}
        _, peer_id = access
        try:
            media_id = int(data["media_id"]) if data.get("media_id") is not None else None
        except (TypeError, ValueError):
            return {"ok": False, "error": "المرفق غير صالح."}
        media = None
        if media_id is not None:
            media = db.execute(
                """SELECT id, original_name, mime_type FROM media_files
                   WHERE id = ? AND owner_id = ? AND conversation_id = ?
                     AND group_id IS NULL""",
                (media_id, current_user.id, conversation_id),
            ).fetchone()
            if not media:
                return {"ok": False, "error": "المرفق غير موجود أو غير مصرح به."}
        if not body and not media:
            return {"ok": False, "error": "اكتب رسالة أو أرفق ملفاً."}
        message = record_message(db, conversation_id, current_user.id, body, media_id)
        settings_row = get_user_settings(peer_id)
        preview = (
            body or (media["original_name"] if media else "أرسل مرفقاً.")
        ) if settings_row["notification_preview"] else "أرسل لك رسالة جديدة."
        create_notification(db, peer_id, current_user.id, "message", preview)
        payload = {
            "id": message["id"],
            "conversation_id": conversation_id,
            "sender_id": current_user.id,
            "sender_name": current_user.display_name,
            "body": message["body"],
            "created_at": message["created_at"],
            "status": "sent",
        }
        client_message_id = data.get("client_message_id")
        if isinstance(client_message_id, str) and len(client_message_id) <= 80:
            payload["client_message_id"] = client_message_id
        if media:
            payload["media"] = {
                "id": media["id"],
                "name": media["original_name"],
                "mime_type": media["mime_type"],
                "url": url_for("download_media", media_id=media["id"]),
            }
        socketio.emit("message:new", payload, room=f"user:{peer_id}")
        socketio.emit("message:new", payload, room=f"user:{current_user.id}")
        socketio.emit(
            "notification:new",
            {"kind": "message", "message": preview, "conversation_id": conversation_id},
            room=f"user:{peer_id}",
        )
        return {"ok": True, "message": payload}

    @app.post("/api/send_message")
    @login_required
    def send_message_http():
        data = (
            request.get_json(silent=True)
            if request.is_json
            else request.form.to_dict()
        )
        result = create_and_send_message(data)
        return jsonify(result), 200 if result["ok"] else 400

    @socketio.on("message:send")
    @close_socket_db
    def socket_send_message(data: Any):
        if not socket_session_is_valid():
            return {"ok": False, "error": "غير مسموح."}
        return create_and_send_message(data)

    @socketio.on("message:delivered")
    @close_socket_db
    def socket_message_delivered(data: Any):
        if not socket_session_is_valid() or not isinstance(data, dict):
            return {"ok": False}
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return {"ok": False}
        try:
            message_id = int(data.get("message_id"))
        except (TypeError, ValueError):
            return {"ok": False}
        db = get_db()
        row = db.execute(
            """SELECT id, conversation_id, sender_id FROM messages
               WHERE id = ?""",
            (message_id,),
        ).fetchone()
        if not row:
            return {"ok": False}
        conversation = get_conversation(db, row["conversation_id"])
        if not conversation or current_user.id not in (
            conversation["user_low"],
            conversation["user_high"],
        ) or row["sender_id"] == current_user.id:
            return {"ok": False}
        db.execute(
            "UPDATE messages SET delivered_at = CURRENT_TIMESTAMP WHERE id = ?",
            (message_id,),
        )
        db.commit()
        socketio.emit(
            "message:status",
            {"message_id": message_id, "status": "delivered"},
            room=f"user:{row['sender_id']}",
        )
        return {"ok": True}

    @socketio.on("typing")
    @close_socket_db
    def socket_typing(data: Any):
        if not socket_session_is_valid() or not isinstance(data, dict):
            return
        if not hmac.compare_digest(
            str(data.get("csrf_token", "")), str(session.get("csrf_token", ""))
        ):
            return
        try:
            conversation_id = int(data.get("conversation_id"))
        except (TypeError, ValueError):
            return
        db = get_db()
        conversation = get_conversation(db, conversation_id)
        if (
            conversation
            and current_user.id in (conversation["user_low"], conversation["user_high"])
        ):
            peer_id = (
                conversation["user_high"]
                if conversation["user_low"] == current_user.id
                else conversation["user_low"]
            )
            if (
                (
                    user_is_friend(db, current_user.id, peer_id)
                    or get_user_settings(peer_id)["message_policy"] == "everyone"
                )
                and not user_is_blocked(db, current_user.id, peer_id)
                and not user_is_blocked(db, peer_id, current_user.id)
            ):
                socketio.emit(
                    "typing",
                    {
                        "conversation_id": conversation_id,
                        "display_name": current_user.display_name,
                    },
                    room=f"user:{peer_id}",
                )

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    register_close_db(app)
    return app


app = create_app()


if __name__ == "__main__":
    socketio.run(
        app,
        host="0.0.0.0",
        port=5000,
        allow_unsafe_werkzeug=True,
    )
