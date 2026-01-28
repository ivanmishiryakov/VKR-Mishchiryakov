# app.py
import os
import io
import json
import time
import base64
import hashlib
import secrets
import re
from collections import deque
from queue import Queue
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Optional

from flask import (
    Flask, render_template, request, redirect, url_for, flash,
    Response, stream_with_context, jsonify, session, abort
)
from flask_login import (
    LoginManager, login_user, logout_user, login_required, current_user
)
from flask_talisman import Talisman

from PIL import Image
import qrcode
import pyotp

from config import Config
from models import db, User, Voting, Vote, Block, ChatMessage, SmartContract, ContractState
from contracts import BaseVotingContract, TimedVotingContract


# ==========================
# Пароли: базовая политика
# ==========================
PASSWORD_POLICY_RE = {
    "lower": re.compile(r"[a-zа-я]"),
    "upper": re.compile(r"[A-ZА-Я]"),
    "digit": re.compile(r"\d"),
    "special": re.compile(r"[^\w\s]", re.UNICODE),
}

def validate_password_strength(password: str) -> list[str]:
    errors = []
    if len(password) < 8:
        errors.append("Пароль должен быть не короче 8 символов.")
    if not PASSWORD_POLICY_RE["lower"].search(password):
        errors.append("Пароль должен содержать хотя бы одну строчную букву.")
    if not PASSWORD_POLICY_RE["upper"].search(password):
        errors.append("Пароль должен содержать хотя бы одну заглавную букву.")
    if not PASSWORD_POLICY_RE["digit"].search(password):
        errors.append("Пароль должен содержать хотя бы одну цифру.")
    if not PASSWORD_POLICY_RE["special"].search(password):
        errors.append("Пароль должен содержать хотя бы один спецсимвол (например !, @, #).")
    return errors

def generate_strong_password(length: int = 16) -> str:
    """
    Генерирует пароль, который проходит validate_password_strength().
    Важно: гарантируем наличие lower/upper/digit/special.
    """
    alphabet_lower = "abcdefghijklmnopqrstuvwxyz"
    alphabet_upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    digits = "0123456789"
    special = "!@#$%^&*()-_=+[]{};:,.?/"

    # обязательные символы (чтобы точно пройти политику)
    pwd = [
        secrets.choice(alphabet_lower),
        secrets.choice(alphabet_upper),
        secrets.choice(digits),
        secrets.choice(special),
    ]

    all_chars = alphabet_lower + alphabet_upper + digits + special
    while len(pwd) < max(length, 12):
        pwd.append(secrets.choice(all_chars))

    # перемешиваем
    secrets.SystemRandom().shuffle(pwd)
    return "".join(pwd)

def mask_totp_secret(secret: str) -> str:
    """
    Маскирует TOTP секрет
    """
    if not secret:
        return ""
    secret = secret.strip()
    if len(secret) <= 6:
        return "***"
    return f"{secret[:2]}***{secret[-2:]}"


# ==========================
# Flask + безопасность
# ==========================
app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config.from_object(Config)
db.init_app(app)

# куки по HTTPS
app.config["SESSION_COOKIE_SECURE"] = True
app.config["PREFERRED_URL_SCHEME"] = "https"

# CSP под медиа, screen share и blob:
CSP = {
    "default-src": ["'self'"],
    "style-src":   ["'self'", "'unsafe-inline'"],
    "script-src":  ["'self'", "'unsafe-inline'"],
    "img-src":     ["'self'", "data:"],
    "connect-src": ["'self'", "https:", "wss:"],
    "media-src":   ["'self'", "blob:"],
    "worker-src":  ["'self'", "blob:"],
    "frame-src":   ["'self'", "blob:"],
}

Talisman(
    app,
    content_security_policy=CSP,
    frame_options="DENY",
    force_https=True,
    strict_transport_security=True,
)

@app.after_request
def _force_security_headers(resp):
    # Современный Permissions-Policy — даём доступ только нашему origin
    resp.headers["Permissions-Policy"] = "camera=(self), microphone=(self), display-capture=(self)"
    resp.headers.pop("Feature-Policy", None)
    return resp


# ==========================
# Вспомогательные
# ==========================
def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

def now_ts() -> float:
    return time.time()

def json_dumps(o: Any) -> str:
    return json.dumps(o, ensure_ascii=False, separators=(",", ":"))

def parse_contract_dict(d: dict):
    ctype = d.get("type") or "BaseVotingContract"
    if ctype == "TimedVotingContract":
        return TimedVotingContract.from_dict(d)
    return BaseVotingContract.from_dict(d)

def get_contract_meta(contract_address: str) -> dict:
    sc = SmartContract.query.filter_by(contract_address=contract_address).first()
    if not sc:
        return {"type": "BaseVotingContract", "is_timed": False, "start_ts": 0, "end_ts": 0}
    try:
        data = json.loads(sc.contract_code)
    except Exception:
        return {"type": "BaseVotingContract", "is_timed": False, "start_ts": 0, "end_ts": 0}
    ctype = data.get("type") or "BaseVotingContract"
    return {
        "type": ctype,
        "is_timed": (ctype == "TimedVotingContract"),
        "start_ts": float(data.get("start_ts", 0)),
        "end_ts": float(data.get("end_ts", 0)),
    }

def parse_local_dt_to_epoch(s: str) -> float:
    if not s:
        return 0.0
    s = s.strip()
    try:
        dt = datetime.strptime(s, "%Y-%m-%dT%H:%M")
        return dt.timestamp()
    except Exception:
        try:
            return float(s)
        except Exception:
            return 0.0

def generate_totp_qr_base64(otpauth_uri: str, box_size: int = 6, border: int = 2) -> str:
    qr = qrcode.QRCode(box_size=box_size, border=border, error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(otpauth_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    b64 = base64.b64encode(buffer.getvalue()).decode("ascii")
    return "data:image/png;base64," + b64

def is_admin() -> bool:
    return current_user.is_authenticated and getattr(current_user, "role", "user") == "admin"


# ==========================
# Реалтайм чат (SSE)
# ==========================
_chat_subscribers = set()  # множества очередей

def _chat_publish(payload: dict):
    dead = []
    for q in list(_chat_subscribers):
        try:
            q.put_nowait(payload)
        except Exception:
            dead.append(q)
    for q in dead:
        _chat_subscribers.discard(q)


# ==========================
# Блокчейн
# ==========================
class Blockchain:
    def __init__(self, difficulty_prefix: str = "0000"):
        self.difficulty_prefix = difficulty_prefix
        self.contracts: Dict[str, BaseVotingContract] = {}

    def mine_block(self, index: int, transactions: List[Dict[str, Any]], previous_hash: str) -> Dict[str, Any]:
        nonce = 0
        timestamp = datetime.now(timezone.utc).isoformat()
        tx_json = json_dumps(transactions)
        while True:
            payload = json_dumps({
                "index": index,
                "timestamp": timestamp,
                "transactions": tx_json,
                "previous_hash": previous_hash,
                "nonce": nonce
            })
            h = sha256_hex(payload)
            if h.startswith(self.difficulty_prefix):
                return {
                    "index": index,
                    "timestamp": timestamp,
                    "transactions": tx_json,
                    "previous_hash": previous_hash,
                    "nonce": nonce,
                    "hash": h
                }
            nonce += 1

    def add_block(self, transactions: List[Dict[str, Any]]):
        last = Block.query.order_by(Block.index.desc()).first()
        previous_hash = last.hash if last else "0" * 64
        index = (last.index + 1) if last else 0

        mined = self.mine_block(index, transactions, previous_hash)
        block = Block(
            index=mined["index"],
            timestamp=datetime.fromisoformat(mined["timestamp"]),
            transactions=mined["transactions"],
            previous_hash=mined["previous_hash"],
            nonce=mined["nonce"],
            hash=mined["hash"],
        )
        db.session.add(block)
        db.session.commit()
        return block

    def deploy_contract(self, contract: BaseVotingContract, creator_id: int):
        sc = SmartContract(
            contract_address=contract.contract_address,
            voting_id=contract.voting_id,
            creator_id=creator_id,
            contract_code=json_dumps(contract.to_dict())
        )
        db.session.add(sc)
        db.session.commit()

        self.contracts[contract.contract_address] = contract

        tx = {
            "type": "contract_deploy",
            "contract_address": contract.contract_address,
            "voting_id": contract.voting_id,
            "creator_id": creator_id,
            "contract_type": contract.__class__.__name__,
            "timestamp": now_ts()
        }
        self.add_block([tx])

    def execute_contract(self, contract_address: str, function_name: str, *args):
        if contract_address not in self.contracts:
            raise Exception(f"Контракт {contract_address} не найден")
        contract = self.contracts[contract_address]
        if not hasattr(contract, function_name):
            raise Exception(f"Метод {function_name} не найден в контракте")
        fn = getattr(contract, function_name)

        result = fn(*args)
        txs = []

        if function_name == "vote":
            voter_id, choice = args[0], args[1]
            txs.append({
                "type": "vote",
                "contract_address": contract_address,
                "voting_id": contract.voting_id,
                "voter_id": voter_id,
                "choice": choice,
                "result": result,
                "timestamp": now_ts()
            })
        elif function_name == "close_voting":
            caller_id = args[0] if args else None
            txs.append({
                "type": "close_voting",
                "contract_address": contract_address,
                "voting_id": contract.voting_id,
                "caller_id": caller_id,
                "result": result,
                "timestamp": now_ts()
            })
        else:
            txs.append({
                "type": "contract_execution",
                "contract_address": contract_address,
                "voting_id": contract.voting_id,
                "function": function_name,
                "args": list(args),
                "result": result,
                "timestamp": now_ts()
            })

        # сохраняем состояние контракта
        try:
            sc = SmartContract.query.filter_by(contract_address=contract_address).first()
            if sc:
                sc.contract_code = json_dumps(contract.to_dict())

            snap = ContractState.query.filter_by(
                contract_address=contract_address,
                voting_id=contract.voting_id
            ).first()
            if not snap:
                snap = ContractState(
                    contract_address=contract_address,
                    voting_id=contract.voting_id,
                    state_data=json_dumps(contract.to_dict()),
                    updated_at=datetime.now(timezone.utc)
                )
                db.session.add(snap)
            else:
                snap.state_data = json_dumps(contract.to_dict())
                snap.updated_at = datetime.now(timezone.utc)

            db.session.commit()
        except Exception as e:
            db.session.rollback()
            print(f"[WARN] Не сохранили состояние контракта {contract_address}: {e}")

        self.add_block(txs)
        return result


blockchain: Optional[Blockchain] = None


# ==========================
# Авто-закрытие timed голосований
# ==========================
def close_expired_votings_if_needed():
    now = time.time()
    active = Voting.query.filter_by(is_active=True).all()
    if not active:
        return
    for v in active:
        if not v.contract_address:
            continue
        sc = SmartContract.query.filter_by(contract_address=v.contract_address).first()
        if not sc:
            continue
        try:
            data = json.loads(sc.contract_code)
        except Exception:
            continue
        if (data.get("type") or "BaseVotingContract") != "TimedVotingContract":
            continue
        end_ts = float(data.get("end_ts", 0) or 0)
        if end_ts > 0 and now >= end_ts:
            try:
                blockchain.execute_contract(v.contract_address, "close_voting", v.creator_id)
                v.is_active = False
                db.session.commit()
            except Exception as e:
                db.session.rollback()
                print(f"[AUTO-CLOSE] Не удалось закрыть голосование #{v.id}: {e}")


# ==========================
# Инициализация БД и генезиса
# ==========================
def bootstrap():
    with app.app_context():
        db.create_all()

        if not Block.query.first():
            genesis = {
                "index": 0,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "transactions": json_dumps([{"type": "genesis", "timestamp": now_ts()}]),
                "previous_hash": "0" * 64,
                "nonce": 0
            }
            h = sha256_hex(json_dumps(genesis))
            block = Block(
                index=0,
                timestamp=datetime.now(timezone.utc),
                transactions=genesis["transactions"],
                previous_hash=genesis["previous_hash"],
                nonce=0,
                hash=h
            )
            db.session.add(block)
            db.session.commit()

        # Админ
        if not User.query.filter_by(username="admin").first():
            admin_password = generate_strong_password(18)

            u = User(username="admin", wallet_id=sha256_hex("admin")[:40])
            u.role = "admin"
            u.set_password(admin_password)
            db.session.add(u)
            db.session.commit()

            print("\n" + "=" * 60)
            print("[BOOTSTRAP] Создан пользователь admin")
            print("[BOOTSTRAP] Логин: admin")
            print(f"[BOOTSTRAP] Пароль: {admin_password}")
            print("[BOOTSTRAP] Сохраните пароль и смените его после входа.")
            print("=" * 60 + "\n")

        global blockchain
        blockchain = Blockchain(difficulty_prefix=app.config.get("POW_DIFFICULTY_PREFIX", "0000"))

        for sc in SmartContract.query.all():
            try:
                data = json.loads(sc.contract_code)
                cobj = parse_contract_dict(data)
                blockchain.contracts[sc.contract_address] = cobj
            except Exception as e:
                print(f"[WARN] Не удалось загрузить контракт {sc.contract_address}: {e}")

bootstrap()


# ==========================
# Админ-панель
# ==========================
@app.route("/admin/users")
@login_required
def admin_users():
    if not is_admin():
        flash("Доступ только для администратора.", "error")
        return redirect(url_for("index"))

    users = User.query.order_by(User.id.asc()).all()
    users_data = []


    for u in users:
        secret = getattr(u, "two_factor_secret", None) or ""
        users_data.append({
            "id": u.id,
            "username": u.username,
            "wallet": u.wallet_id,
            "twofa_enabled": bool(secret),
            "twofa_mask": mask_totp_secret(secret) if secret else "",
            "role": u.role,
            "is_blocked": u.is_blocked,
        })

    return render_template("admin_users.html", users=users_data)


# Отдаём полный TOTP секрет ТОЛЬКО по запросу и ТОЛЬКО админу
@app.get("/admin/users/<int:user_id>/2fa/secret")
@login_required
def admin_get_2fa_secret(user_id: int):
    if not is_admin():
        abort(403)

    u = User.query.get_or_404(user_id)
    secret = getattr(u, "two_factor_secret", None) or ""
    return jsonify({
        "ok": True,
        "user_id": u.id,
        "username": u.username,
        "secret": secret
    })


@app.route("/admin/users/<int:user_id>/reset-2fa", methods=["POST"])
@login_required
def admin_reset_2fa(user_id: int):
    if not is_admin():
        flash("Доступ только для администратора.", "error")
        return redirect(url_for("index"))

    user = User.query.get_or_404(user_id)

    new_secret = pyotp.random_base32()
    user.two_factor_secret = new_secret
    db.session.commit()

    flash(f"Секрет 2FA для пользователя {user.username} был сброшен.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/toggle-block", methods=["POST"])
@login_required
def admin_toggle_block(user_id: int):
    if not is_admin():
        flash("Доступ только для администратора.", "error")
        return redirect(url_for("index"))

    user = User.query.get_or_404(user_id)
    # Не даём заблокировать самого себя последнего админа
    if user.id == current_user.id and user.role == "admin":
        flash("Нельзя заблокировать самого себя как администратора.", "error")
        return redirect(url_for("admin_users"))

    user.is_blocked = not user.is_blocked
    db.session.commit()
    flash(f"Пользователь {user.username} теперь {'заблокирован' if user.is_blocked else 'активен'}.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/set-role", methods=["POST"])
@login_required
def admin_set_role(user_id: int):
    if not is_admin():
        flash("Доступ только для администратора.", "error")
        return redirect(url_for("index"))

    user = User.query.get_or_404(user_id)
    new_role = request.form.get("role", "user")
    if new_role not in ("admin", "user"):
        flash("Недопустимая роль.", "error")
        return redirect(url_for("admin_users"))

    # Нельзя снять роль admin с себя, если ты один
    if user.id == current_user.id and user.role == "admin" and new_role != "admin":
        others = User.query.filter(User.id != current_user.id, User.role == "admin").count()
        if others == 0:
            flash("Нельзя лишить себя роли администратора, если это единственный админ.", "error")
            return redirect(url_for("admin_users"))

    user.role = new_role
    db.session.commit()
    flash(f"Роль пользователя {user.username} изменена на {new_role}.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/activity")
@login_required
def admin_user_activity(user_id: int):
    if not is_admin():
        flash("Доступ только для администратора.", "error")
        return redirect(url_for("index"))

    user = User.query.get_or_404(user_id)

    votes = (
        Vote.query.filter_by(voter_id=user.id)
        .order_by(Vote.timestamp.desc())
        .all()
    )

    voting_ids = {v.voting_id for v in votes}
    votings = Voting.query.filter(Voting.id.in_(voting_ids)).all() if voting_ids else []
    votings_map = {v.id: v for v in votings}

    messages = (
        ChatMessage.query.filter_by(user_id=user.id)
        .order_by(ChatMessage.timestamp.desc())
        .limit(100)
        .all()
    )

    return render_template(
        "admin_user_activity.html",
        user=user,
        votes=votes,
        votings=votings_map,
        messages=messages,
    )


# ==========================
# Логин/регистрация + 2FA
# ==========================
login_manager = LoginManager(app)
login_manager.login_view = "login"

@login_manager.user_loader
def load_user(user_id: str):
    return db.session.get(User, int(user_id))


@app.route("/")
def index():
    return redirect(url_for("all_votings") if current_user.is_authenticated else url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm", "")

        errors = []
        if len(username) < 3:
            errors.append("Имя пользователя должно быть не менее 3 символов.")
        errors.extend(validate_password_strength(password))
        if password != confirm:
            errors.append("Пароли не совпадают.")
        if User.query.filter_by(username=username).first():
            errors.append("Пользователь с таким именем уже существует.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html")

        u = User(username=username, wallet_id=sha256_hex(username)[:40])
        u.set_password(password)
        if not u.two_factor_secret:
            u.two_factor_secret = pyotp.random_base32()
        db.session.add(u)
        db.session.commit()

        totp = pyotp.TOTP(u.two_factor_secret)
        otpauth_uri = totp.provisioning_uri(name=f"BlockVote:{u.username}", issuer_name="BlockVote")
        qr_data_url = generate_totp_qr_base64(otpauth_uri)

        flash("Пользователь создан. Отсканируйте QR-код в вашем приложении-аутентификаторе.", "success")
        return render_template("two_factor_setup.html", user=u, qr_data_url=qr_data_url, otpauth_uri=otpauth_uri)

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()

        if not user or not user.check_password(password):
            flash("Неверные имя пользователя или пароль", "error")
            return render_template("login.html")

        if user.is_blocked:
            flash("Учётная запись заблокирована. Обратитесь к администратору.", "error")
            return render_template("login.html")

        if not user.two_factor_secret:
            user.two_factor_secret = pyotp.random_base32()
            db.session.commit()

        session["2fa_user_id"] = user.id
        flash("Введите код из приложения-аутентификатора.", "info")
        return redirect(url_for("two_factor_verify"))

    return render_template("login.html")

@app.route("/two-factor", methods=["GET", "POST"])
def two_factor_verify():
    user_id = session.get("2fa_user_id")
    if not user_id:
        return redirect(url_for("login"))

    user = User.query.get(user_id)
    if not user:
        session.pop("2fa_user_id", None)
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        if user.verify_totp(code):
            session.pop("2fa_user_id", None)
            login_user(user)
            flash("Вход выполнен с двухфакторной аутентификацией.", "success")
            return redirect(url_for("all_votings"))
        else:
            flash("Неверный код аутентификации.", "error")

    return render_template("two_factor_verify.html", user=user)

@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("Вы вышли из системы.", "info")
    return redirect(url_for("login"))


# ==========================
# Чат
# ==========================
@app.route("/chat")
@login_required
def chat():
    msgs = ChatMessage.query.order_by(ChatMessage.timestamp.desc()).limit(100).all()
    user_ids = {m.user_id for m in msgs}
    users = User.query.filter(User.id.in_(user_ids)).all() if user_ids else []
    users_map = {u.id: {"username": u.username, "wallet": u.wallet_id} for u in users}
    return render_template("chat.html", messages=msgs, users=users_map)

@app.route("/api/chat/send", methods=["POST"])
@login_required
def api_chat_send():
    data = request.get_json(silent=True) or {}
    content = (data.get("content") or "").strip()
    if not content:
        return jsonify({"ok": False, "error": "empty"}), 400

    msg = ChatMessage(user_id=current_user.id, content=content)
    db.session.add(msg)
    db.session.commit()

    event = {
        "kind": "plain",
        "user_id": current_user.id,
        "username": current_user.username,
        "wallet": current_user.wallet_id,
        "content": msg.content,
        "timestamp": int(msg.timestamp.timestamp()) if hasattr(msg.timestamp, "timestamp") else int(time.time()),
    }
    _chat_publish(event)
    return jsonify({"ok": True, "message": event})

@app.route("/api/chat/stream")
@login_required
def api_chat_stream():
    def event_stream():
        q = Queue()
        _chat_subscribers.add(q)
        try:
            while True:
                item = q.get()
                yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
        finally:
            _chat_subscribers.discard(q)

    resp = Response(stream_with_context(event_stream()), mimetype="text/event-stream")
    resp.headers["Cache-Control"] = "no-cache"
    return resp


# ==========================
# Голосования
# ==========================
@app.route("/votings")
@login_required
def all_votings():
    votings = Voting.query.order_by(Voting.created_at.desc()).all()
    items = []
    now_epoch = int(time.time())

    for v in votings:
        meta = get_contract_meta(v.contract_address) if v.contract_address else {
            "type": "BaseVotingContract", "is_timed": False, "start_ts": 0, "end_ts": 0
        }
        items.append({"voting": v, "meta": meta})

    creator_ids = {v.creator_id for v in votings}
    creators = User.query.filter(User.id.in_(creator_ids)).all() if creator_ids else []
    creators_map = {u.id: {"username": u.username, "wallet": u.wallet_id} for u in creators}

    return render_template("all_votings.html", items=items, now_epoch=now_epoch, creators=creators_map)

@app.route("/voting/create", methods=["GET", "POST"])
@login_required
def create_voting():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        options_raw = request.form.get("options", "").strip()
        contract_type = request.form.get("contract_type", "base")

        if not title or not options_raw:
            flash("Название и варианты обязательны", "error")
            return render_template("create_voting.html")

        options = [o.strip() for o in options_raw.split("\n") if o.strip()]
        if len(options) < 2:
            flash("Нужно минимум два варианта", "error")
            return render_template("create_voting.html")

        voting = Voting(
            title=title,
            description=description,
            options=json_dumps(options),
            creator_id=current_user.id,
            is_active=True
        )
        db.session.add(voting)
        db.session.commit()

        if contract_type == "timed":
            start_dt = request.form.get("start_dt", "")
            end_dt   = request.form.get("end_dt", "")
            start_ts = parse_local_dt_to_epoch(start_dt) or parse_local_dt_to_epoch(request.form.get("start_ts", ""))
            end_ts   = parse_local_dt_to_epoch(end_dt)   or parse_local_dt_to_epoch(request.form.get("end_ts", ""))

            contract = TimedVotingContract(
                voting_id=voting.id,
                creator_id=current_user.id,
                options=options,
                start_ts=start_ts,
                end_ts=end_ts
            )
        else:
            contract = BaseVotingContract(
                voting_id=voting.id,
                creator_id=current_user.id,
                options=options
            )

        voting.contract_address = contract.contract_address
        db.session.commit()

        blockchain.deploy_contract(contract, creator_id=current_user.id)

        text = f"Создано голосование «{voting.title}». Перейти к голосованию: {url_for('vote', voting_id=voting.id)}"
        msg = ChatMessage(user_id=current_user.id, content=text)
        db.session.add(msg)
        db.session.commit()

        event = {
            "kind": "voting_created",
            "user_id": current_user.id,
            "username": current_user.username,
            "wallet": current_user.wallet_id,
            "content": text,
            "timestamp": int(msg.timestamp.timestamp()) if hasattr(msg.timestamp, "timestamp") else int(time.time()),
            "voting_id": voting.id,
            "voting_title": voting.title,
            "vote_url": url_for("vote", voting_id=voting.id),
            "results_url": url_for("results", voting_id=voting.id)
        }
        _chat_publish(event)

        flash("Голосование создано", "success")
        return redirect(url_for("all_votings"))

    return render_template("create_voting.html")

@app.route("/voting/<int:voting_id>", methods=["GET", "POST"])
@login_required
def vote(voting_id: int):
    voting = Voting.query.get_or_404(voting_id)
    options = json.loads(voting.options)

    if request.method == "POST":
        choice = request.form.get("choice")
        if not voting.is_active:
            flash("Голосование уже закрыто", "error")
            return redirect(url_for("vote", voting_id=voting_id))
        if choice not in options:
            flash("Неверный вариант", "error")
            return redirect(url_for("vote", voting_id=voting_id))

        try:
            tx_hash = blockchain.execute_contract(voting.contract_address, "vote", current_user.id, choice)
            vote_obj = Vote(voting_id=voting.id, voter_id=current_user.id, choice=choice, tx_hash=tx_hash)
            db.session.add(vote_obj)
            db.session.commit()
            flash("Голос учтён", "success")
        except Exception as e:
            flash(str(e), "error")

        return redirect(url_for("vote", voting_id=voting_id))

    tallies = _get_tallies_for_voting(voting)
    meta = get_contract_meta(voting.contract_address) if voting.contract_address else {
        "type": "BaseVotingContract", "is_timed": False, "start_ts": 0, "end_ts": 0
    }
    now_epoch = int(time.time())
    return render_template("vote.html", voting=voting, options=options, tallies=tallies, meta=meta, now_epoch=now_epoch)

@app.route("/voting/<int:voting_id>/close", methods=["POST"])
@login_required
def close_voting(voting_id: int):
    voting = Voting.query.get_or_404(voting_id)
    if voting.creator_id != current_user.id:
        flash("Только создатель может закрыть голосование", "error")
        return redirect(url_for("vote", voting_id=voting_id))
    if not voting.is_active:
        flash("Голосование уже закрыто", "info")
        return redirect(url_for("vote", voting_id=voting_id))

    try:
        blockchain.execute_contract(voting.contract_address, "close_voting", current_user.id)
        voting.is_active = False
        db.session.commit()
        flash("Голосование закрыто", "success")
    except Exception as e:
        flash(str(e), "error")

    return redirect(url_for("results", voting_id=voting_id))

@app.route("/results/<int:voting_id>")
@login_required
def results(voting_id: int):
    voting = Voting.query.get_or_404(voting_id)
    tallies = _get_tallies_for_voting(voting)
    votes = Vote.query.filter_by(voting_id=voting.id).order_by(Vote.timestamp.desc()).all()

    uids = {v.voter_id for v in votes}
    users = User.query.filter(User.id.in_(uids)).all() if uids else []
    users_map = {u.id: {"username": u.username, "wallet": u.wallet_id} for u in users}

    meta = get_contract_meta(voting.contract_address) if voting.contract_address else {
        "type": "BaseVotingContract", "is_timed": False, "start_ts": 0, "end_ts": 0
    }
    now_epoch = int(time.time())

    return render_template("results.html", voting=voting, tallies=tallies, votes=votes,
                           users=users_map, meta=meta, now_epoch=now_epoch)

def _get_tallies_for_voting(voting: Voting) -> Dict[str, int]:
    snap = ContractState.query.filter_by(contract_address=voting.contract_address, voting_id=voting.id).first()
    if snap:
        try:
            d = json.loads(snap.state_data)
            return d.get("votes", {})
        except Exception:
            pass
    options = json.loads(voting.options)
    agg = {o: 0 for o in options}
    for v in Vote.query.filter_by(voting_id=voting.id).all():
        if v.choice in agg:
            agg[v.choice] += 1
    return agg


# ==========================
# Блокчейн: страница + экспорт
# ==========================
@app.route("/blockchain")
@login_required
def view_blockchain():
    blocks = Block.query.order_by(Block.index.asc()).all()
    parsed = []
    total_txs = 0
    parse_errors = 0
    seen_ids = set()

    for b in blocks:
        ts = b.timestamp
        try:
            txs = json.loads(b.transactions) if isinstance(b.transactions, str) else b.transactions
            if isinstance(txs, str):
                txs = json.loads(txs)
            if not isinstance(txs, list):
                txs = []
        except Exception:
            txs = []
            parse_errors += 1

        for tx in txs:
            for k in ("voter_id", "creator_id", "caller_id"):
                if isinstance(tx, dict) and k in tx and tx[k] is not None:
                    try:
                        seen_ids.add(int(tx[k]))
                    except Exception:
                        pass

        total_txs += len(txs)
        parsed.append({
            "index": b.index,
            "timestamp": ts,
            "transactions": txs,
            "previous_hash": b.previous_hash,
            "nonce": b.nonce,
            "hash": b.hash
        })

    users = User.query.filter(User.id.in_(seen_ids)).all() if seen_ids else []
    users_map = {u.id: {"username": u.username, "wallet": u.wallet_id} for u in users}
    chain_stats = {"blocks": len(blocks), "transactions": total_txs, "parse_errors": parse_errors}
    return render_template("blockchain.html", blocks=parsed, chain_stats=chain_stats, users=users_map)

@app.route("/api/blockchain/export", methods=["GET"])
@login_required
def export_chain():
    blocks = Block.query.order_by(Block.index.asc()).all()
    out = []
    for b in blocks:
        try:
            txs = json.loads(b.transactions) if isinstance(b.transactions, str) else b.transactions
        except Exception:
            txs = []
        out.append({
            "index": b.index,
            "timestamp_iso": (b.timestamp.astimezone(timezone.utc).isoformat()
                              if hasattr(b.timestamp, "astimezone") else str(b.timestamp)),
            "timestamp_epoch": int(b.timestamp.timestamp()) if hasattr(b.timestamp, "timestamp") else None,
            "previous_hash": b.previous_hash,
            "nonce": b.nonce,
            "hash": b.hash,
            "transactions": txs,
        })

    payload = {
        "network": "BlockVote-local",
        "exported_at": int(time.time()),
        "difficulty_prefix": app.config.get("POW_DIFFICULTY_PREFIX", "0000"),
        "blocks_count": len(out),
        "blocks": out,
    }

    fname = f"blockvote_chain_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    data = json.dumps(payload, ensure_ascii=False, indent=2)
    resp = Response(data, mimetype="application/json; charset=utf-8")
    resp.headers["Content-Disposition"] = f"attachment; filename={fname}"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ==========================
# WebRTC: общая комната (mesh)
# ==========================
_webrtc_global = {
    "next_id": 1,
    "participants": {},   # client_id -> {"queue": deque(), "joined_at": epoch}
}

@app.route("/videochat")
@login_required
def videochat_page():
    return render_template("videochat.html")

@app.route("/webrtc/global/register", methods=["POST"])
@login_required
def webrtc_global_register():
    g = _webrtc_global
    my_id = g["next_id"]
    g["next_id"] += 1
    g["participants"][my_id] = {"queue": deque(), "joined_at": int(time.time())}

    peers = [pid for pid in g["participants"].keys() if pid != my_id]
    for pid in peers:
        p = g["participants"].get(pid)
        if p:
            p["queue"].append({"type": "peer_joined", "from": my_id})

    return jsonify({"ok": True, "client_id": my_id, "peers": peers})

@app.route("/webrtc/global/leave/<int:client_id>", methods=["POST"])
@login_required
def webrtc_global_leave(client_id):
    g = _webrtc_global
    if client_id in g["participants"]:
        del g["participants"][client_id]
        for pid, p in list(g["participants"].items()):
            p["queue"].append({"type": "peer_left", "from": client_id})
    return jsonify({"ok": True})

@app.route("/webrtc/global/send/<int:to_id>", methods=["POST"])
@login_required
def webrtc_global_send(to_id):
    g = _webrtc_global
    if to_id not in g["participants"]:
        return jsonify({"ok": False, "error": "recipient_not_found"}), 404
    msg = request.get_json(force=True) or {}
    g["participants"][to_id]["queue"].append(msg)
    return jsonify({"ok": True})

@app.route("/webrtc/global/poll/<int:client_id>", methods=["GET"])
@login_required
def webrtc_global_poll(client_id):
    g = _webrtc_global
    if client_id not in g["participants"]:
        return jsonify({"ok": False, "error": "not_registered"}), 404

    q = g["participants"][client_id]["queue"]
    if q:
        out = list(q); q.clear()
        return jsonify({"ok": True, "messages": out})

    end = time.time() + 25
    while time.time() < end:
        if q:
            out = list(q); q.clear()
            return jsonify({"ok": True, "messages": out})
        time.sleep(0.3)

    return jsonify({"ok": True, "messages": []})


# ==========================
@app.context_processor
def inject_time_helpers():
    return dict(timedelta=timedelta)

@app.before_request
def _auto_close_hook():
    try:
        close_expired_votings_if_needed()
    except Exception as e:
        print(f"[AUTO-CLOSE] Ошибка фоновой проверки: {e}")


# ==========================
# Постоянный локальный HTTPS
# ==========================
def ensure_certificate(cert_dir="certs", cert_file="cert.pem", key_file="key.pem"):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.backends import default_backend
    import ipaddress
    import socket

    os.makedirs(cert_dir, exist_ok=True)
    cert_path = os.path.join(cert_dir, cert_file)
    key_path  = os.path.join(cert_dir, key_file)

    if os.path.exists(cert_path) and os.path.exists(key_path):
        print(f"[HTTPS] Используется существующий сертификат: {cert_path}")
        return cert_path, key_path

    print("[HTTPS] Генерируется новый самоподписанный сертификат...")

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

    hostname = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(hostname)
    except Exception:
        local_ip = "127.0.0.1"

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"RU"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"Moscow"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"Moscow"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"BlockVote Local"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"localhost"),
    ])

    san_list = [
        x509.DNSName(u"localhost"),
        x509.DNSName(hostname),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
    ]
    try:
        san_list.append(x509.IPAddress(ipaddress.IPv4Address(local_ip)))
    except Exception:
        pass

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
        .sign(key, hashes.SHA256(), default_backend())
    )

    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print(f"[HTTPS] Сертификат создан: {cert_path}")
    return cert_path, key_path


# ==========================
# Запуск
# ==========================
if __name__ == "__main__":
    cert_path, key_path = ensure_certificate()
    print("[SERVER] HTTPS: https://localhost:5000")
    app.run(host="0.0.0.0", port=5000, ssl_context=(cert_path, key_path), debug=True)
