import base64
import hashlib
import json
import math
import os
import random
import threading
import time
import uuid
from datetime import datetime
from flask import (
    Flask,
    jsonify,
    make_response,
    render_template_string,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-to-a-random-secret-key")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 最大5MB（負荷軽減のため調整）

# ブラウザのタブ名
BROWSER_TITLE = "コミュニティ案内所"
# 画面上の見出し・ヘッダー名
BOARD_TITLE = "コミュニティ案内所"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", BASE_DIR)
os.makedirs(DATA_DIR, exist_ok=True)

UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
CATEGORIES_FILE = os.path.join(BASE_DIR, "categories.json")
SITE_STATE_FILE = os.path.join(BASE_DIR, "site_state.json")
BANNED_USERS_FILE = os.path.join(BASE_DIR, "banned_users.json")
DEVICE_IDS_FILE = os.path.join(BASE_DIR, "device_ids.json")
USER_STATS_FILE = os.path.join(DATA_DIR, "user_stats.json")

DEVICE_COOKIE_NAME = "board_device_id"
NUMERIC_ID_COOKIE_NAME = "board_numeric_id"
ACTIVE_WINDOW_SECONDS = int(os.environ.get("ACTIVE_WINDOW_SECONDS", "60"))
POST_COOLDOWN_SECONDS = int(os.environ.get("POST_COOLDOWN_SECONDS", "300"))  # 5分
STATS_SAVE_MIN_INTERVAL = float(os.environ.get("STATS_SAVE_MIN_INTERVAL", "15.0"))

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}
ALLOWED_TYPES = ("LINE", "Discord")
ALLOWED_CATEGORIES = ("宣伝", "イベント")
ALLOWED_SORT_ORDERS = ("newest", "oldest")
DEFAULT_PROMO_SUBCATEGORIES = ["雑談", "喧嘩論争", "ゲーム"]
DEFAULT_EVENT_SUBCATEGORIES = ["歌", "声", "顔", "大喜利", "喧嘩凸", "ゲーム"]
DEFAULT_PAUSE_MESSAGE = "現在、管理者によりウェブサイトの利用が一時停止されています。再開までしばらくお待ちください。"
DEFAULT_BAN_MESSAGE = "管理者によりアカウントの利用が停止（垢バン）されています。"

RAW_ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "私は猿です")
ADMIN_PASSWORD_HASH = generate_password_hash(RAW_ADMIN_PASSWORD)

_STATS_LOCK = threading.Lock()
_ACTIVE_VISITORS: dict[str, float] = {}
_LAST_STATS_SAVE_TS = 0.0
_STATS_DIRTY = False

_COOLDOWN_LOCK = threading.Lock()
_LAST_POST_TIMES: dict[str, float] = {}


def _write_json_atomic(filepath: str, payload) -> None:
    tmp_path = f"{filepath}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, filepath)
    except OSError:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def load_user_stats():
    default_stats = {
        "total_users": 0,
        "known_users": [],
        "updated_at": "",
    }
    if os.path.isfile(USER_STATS_FILE):
        try:
            with open(USER_STATS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                known = [str(x).strip() for x in (data.get("known_users") or []) if str(x).strip()]
                known = list(dict.fromkeys(known))
                raw_total = data.get("total_users", len(known))
                try:
                    total = max(int(raw_total), len(known))
                except (TypeError, ValueError):
                    total = len(known)
                return {
                    "total_users": total,
                    "known_users": known,
                    "updated_at": str(data.get("updated_at") or "").strip(),
                }
        except Exception:
            pass
    return default_stats


def save_user_stats(stats_dict) -> None:
    _write_json_atomic(USER_STATS_FILE, stats_dict)


user_stats = load_user_stats()


def _flush_user_stats_locked(now_ts: float, force: bool = False) -> None:
    global _LAST_STATS_SAVE_TS, _STATS_DIRTY
    if not _STATS_DIRTY:
        return
    if not force and (now_ts - _LAST_STATS_SAVE_TS) < STATS_SAVE_MIN_INTERVAL:
        return
    save_user_stats(user_stats)
    _LAST_STATS_SAVE_TS = now_ts
    _STATS_DIRTY = False


def flush_user_stats_if_needed(force: bool = True) -> None:
    with _STATS_LOCK:
        _flush_user_stats_locked(time.time(), force=force)


def _visitor_key() -> str:
    dev = (
        request.cookies.get(DEVICE_COOKIE_NAME)
        or request.form.get("client_device_id")
        or request.args.get("client_device_id")
        or ""
    ).strip()
    num = (
        request.cookies.get(NUMERIC_ID_COOKIE_NAME)
        or request.form.get("client_numeric_id")
        or request.args.get("client_numeric_id")
        or ""
    ).strip()
    if num.isdigit() and len(num) == 8:
        return f"num:{num}"
    if dev:
        return f"dev:{dev}"
    ua = (request.headers.get("User-Agent") or "").strip()
    ip = (request.remote_addr or "").strip()
    return "anon:" + hashlib.sha256(f"{ip}|{ua}".encode("utf-8")).hexdigest()[:24]


def _post_cooldown_keys(dev_id: str = "", num_id: str = "", author_name: str = "") -> list[str]:
    keys: list[str] = []
    if num_id and num_id.isdigit() and len(num_id) == 8:
        keys.append(f"num:{num_id}")
    if dev_id:
        keys.append(f"dev:{dev_id}")
    norm_name = (author_name or "").strip().lower()
    if norm_name:
        keys.append("name:" + hashlib.sha256(norm_name.encode("utf-8")).hexdigest()[:24])
    vkey = _visitor_key()
    if vkey:
        keys.append(vkey)
    return list(dict.fromkeys(keys))


def get_remaining_post_cooldown(dev_id: str = "", num_id: str = "", author_name: str = "") -> int:
    if POST_COOLDOWN_SECONDS <= 0:
        return 0
    now_ts = time.time()
    cutoff = now_ts - max(POST_COOLDOWN_SECONDS * 2, 3600)
    keys = _post_cooldown_keys(dev_id=dev_id, num_id=num_id, author_name=author_name)
    max_rem = 0
    with _COOLDOWN_LOCK:
        stale = [k for k, ts in _LAST_POST_TIMES.items() if ts < cutoff]
        for k in stale:
            del _LAST_POST_TIMES[k]
        for k in keys:
            last_ts = _LAST_POST_TIMES.get(k)
            if last_ts is not None:
                rem = int(math.ceil(POST_COOLDOWN_SECONDS - (now_ts - last_ts)))
                if rem > max_rem:
                    max_rem = rem
    return max(0, max_rem)


def record_post_cooldown(dev_id: str = "", num_id: str = "", author_name: str = "") -> None:
    if POST_COOLDOWN_SECONDS <= 0:
        return
    now_ts = time.time()
    keys = _post_cooldown_keys(dev_id=dev_id, num_id=num_id, author_name=author_name)
    with _COOLDOWN_LOCK:
        for k in keys:
            _LAST_POST_TIMES[k] = now_ts


def format_cooldown_remaining(seconds: int) -> str:
    mins, secs = divmod(max(0, int(seconds)), 60)
    if mins > 0 and secs > 0:
        return f"{mins}分{secs}秒"
    if mins > 0:
        return f"{mins}分"
    return f"{secs}秒"


def _prune_expired_visitors_locked(now_ts: float) -> None:
    cutoff = now_ts - ACTIVE_WINDOW_SECONDS
    expired = [k for k, ts in _ACTIVE_VISITORS.items() if ts < cutoff]
    for k in expired:
        del _ACTIVE_VISITORS[k]


def record_user_activity(count_unique: bool = True, is_active_now: bool = True) -> dict:
    global _STATS_DIRTY
    now_ts = time.time()
    vkey = _visitor_key()

    with _STATS_LOCK:
        _prune_expired_visitors_locked(now_ts)
        if is_active_now:
            _ACTIVE_VISITORS[vkey] = now_ts
        else:
            _ACTIVE_VISITORS.pop(vkey, None)
        active_count = len(_ACTIVE_VISITORS)

        known_list = list(user_stats.get("known_users") or [])
        known_set = set(known_list)
        if count_unique and vkey not in known_set:
            known_list.append(vkey)
            user_stats["known_users"] = known_list
            user_stats["total_users"] = max(int(user_stats.get("total_users") or 0) + 1, len(known_list))
            user_stats["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M")
            _STATS_DIRTY = True
            _flush_user_stats_locked(now_ts, force=False)
        else:
            user_stats["total_users"] = max(int(user_stats.get("total_users") or 0), len(known_list))
            _flush_user_stats_locked(now_ts, force=False)

        total_count = int(user_stats.get("total_users") or 0)

    return {
        "total_users": total_count,
        "active_users": active_count,
        "updated_at": user_stats.get("updated_at") or "",
    }


def mark_visitor_inactive() -> int:
    now_ts = time.time()
    vkey = _visitor_key()
    with _STATS_LOCK:
        _prune_expired_visitors_locked(now_ts)
        _ACTIVE_VISITORS.pop(vkey, None)
        _flush_user_stats_locked(now_ts, force=False)
        return len(_ACTIVE_VISITORS)


def get_user_counts() -> dict:
    now_ts = time.time()
    with _STATS_LOCK:
        _prune_expired_visitors_locked(now_ts)
        _flush_user_stats_locked(now_ts, force=False)
        active_count = len(_ACTIVE_VISITORS)
        known_list = list(user_stats.get("known_users") or [])
        total_count = max(int(user_stats.get("total_users") or 0), len(known_list))
    return {
        "total_users": total_count,
        "active_users": active_count,
        "updated_at": user_stats.get("updated_at") or "",
    }


def load_site_state():
    state = {
        "paused": False,
        "pause_message": DEFAULT_PAUSE_MESSAGE,
        "announcement": "",
        "announcement_updated_at": "",
        "announcement_id": 0,
    }
    if os.path.isfile(SITE_STATE_FILE):
        try:
            with open(SITE_STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                state["paused"] = bool(data.get("paused", False))
                msg = str(data.get("pause_message") or "").strip()
                if msg:
                    state["pause_message"] = msg
                ann = str(data.get("announcement") or "").strip()
                state["announcement"] = ann
                state["announcement_updated_at"] = str(data.get("announcement_updated_at") or "").strip()
                try:
                    state["announcement_id"] = int(data.get("announcement_id", 0))
                except (TypeError, ValueError):
                    state["announcement_id"] = 1 if ann else 0
        except Exception:
            pass
    return state


def save_site_state(state):
    _write_json_atomic(SITE_STATE_FILE, state)


site_state = load_site_state()


def load_banned_users():
    if os.path.isfile(BANNED_USERS_FILE):
        try:
            with open(BANNED_USERS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                cleaned = []
                for entry in data:
                    if isinstance(entry, dict) and str(entry.get("id") or "").strip():
                        cleaned.append({
                            "id": str(entry["id"]).strip(),
                            "name": str(entry.get("name") or "").strip(),
                            "device_id": str(entry.get("device_id") or "").strip(),
                            "numeric_id": str(entry.get("numeric_id") or "").strip(),
                            "reason": str(entry.get("reason") or "").strip(),
                            "banned_at": str(entry.get("banned_at") or "").strip(),
                        })
                return cleaned
        except Exception:
            pass
    return []


def save_banned_users(ban_list):
    _write_json_atomic(BANNED_USERS_FILE, ban_list)


banned_users = load_banned_users()


def load_device_id_map():
    if os.path.isfile(DEVICE_IDS_FILE):
        try:
            with open(DEVICE_IDS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                cleaned = {}
                used_nums = set()
                for key, val in data.items():
                    k = str(key or "").strip()
                    v = str(val or "").strip()
                    if k and len(k) <= 128 and v.isdigit() and len(v) == 8 and v not in used_nums:
                        cleaned[k] = v
                        used_nums.add(v)
                return cleaned
        except Exception:
            pass
    return {}


def save_device_id_map(id_map):
    _write_json_atomic(DEVICE_IDS_FILE, id_map)


device_id_map = load_device_id_map()


def generate_unique_8digit_id() -> str:
    used = set(device_id_map.values())
    for b in banned_users:
        if b.get("numeric_id"):
            used.add(b["numeric_id"])
    for _ in range(10000):
        candidate = f"{random.randint(10000000, 99999999)}"
        if candidate not in used:
            return candidate
    for num in range(10000000, 100000000):
        candidate = str(num)
        if candidate not in used:
            return candidate
    return f"{random.randint(10000000, 99999999)}"


def get_device_fingerprint_key() -> str:
    ua = (request.headers.get("User-Agent") or "").strip()
    lang = (request.headers.get("Accept-Language") or "").strip()
    ip = (request.remote_addr or "").strip()
    raw = f"{ip}|{ua}|{lang}"
    if not ua and not ip:
        return ""
    return "fp_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def get_current_device_id() -> str:
    raw = (request.cookies.get(DEVICE_COOKIE_NAME) or "").strip()
    if raw and len(raw) <= 64:
        return raw
    form_dev = (request.form.get("client_device_id") or "").strip()
    if form_dev and len(form_dev) <= 64:
        return form_dev
    return ""


def get_or_create_numeric_id(device_id: str) -> str:
    cookie_num = (request.cookies.get(NUMERIC_ID_COOKIE_NAME) or "").strip()
    form_num = (request.form.get("client_numeric_id") or "").strip()
    candidate_num = cookie_num if (cookie_num.isdigit() and len(cookie_num) == 8) else (
        form_num if (form_num.isdigit() and len(form_num) == 8) else ""
    )

    if device_id and device_id in device_id_map:
        num_id = device_id_map[device_id]
        fp_key = get_device_fingerprint_key()
        if fp_key and fp_key not in device_id_map:
            device_id_map[fp_key] = num_id
            save_device_id_map(device_id_map)
        return num_id

    fp_key = get_device_fingerprint_key()
    if fp_key and fp_key in device_id_map:
        num_id = device_id_map[fp_key]
        if device_id:
            device_id_map[device_id] = num_id
            save_device_id_map(device_id_map)
        return num_id

    if candidate_num and candidate_num not in device_id_map.values():
        if device_id:
            device_id_map[device_id] = candidate_num
        if fp_key:
            device_id_map[fp_key] = candidate_num
        save_device_id_map(device_id_map)
        return candidate_num

    new_num_id = generate_unique_8digit_id()
    if device_id:
        device_id_map[device_id] = new_num_id
    if fp_key:
        device_id_map[fp_key] = new_num_id
    save_device_id_map(device_id_map)
    return new_num_id


def find_ban_entry(author_name: str = "", device_id: str = "", numeric_id: str = ""):
    norm_name = (author_name or "").strip().lower()
    norm_dev = (device_id or "").strip()
    norm_num = (numeric_id or "").strip()
    for b in banned_users:
        if norm_num and b.get("numeric_id") and b["numeric_id"] == norm_num:
            return b
        if norm_dev and b.get("device_id") and b["device_id"] == norm_dev:
            return b
        if norm_name and b.get("name") and b["name"].strip().lower() == norm_name:
            return b
    return None


def is_admin() -> bool:
    return bool(session.get("is_admin"))


def is_user_banned(author_name: str = "") -> bool:
    if is_admin():
        return False
    dev_id = get_current_device_id()
    fp_key = get_device_fingerprint_key()
    num_id = (
        device_id_map.get(dev_id, "")
        or (device_id_map.get(fp_key, "") if fp_key else "")
        or (request.form.get("client_numeric_id") or "").strip()
    )
    check_name = (
        (author_name or "").strip()
        or (request.form.get("author_name") or "").strip()
        or (request.args.get("author_name") or "").strip()
    )
    return find_ban_entry(author_name=check_name, device_id=dev_id, numeric_id=num_id) is not None


def is_site_paused() -> bool:
    return bool(site_state.get("paused"))


def load_categories():
    promo = list(DEFAULT_PROMO_SUBCATEGORIES)
    event = list(DEFAULT_EVENT_SUBCATEGORIES)
    if os.path.isfile(CATEGORIES_FILE):
        try:
            with open(CATEGORIES_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data.get("宣伝"), list) and data["宣伝"]:
                promo = [str(x).strip() for x in data["宣伝"] if str(x).strip()]
            if isinstance(data.get("イベント"), list) and data["イベント"]:
                event = [str(x).strip() for x in data["イベント"] if str(x).strip()]
        except Exception:
            pass
    return {"宣伝": list(dict.fromkeys(promo)), "イベント": list(dict.fromkeys(event))}


def save_categories(cat_map):
    _write_json_atomic(CATEGORIES_FILE, cat_map)


categories_by_item = load_categories()


def get_promo_subcategories():
    return tuple(categories_by_item["宣伝"])


def get_event_subcategories():
    return tuple(categories_by_item["イベント"])


def get_all_subcategories():
    return tuple(dict.fromkeys(categories_by_item["宣伝"] + categories_by_item["イベント"]))


def allowed_file(filename: str) -> bool:
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def is_safe_http_url(url: str) -> bool:
    lowered = url.strip().lower()
    return lowered.startswith("https://") or lowered.startswith("http://")


def save_icon_file(file_storage, cropped_data_url: str = "") -> str:
    if cropped_data_url and cropped_data_url.startswith("data:image/png;base64,"):
        b64_part = cropped_data_url.split(",", 1)[1]
        try:
            raw_bytes = base64.b64decode(b64_part, validate=True)
        except Exception:
            return "__INVALID__"
        if not raw_bytes or len(raw_bytes) > 1 * 1024 * 1024:
            return "__INVALID__"
        safe_name = secure_filename(f"{uuid.uuid4().hex}.png")
        with open(os.path.join(UPLOAD_FOLDER, safe_name), "wb") as f:
            f.write(raw_bytes)
        return safe_name

    if not file_storage or not file_storage.filename:
        return ""
    if not allowed_file(file_storage.filename):
        return "__INVALID__"
    ext = file_storage.filename.rsplit(".", 1)[1].lower()
    unique_name = f"{uuid.uuid4().hex}.{ext}"
    safe_name = secure_filename(unique_name)
    file_storage.save(os.path.join(UPLOAD_FOLDER, safe_name))
    return safe_name


next_post_id = 1
posts = []

next_report_id = 1
reports = []


def find_post(post_id: int):
    for p in posts:
        if p["id"] == post_id:
            return p
    return None


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M")


def find_matching_posts(target_name: str = "", target_numeric_id: str = ""):
    norm_name = (target_name or "").strip().lower()
    norm_num = (target_numeric_id or "").strip()
    if not norm_name and not norm_num:
        return []
    matched = []
    for p in posts:
        p_name = (p.get("author_name") or "").strip().lower()
        p_num = (p.get("author_numeric_id") or "").strip()
        name_match = bool(norm_name and p_name == norm_name)
        num_match = bool(norm_num and p_num == norm_num)
        if name_match or num_match:
            matched.append(p)
    matched.sort(key=lambda p: (p.get("created_at") or "", p["id"]), reverse=True)
    return matched


def get_filtered_posts(
    selected_service="all",
    selected_item="all",
    selected_category_filter="all",
    sort_order="newest",
    search_query="",
    ban_target_name="",
    ban_target_numeric_id="",
):
    all_subcats = get_all_subcategories()
    if selected_service not in ("all", *ALLOWED_TYPES):
        selected_service = "all"
    if selected_item not in ("all", *ALLOWED_CATEGORIES):
        selected_item = "all"
    if selected_category_filter not in ("all", *all_subcats):
        selected_category_filter = "all"
    if sort_order not in ALLOWED_SORT_ORDERS:
        sort_order = "newest"

    norm_ban_name = (ban_target_name or "").strip().lower()
    norm_ban_num = (ban_target_numeric_id or "").strip()
    query = (search_query or "").strip().lower()

    filtered_posts = []
    for p in posts:
        if norm_ban_name or norm_ban_num:
            name_ok = bool(norm_ban_name and (p.get("author_name") or "").strip().lower() == norm_ban_name)
            num_ok = bool(norm_ban_num and (p.get("author_numeric_id") or "").strip() == norm_ban_num)
            if not (name_ok or num_ok):
                continue
        if selected_service != "all" and p["type"] != selected_service:
            continue
        if selected_item != "all" and p["category"] != selected_item:
            continue
        if selected_category_filter != "all" and p.get("subcategory") != selected_category_filter:
            continue
        if query:
            haystack = " ".join([
                str(p.get("title") or ""),
                str(p.get("desc") or ""),
                str(p.get("author_name") or ""),
                str(p.get("author_numeric_id") or ""),
                str(p.get("subcategory") or ""),
                str(p.get("type") or ""),
                str(p.get("category") or ""),
                str(p.get("created_at") or ""),
            ]).lower()
            if query not in haystack:
                continue
        filtered_posts.append(p)

    is_newest = sort_order == "newest"
    filtered_posts.sort(key=lambda p: (p["updated_at"], p["id"]), reverse=is_newest)
    return filtered_posts, selected_service, selected_item, selected_category_filter, sort_order


POSTS_LIST_FRAGMENT = """
  {% if posts %}
    {% for post in posts %}
      <div class="card">
        <div class="author-row">
          {% if post.icon_filename %}
            <img src="{{ url_for('uploaded_icon', filename=post.icon_filename) }}" alt="{{ post.author_name }}のアイコン" class="avatar" loading="lazy" decoding="async">
          {% else %}
            <span class="avatar-fallback">{{ post.author_name[:1] if post.author_name else "?" }}</span>
          {% endif %}
          <div>
            <div>
              <strong>{{ post.author_name }}</strong>
              {% if post.author_numeric_id %}
                <span class="user-id-badge">ID: {{ post.author_numeric_id }}</span>
              {% endif %}
            </div>
            <div class="meta">
              投稿: {{ post.created_at }}
              {% if post.updated_at and post.updated_at != post.created_at %}
                / 更新: {{ post.updated_at }}
              {% endif %}
            </div>
          </div>
        </div>

        <span class="badge-community">{{ post.type }}</span>
        {% if post.category == "イベント" %}
          <span class="badge-event">イベント</span>
        {% else %}
          <span class="badge-promo">宣伝</span>
        {% endif %}
        {% if post.subcategory %}
          <span class="badge-subcat">{{ post.subcategory }}</span>
        {% endif %}
        <strong>{{ post.title }}</strong>
        {% if is_admin and post.reports|length > 0 %}
          <span style="color:#c92a2a; font-weight:bold;">(通報 {{ post.reports|length }}件)</span>
        {% endif %}

        {% if post.category == "イベント" %}
          <div class="event-box">
            <div><strong>カテゴリー:</strong> {{ post.subcategory }}</div>
            <div><strong>開催日:</strong> {{ post.event_date }}</div>
            <div><strong>時間:</strong> {{ post.event_time }}</div>
          </div>
        {% endif %}

        <p style="margin: 6px 0;">{{ post.desc }}</p>
        <a href="{{ post.url }}" target="_blank" rel="noopener noreferrer">参加リンクはこちら</a><br>

        <form method="POST" action="{{ url_for('bump_post', post_id=post.id) }}" class="inline-form">
          <button type="submit" class="update-btn">更新</button>
        </form>

        <form method="POST" action="{{ url_for('report_post', post_id=post.id) }}" class="inline-form">
          <input type="text" name="reason" placeholder="通報理由 (例: 詐欺・スパム・無関係)" required style="width:240px; display:inline-block;">
          <button type="submit" class="warn-btn">通報する</button>
        </form>

        {% if is_admin %}
          <form method="POST" action="{{ url_for('delete_post', post_id=post.id) }}" class="inline-form" onsubmit="return confirm('この投稿を削除しますか?');">
            <button type="submit" class="danger-btn">削除 (管理者)</button>
          </form>
        {% endif %}
      </div>
    {% endfor %}
  {% elif total_posts == 0 %}
    <p>投稿なし</p>
  {% else %}
    <p>該当する投稿はありません。</p>
  {% endif %}
"""

HTML = """<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{ browser_title }}</title>
<style>
html, body {
  scroll-behavior: auto !important;
  overscroll-behavior: none !important;
  overflow-anchor: none !important;
}
*, *::before, *::after {
  scroll-behavior: auto !important;
  animation-duration: 0.001ms !important;
  animation-iteration-count: 1 !important;
  transition-duration: 0.001ms !important;
}
button, [role="button"], a, input[type="button"], input[type="submit"] {
  -webkit-tap-highlight-color: transparent !important;
  touch-action: manipulation !important;
  transform: none !important;
}
button:active, [role="button"]:active, a:active,
button:focus, [role="button"]:focus, a:focus {
  transform: none !important;
}

body { font-family: sans-serif; max-width: 820px; margin: 24px auto; padding: 0 16px; line-height: 1.6; }
.topbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: nowrap; gap: 10px; background: #f4f6f8; padding: 10px 14px; border-radius: 6px; margin-bottom: 18px; }
.topbar-title { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.admin-actions { display: inline-flex; align-items: center; gap: 6px; flex-wrap: nowrap; flex-shrink: 0; }
.admin-logout-btn { padding: 4px 10px; border-radius: 4px; border: 1px solid #6c757d; background: #fff; color: #333; font-size: 12px; cursor: pointer; white-space: nowrap; }
.pause-banner { border: 1px solid #f5c2c7; background: #fff5f5; color: #842029; border-radius: 8px; padding: 18px; margin: 16px 0; }
.preview-bar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; background: #fff3cd; border: 1px solid #ffda6a; color: #664d03; border-radius: 8px; padding: 10px 14px; margin-bottom: 14px; font-size: 13px; }
.ban-banner { border: 1px solid #f5c2c7; background: #fff5f5; color: #842029; border-radius: 8px; padding: 18px; margin: 16px 0; }
.title-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.title-row h1 { margin: 0; }
.online-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  font-size: 12px;
  line-height: 1.3;
  border-radius: 999px;
  border: 1px solid #a3cfbb;
  background: #d1e7dd;
  color: #0f5132;
  font-weight: bold;
}
.online-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: #198754;
}

.mailbox-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  font-size: 12px;
  line-height: 1.3;
  border-radius: 999px;
  border: 1px solid #0d6efd;
  background: #eef6ff;
  color: #0a58ca;
  font-weight: bold;
  cursor: pointer;
}
.mailbox-btn.active {
  background: #0d6efd;
  color: #fff;
}
.mailbox-btn.glowing {
  background: #ffe066;
  border-color: #d97706;
  color: #3d2c00;
}
.unread-dot {
  display: none;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: #dc3545;
}
.mailbox-btn.glowing .unread-dot {
  display: inline-block;
}

.mailbox-box {
  border: 1px solid #9ec5fe;
  background: #f0f7ff;
  border-radius: 8px;
  padding: 12px 14px;
  margin: 10px 0 14px;
  font-size: 14px;
}
.mailbox-time {
  font-size: 12px;
  color: #495057;
  margin-bottom: 6px;
}
.mailbox-body {
  white-space: pre-wrap;
}
.notice-textarea { width: 100%; max-width: 520px; min-height: 76px; padding: 8px; box-sizing: border-box; font-family: inherit; font-size: 14px; line-height: 1.5; border-radius: 6px; border: 1px solid #bbb; }
.card { border: 1px solid #ccc; border-radius: 8px; margin: 12px 0; padding: 14px; }
.admin-panel { border: 1px solid #86b7fe; background: #f8fbff; border-radius: 8px; padding: 14px; margin-bottom: 18px; }
.admin-menu-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
.admin-menu-btns { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.admin-menu-item-btn { display: inline-block; padding: 5px 12px; border-radius: 6px; border: 1px solid #0d6efd; background: #fff; color: #0d6efd; font-size: 13px; font-weight: bold; cursor: pointer; text-decoration: none; line-height: 1.4; }
.admin-menu-item-btn.active { background: #0d6efd; color: #fff; }
.admin-drawer { margin-top: 12px; padding-top: 12px; border-top: 1px solid #cfe2ff; }
.stats-grid { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; margin-bottom: 8px; }
.stat-card { background: #fff; border: 1px solid #cfe2ff; border-radius: 6px; padding: 8px 14px; font-size: 14px; }
.ban-list { margin-top: 10px; display: flex; flex-direction: column; gap: 8px; }
.ban-item { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; background: #fff; border: 1px solid #f5c2c7; border-radius: 6px; padding: 8px 12px; font-size: 13px; }
.ban-preview-box { margin-top: 8px; margin-bottom: 10px; padding: 10px 12px; border-radius: 6px; border: 1px solid #cfe2ff; background: #fff; font-size: 13px; }
.ban-preview-item { padding: 6px 0; border-top: 1px dashed #dee2e6; }
.ban-preview-item:first-child { border-top: none; padding-top: 0; }
.filter-active-bar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; background: #eef6ff; border: 1px solid #9ec5fe; color: #084298; border-radius: 6px; padding: 8px 12px; margin-bottom: 12px; font-size: 13px; }
.cat-manage-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 10px; }
.cat-manage-row input[type="text"], .cat-manage-row select { width: auto; max-width: 200px; }
.cat-chip-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
.cat-chip { display: inline-flex; align-items: center; gap: 6px; background: #fff; border: 1px solid #ccc; border-radius: 999px; padding: 3px 10px; font-size: 13px; }
.cat-chip button { border: none; background: transparent; color: #dc3545; font-weight: bold; cursor: pointer; padding: 0 2px; font-size: 14px; line-height: 1; }
.author-row { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }
.user-id-badge { display: inline-block; font-size: 11px; font-family: monospace; color: #495057; background: #e9ecef; padding: 1px 6px; border-radius: 4px; margin-left: 4px; }
.avatar { width: 42px; height: 42px; border-radius: 50%; object-fit: cover; border: 1px solid #bbb; background: #eef2f6; flex-shrink: 0; }
.avatar-fallback { width: 42px; height: 42px; border-radius: 50%; border: 1px solid #bbb; background: #e9ecef; color: #495057; display: inline-flex; align-items: center; justify-content: center; font-weight: bold; font-size: 16px; flex-shrink: 0; }
.meta { font-size: 12px; color: #666; }
.msg { padding: 10px 14px; border-radius: 6px; background: #eef6ff; border: 1px solid #9ec5fe; margin-bottom: 14px; }
.err { padding: 10px 14px; border-radius: 6px; background: #fff0f0; border: 1px solid #f5c2c7; color: #842029; margin-bottom: 14px; }
.row { margin-bottom: 10px; }
input[type="text"], input[type="url"], input[type="date"], input[type="time"], select { width: 100%; max-width: 460px; padding: 6px; box-sizing: border-box; }
.cat-btn-group { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 6px; max-width: 460px; }
.cat-choice-btn { padding: 6px 14px; border-radius: 999px; border: 1px solid #0d6efd; background: #fff; color: #0d6efd; font-size: 14px; cursor: pointer; }
.cat-choice-btn.active { background: #0d6efd; color: #fff; font-weight: bold; }
.event-fields { display: none; border-left: 3px solid #0d6efd; background: #f8fbff; padding: 10px 12px; border-radius: 6px; margin-bottom: 12px; max-width: 460px; box-sizing: border-box; }
.event-box { background: #f8fbff; border: 1px solid #cfe2ff; border-radius: 6px; padding: 8px 10px; margin: 8px 0; font-size: 13px; }
.badge-community { display: inline-block; font-size: 11px; font-weight: bold; color: #198754; background: #d1e7dd; padding: 2px 7px; border-radius: 4px; margin-right: 4px; }
.badge-promo { display: inline-block; font-size: 11px; font-weight: bold; color: #495057; background: #e9ecef; padding: 2px 7px; border-radius: 4px; margin-right: 4px; }
.badge-event { display: inline-block; font-size: 11px; font-weight: bold; color: #084298; background: #cfe2ff; padding: 2px 7px; border-radius: 4px; margin-right: 4px; }
.badge-subcat { display: inline-block; font-size: 11px; font-weight: bold; color: #664d03; background: #fff3cd; padding: 2px 7px; border-radius: 4px; margin-right: 4px; }
.list-controls { background: #f8f9fa; border: 1px solid #dee2e6; border-radius: 8px; padding: 12px; margin-bottom: 14px; }
.control-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; font-size: 14px; }
.control-group:last-child { margin-bottom: 0; }
.control-label { font-weight: bold; min-width: 112px; font-size: 13px; color: #333; }
.subcat-filter-row { display: flex; align-items: flex-start; gap: 8px; flex-wrap: wrap; margin-top: -2px; margin-bottom: 10px; padding: 8px 10px; background: #eef6ff; border: 1px solid #cfe2ff; border-radius: 6px; font-size: 13px; }
.subcat-filter-btns { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; flex: 1; }
.subcat-filter-link { padding: 3px 10px; border-radius: 999px; border: 1px solid #86b7fe; text-decoration: none; color: #084298; background: #fff; font-size: 13px; }
.subcat-filter-link.active { background: #0d6efd; color: #fff; border-color: #0d6efd; font-weight: bold; }
.filter-link { padding: 3px 10px; border-radius: 999px; border: 1px solid #ccc; text-decoration: none; color: #333; background: #fff; }
.filter-link.active { background: #0d6efd; color: #fff; border-color: #0d6efd; font-weight: bold; }
.search-bar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
.search-bar input[type="text"] { max-width: 280px; }
.search-bar select { width: auto; max-width: 180px; }
.inline-form { display: inline-block; margin-top: 8px; margin-right: 12px; }
.update-btn { background: #198754; color: #fff; border: none; padding: 5px 10px; border-radius: 4px; cursor: pointer; }
.danger-btn { background: #dc3545; color: #fff; border: none; padding: 5px 10px; border-radius: 4px; cursor: pointer; }
.warn-btn { background: #fd7e14; color: #fff; border: none; padding: 4px 8px; border-radius: 4px; cursor: pointer; }
.sub-btn { background: #6c757d; color: #fff; border: none; padding: 4px 8px; border-radius: 4px; cursor: pointer; font-size: 12px; text-decoration: none; display: inline-block; }
.done-btn { background: #0d6efd; color: #fff; border: none; padding: 5px 10px; border-radius: 4px; cursor: pointer; font-size: 13px; }
.cropper-box { display: none; border: 1px solid #ccc; background: #fafafa; padding: 12px; border-radius: 8px; margin-top: 8px; max-width: 460px; }
#cropCanvas { width: 260px; height: 260px; max-width: 100%; border-radius: 50%; border: 2px solid #0d6efd; background: #222; touch-action: none; cursor: grab; display: block; margin: 0 auto; }
#cropCanvas:active { cursor: grabbing; }
.crop-controls { margin-top: 10px; display: flex; flex-direction: column; gap: 8px; }
.crop-controls label { font-size: 13px; }
.crop-controls input[type="range"] { width: 100%; }
.crop-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.mini-icon-box { display: none; align-items: center; gap: 10px; border: 1px solid #d0d7de; background: #f8f9fa; padding: 8px 12px; border-radius: 8px; margin-top: 8px; max-width: 460px; }
.mini-icon-img { width: 42px; height: 42px; border-radius: 50%; object-fit: cover; border: 1px solid #bbb; flex-shrink: 0; }
.saved-badge { display: none; font-size: 12px; color: #0f5132; background: #d1e7dd; padding: 3px 8px; border-radius: 4px; margin-left: 6px; }
table { width: 100%; border-collapse: collapse; margin-top: 10px; }
th, td { border: 1px solid #ccc; padding: 8px; text-align: left; font-size: 14px; }
</style>
<script>
(function() {
  if ("scrollRestoration" in history) {
    history.scrollRestoration = "manual";
  }
  const origScrollTo = window.scrollTo.bind(window);
  const origScrollBy = window.scrollBy.bind(window);
  window.scrollTo = function(x, y) {
    if (typeof x === "object" && x !== null) {
      return origScrollTo({ left: x.left ?? window.scrollX, top: x.top ?? window.scrollY, behavior: "auto" });
    }
    return origScrollTo(x ?? window.scrollX, y ?? window.scrollY);
  };
  window.scrollBy = function(x, y) {
    if (typeof x === "object" && x !== null) {
      return origScrollBy({ left: x.left ?? 0, top: x.top ?? 0, behavior: "auto" });
    }
    return origScrollBy(x ?? 0, y ?? 0);
  };
  Element.prototype.scrollIntoView = function() {};

  const SCROLL_STORAGE_KEY = "board_saved_scroll_pos_v1";
  const SCROLL_MAX_AGE_MS = 10000;

  function saveScrollPosition() {
    try {
      sessionStorage.setItem(SCROLL_STORAGE_KEY, JSON.stringify({
        x: window.scrollX || window.pageXOffset || 0,
        y: window.scrollY || window.pageYOffset || 0,
        ts: Date.now()
      }));
    } catch (e) {}
  }

  function restoreScrollPosition() {
    try {
      const raw = sessionStorage.getItem(SCROLL_STORAGE_KEY);
      if (!raw) return;
      const data = JSON.parse(raw);
      sessionStorage.removeItem(SCROLL_STORAGE_KEY);
      if (!data || typeof data.y !== "number") return;
      if (typeof data.ts === "number" && Date.now() - data.ts > SCROLL_MAX_AGE_MS) return;
      const targetX = typeof data.x === "number" ? data.x : 0;
      const targetY = Math.max(0, data.y);
      requestAnimationFrame(function() {
        origScrollTo(targetX, targetY);
        setTimeout(function() {
          origScrollTo(targetX, targetY);
        }, 30);
      });
    } catch (e) {}
  }

  document.addEventListener("click", function(e) {
    const linkOrBtn = e.target.closest("a, button, [role='button']");
    if (!linkOrBtn) return;
    const href = linkOrBtn.getAttribute("href");
    if (href === "#" || (href && href.startsWith("#"))) {
      e.preventDefault();
      return;
    }
    if (linkOrBtn.classList.contains("filter-link") || linkOrBtn.classList.contains("subcat-filter-link")) {
      saveScrollPosition();
    }
  }, { passive: false });

  document.addEventListener("submit", function() {
    saveScrollPosition();
  }, { passive: true });

  window.addEventListener("pagehide", saveScrollPosition);
  window.addEventListener("DOMContentLoaded", restoreScrollPosition);
  window.addEventListener("load", restoreScrollPosition);
})();
</script>
</head>
<body>
<div class="topbar">
  <div class="topbar-title">
    <strong><a href="{{ url_for('index') }}" style="text-decoration:none; color:inherit;">{{ board_title }}</a></strong>
  </div>
  <div class="admin-actions">
    {% if is_admin %}
      <form method="POST" action="{{ url_for('logout') }}" style="display:inline; margin:0;">
        <button type="submit" class="admin-logout-btn">ログアウト</button>
      </form>
    {% else %}
      <a href="{{ url_for('login') }}">管理者ログイン</a>
    {% endif %}
  </div>
</div>

{% if message %}
  <div class="msg">{{ message }}</div>
{% endif %}
{% if error %}
  <div class="err">{{ error }}</div>
{% endif %}

{% if mode == "login" %}
  <h2>管理者ログイン</h2>
  <p>パスワードは記号・全角文字・絵文字などほとんどの文字を入力できます。</p>
  <form method="POST" action="{{ url_for('login') }}">
    <div class="row">
      <label>管理者パスワード:<br>
      <input type="text" name="password" required autocomplete="off"></label>
    </div>
    <button type="submit">ログイン</button>
    <a href="{{ url_for('index') }}" style="margin-left: 10px;">掲示板に戻る</a>
  </form>

{% elif (site_paused and not is_admin) or (is_admin and preview_pause) %}
  {% if is_admin and preview_pause %}
    <div class="preview-bar">
      <span><strong>プレビュー中:</strong> 一般ユーザーに表示される一時停止画面です。</span>
      <a href="{{ url_for('index', active_admin_panel='pause') }}" class="admin-menu-item-btn active">プレビューを終了</a>
    </div>
  {% endif %}
  <div class="title-row">
    <h1>{{ board_title }}</h1>
    <span class="online-pill"><span class="online-dot"></span>現在利用中: <span id="publicActiveUsers">{{ active_users_count }}</span>人</span>
    <button type="button" id="toggleMailboxBtn" class="mailbox-btn" data-notice-id="{{ announcement_id }}">
      <span class="unread-dot"></span>メールボックス
    </button>
  </div>
  <div id="userMailboxBox" class="mailbox-box" style="display:none;">
    {% if announcement %}
      <div class="mailbox-time"><strong>受信日時:</strong> {{ announcement_updated_at }}</div>
      <div class="mailbox-body">{{ announcement }}</div>
    {% else %}
      <div class="meta">現在届いているお知らせはありません。</div>
    {% endif %}
  </div>
  <div class="pause-banner">
    <h2 style="margin-top:0;">利用一時停止中</h2>
    <p style="margin-bottom:0;">{{ pause_message }}</p>
  </div>

{% elif (user_banned and not is_admin) or (is_admin and preview_ban) %}
  {% if is_admin and preview_ban %}
    <div class="preview-bar">
      <span><strong>プレビュー中:</strong> 垢バン対象利用者に表示される案内画面です。</span>
      <a href="{{ url_for('index', active_admin_panel='ban') }}" class="admin-menu-item-btn active">プレビューを終了</a>
    </div>
  {% endif %}
  <div class="title-row">
    <h1>{{ board_title }}</h1>
    <span class="online-pill"><span class="online-dot"></span>現在利用中: <span id="publicActiveUsers">{{ active_users_count }}</span>人</span>
    <button type="button" id="toggleMailboxBtn" class="mailbox-btn" data-notice-id="{{ announcement_id }}">
      <span class="unread-dot"></span>メールボックス
    </button>
  </div>
  <div id="userMailboxBox" class="mailbox-box" style="display:none;">
    {% if announcement %}
      <div class="mailbox-time"><strong>受信日時:</strong> {{ announcement_updated_at }}</div>
      <div class="mailbox-body">{{ announcement }}</div>
    {% else %}
      <div class="meta">現在届いているお知らせはありません。</div>
    {% endif %}
  </div>
  <div class="ban-banner">
    <h2 style="margin-top:0;">アカウント利用停止中（垢バン）</h2>
    <p style="margin-bottom:0;">{{ ban_message }}</p>
    {% if is_admin and preview_ban %}
      <div class="meta" style="color:#842029; margin-top:8px;">理由: 管理者プレビュー表示</div>
    {% elif active_ban and active_ban.reason %}
      <div class="meta" style="color:#842029; margin-top:8px;">理由: {{ active_ban.reason }}</div>
    {% endif %}
  </div>

{% elif mode == "reports" %}
  <h2>通報された投稿 (管理者専用)</h2>
  <p><a href="{{ url_for('index') }}">掲示板に戻る</a></p>
  {% if reports %}
    <table>
      <thead>
        <tr>
          <th>通報 ID</th>
          <th>通報日時</th>
          <th>利用者・投稿</th>
          <th>通報理由</th>
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        {% for r in reports %}
          <tr>
            <td>{{ r.id }}</td>
            <td>{{ r.created_at }}</td>
            <td>
              <div>
                <strong>{{ r.post_title }}</strong>
                {% if r.post_exists %}
                  [{{ r.post_type }} / {{ r.post_category }}{% if r.post_subcategory %} / {{ r.post_subcategory }}{% endif %}]
                {% else %}
                  <em>(削除済みの投稿: ID {{ r.post_id }})</em>
                {% endif %}
              </div>
              <div class="meta">
                投稿者: <strong>{{ r.post_author_name or "不明" }}</strong>
                {% if r.post_author_numeric_id %}
                  <span class="user-id-badge">ID: {{ r.post_author_numeric_id }}</span>
                {% endif %}
                {% if r.post_created_at %}
                  / 投稿日時: {{ r.post_created_at }}
                {% endif %}
              </div>
              {% if r.post_desc %}
                <div style="margin-top:4px; font-size:13px;">{{ r.post_desc }}</div>
              {% endif %}
              {% if r.post_url %}
                <div class="meta"><a href="{{ r.post_url }}" target="_blank" rel="noopener noreferrer">{{ r.post_url }}</a></div>
              {% endif %}
            </td>
            <td>{{ r.reason }}</td>
            <td>
              {% if r.post_exists %}
                <form method="POST" action="{{ url_for('delete_post', post_id=r.post_id) }}" style="display:inline;" onsubmit="return confirm('この投稿を削除しますか?');">
                  <button type="submit" class="danger-btn">投稿を削除</button>
                </form>
              {% endif %}
              <form method="POST" action="{{ url_for('dismiss_report', report_id=r.id) }}" style="display:inline;">
                <button type="submit">とじる</button>
              </form>
            </td>
          </tr>
        {% endfor %}
      </tbody>
    </table>
  {% else %}
    <p>現在、通報された投稿はありません。</p>
  {% endif %}

{% else %}
  <div class="title-row">
    <h1>{{ board_title }}</h1>
    <span class="online-pill"><span class="online-dot"></span>現在利用中: <span id="publicActiveUsers">{{ active_users_count }}</span>人</span>
    <button type="button" id="toggleMailboxBtn" class="mailbox-btn" data-notice-id="{{ announcement_id }}">
      <span class="unread-dot"></span>メールボックス
    </button>
  </div>
  <div id="userMailboxBox" class="mailbox-box" style="display:none;">
    {% if announcement %}
      <div class="mailbox-time"><strong>受信日時:</strong> {{ announcement_updated_at }}</div>
      <div class="mailbox-body">{{ announcement }}</div>
    {% else %}
      <div class="meta">現在届いているお知らせはありません。</div>
    {% endif %}
  </div>
  <p class="meta">メールアドレス不要です。名前と丸枠アイコンはこの端末に自動保存され、次回からも使えます。連投は5分間のクールタイムがあります。</p>

  {% if is_admin %}
    <div class="admin-panel">
      <div class="admin-menu-header">
        <strong>管理者メニュー{% if site_paused %}（一般ユーザー利用一時停止中）{% endif %}</strong>
        <div class="admin-menu-btns">
          <button type="button" id="openUsersStatsBtn" class="admin-menu-item-btn {% if active_admin_panel == 'users' %}active{% endif %}">累計利用者数 (<span id="adminHeaderTotalUsers">{{ total_users_count }}</span>人)</button>
          <button type="button" id="openAddCategoryBtn" class="admin-menu-item-btn {% if active_admin_panel == 'category' %}active{% endif %}">カテゴリーの追加</button>
          <button type="button" id="openAnnouncementBtn" class="admin-menu-item-btn {% if active_admin_panel == 'announcement' %}active{% endif %}">お知らせ</button>
          <button type="button" id="openPausePanelBtn" class="admin-menu-item-btn {% if active_admin_panel == 'pause' %}active{% endif %}">利用一時停止</button>
          <button type="button" id="openBanPanelBtn" class="admin-menu-item-btn {% if active_admin_panel == 'ban' %}active{% endif %}">垢バン ({{ banned_users|length }})</button>
          <a href="{{ url_for('view_reports') }}" class="admin-menu-item-btn {% if mode == 'reports' %}active{% endif %}">通報された投稿 ({{ reports|length }})</a>
        </div>
      </div>

      <div id="adminUsersDrawer" class="admin-drawer" style="{% if active_admin_panel != 'users' %}display:none;{% endif %}">
        <div class="stats-grid">
          <div class="stat-card">
            累計利用者数（アプデ後も保持）: <strong id="adminTotalUsersValue">{{ total_users_count }}</strong> 人
          </div>
          <button type="button" id="refreshUserStatsBtn" class="done-btn">累計人数を更新</button>
        </div>
        <div class="meta">
          保存ファイル: <code>{{ user_stats_file }}</code>{% if user_stats_updated_at %} / 最終更新: {{ user_stats_updated_at }}{% endif %}
        </div>
      </div>

      <div id="adminCatDrawer" class="admin-drawer" style="{% if active_admin_panel != 'category' %}display:none;{% endif %}">
        <form method="POST" action="{{ url_for('add_category') }}" class="cat-manage-row">
          <select name="target_item" aria-label="追加先の項目">
            <option value="宣伝">宣伝カテゴリー</option>
            <option value="イベント">イベントカテゴリー</option>
          </select>
          <input type="text" name="new_category" placeholder="新しいカテゴリー名" required>
          <button type="submit" class="done-btn">追加</button>
        </form>
        <div class="meta"><strong>宣伝:</strong></div>
        <div class="cat-chip-list">
          {% for c in promo_subcategories %}
            <span class="cat-chip">
              {{ c }}
              {% if promo_subcategories|length > 1 %}
                <form method="POST" action="{{ url_for('delete_category') }}" style="display:inline;">
                  <input type="hidden" name="target_item" value="宣伝">
                  <input type="hidden" name="category_name" value="{{ c }}">
                  <button type="submit" title="削除" aria-label="{{ c }}を削除">×</button>
                </form>
              {% endif %}
            </span>
          {% endfor %}
        </div>
        <div class="meta" style="margin-top:8px;"><strong>イベント:</strong></div>
        <div class="cat-chip-list">
          {% for c in event_subcategories %}
            <span class="cat-chip">
              {{ c }}
              {% if event_subcategories|length > 1 %}
                <form method="POST" action="{{ url_for('delete_category') }}" style="display:inline;">
                  <input type="hidden" name="target_item" value="イベント">
                  <input type="hidden" name="category_name" value="{{ c }}">
                  <button type="submit" title="削除" aria-label="{{ c }}を削除">×</button>
                </form>
              {% endif %}
            </span>
          {% endfor %}
        </div>
      </div>

      <div id="adminAnnouncementDrawer" class="admin-drawer" style="{% if active_admin_panel != 'announcement' %}display:none;{% endif %}">
        <form method="POST" action="{{ url_for('update_announcement') }}">
          <div class="row" style="margin-bottom:6px;">
            <label><strong>お知らせ内容</strong>{% if announcement_updated_at %} <span class="meta">(投稿日時: {{ announcement_updated_at }})</span>{% endif %}<br>
            <textarea name="announcement" class="notice-textarea" placeholder="利用者のメールボックスに届けるお知らせを入力してください">{{ announcement }}</textarea></label>
          </div>
          <div class="crop-actions">
            <button type="submit" class="done-btn">保存</button>
            {% if announcement %}
              <button type="submit" name="clear_announcement" value="1" class="sub-btn">削除</button>
            {% endif %}
          </div>
        </form>
      </div>

      <div id="adminPauseDrawer" class="admin-drawer" style="{% if active_admin_panel != 'pause' %}display:none;{% endif %}">
        <div class="cat-manage-row">
          <form method="POST" action="{{ url_for('toggle_site_pause') }}" style="display:inline; margin:0;">
            <input type="hidden" name="pause_message" value="{{ pause_message }}">
            <button type="submit" class="danger-btn">一時停止を実行する</button>
          </form>
          <form method="POST" action="{{ url_for('resume_site_pause') }}" style="display:inline; margin:0;">
            <button type="submit" class="update-btn">利用を再開する</button>
          </form>
          <a href="{{ url_for('index', preview_pause='1') }}" class="admin-menu-item-btn">一時停止画面をプレビュー</a>
          <span class="meta">現在の状態: <strong>{% if site_paused %}停止中{% else %}利用可能{% endif %}</strong></span>
        </div>
        <form method="POST" action="{{ url_for('toggle_site_pause') }}" class="cat-manage-row" style="margin-bottom:0;">
          <input type="hidden" name="save_message_only" value="1">
          <input type="text" name="pause_message" value="{{ pause_message }}" placeholder="停止中に表示する案内文" style="max-width:340px; width:100%;">
          <button type="submit" class="sub-btn">案内文を保存</button>
        </form>
      </div>

      <div id="adminBanDrawer" class="admin-drawer" style="{% if active_admin_panel != 'ban' %}display:none;{% endif %}">
        <form method="POST" action="{{ url_for('ban_user') }}" class="cat-manage-row">
          <input type="text" id="banNameInput" name="target_name" value="{{ ban_target_name }}" placeholder="利用者名" style="max-width:170px; width:100%;">
          <input type="text" id="banNumericIdInput" name="target_numeric_id" value="{{ ban_target_numeric_id }}" placeholder="8桁ID" maxlength="8" inputmode="numeric" style="max-width:130px; width:100%;">
          <input type="text" name="ban_reason" value="{{ ban_reason_draft }}" placeholder="垢バン理由（任意）" style="max-width:200px; width:100%;">
          <button type="submit" class="danger-btn">垢バンする</button>
          <a href="{{ url_for('index', preview_ban='1') }}" class="admin-menu-item-btn">垢バン画面をプレビュー</a>
        </form>
        <div class="cat-manage-row" style="margin-bottom:6px;">
          <button type="button" id="inspectBanUserPostsBtn" class="sub-btn">対象利用者の投稿を確認</button>
          {% if ban_target_name or ban_target_numeric_id %}
            <a href="{{ url_for('index', active_admin_panel='ban') }}" class="sub-btn">確認絞り込みを解除</a>
          {% endif %}
          <span id="banTargetPostsCount" class="meta">
            {% if ban_target_name or ban_target_numeric_id %}
              一致する投稿: <strong>{{ ban_matched_posts|length }}件</strong>
            {% else %}
              名前または8桁IDを入力すると一致する投稿を確認できます。
            {% endif %}
          </span>
        </div>
        <div id="banTargetPostsPreview" class="ban-preview-box" style="{% if not ban_matched_posts %}display:none;{% endif %}">
          {% if ban_matched_posts %}
            {% for mp in ban_matched_posts %}
              <div class="ban-preview-item">
                <div>
                  <strong>{{ mp.author_name }}</strong>
                  {% if mp.author_numeric_id %}<span class="user-id-badge">ID: {{ mp.author_numeric_id }}</span>{% endif %}
                  <span class="meta"> / 投稿: {{ mp.created_at }}</span>
                </div>
                <div><strong>{{ mp.title }}</strong> - {{ mp.desc }}</div>
              </div>
            {% endfor %}
          {% endif %}
        </div>
        {% if banned_users %}
          <form method="POST" action="{{ url_for('unban_all_users') }}" class="cat-manage-row" onsubmit="return confirm('登録されている垢バンをすべて解除しますか?');">
            <button type="submit" class="update-btn">垢バンを一括解除</button>
          </form>
        {% endif %}

        {% if banned_users %}
          <div class="ban-list">
            {% for b in banned_users %}
              <div class="ban-item">
                <div>
                  <strong>{% if b.name %}{{ b.name }}{% else %}(名前未指定){% endif %}</strong>
                  {% if b.numeric_id %}<span class="user-id-badge">ID: {{ b.numeric_id }}</span>{% endif %}
                  {% if b.reason %}<span class="meta"> / 理由: {{ b.reason }}</span>{% endif %}
                  {% if b.banned_at %}<div class="meta">登録日時: {{ b.banned_at }}</div>{% endif %}
                </div>
                <form method="POST" action="{{ url_for('unban_user') }}" style="display:inline; margin:0;">
                  <input type="hidden" name="ban_id" value="{{ b.id }}">
                  <button type="submit" class="update-btn">垢バン解除</button>
                </form>
              </div>
            {% endfor %}
          </div>
        {% else %}
          <p class="meta" style="margin-top:8px; margin-bottom:0;">現在、垢バン中の利用者はいません。</p>
        {% endif %}
      </div>
    </div>
  {% endif %}

  <form id="postForm" method="POST" action="{{ url_for('index') }}" enctype="multipart/form-data">
    <input type="hidden" id="clientDeviceIdInput" name="client_device_id" value="{{ device_id }}">
    <input type="hidden" id="clientNumericIdInput" name="client_numeric_id" value="{{ numeric_id }}">
    <div class="row">
      <label>名前 (ニックネーム・端末に自動保存):<br>
      <input type="text" id="authorNameInput" name="author_name" required placeholder="例: ゆうき"></label>
      {% if numeric_id %}
        <span class="user-id-badge" data-bound-numeric-id="{{ numeric_id }}">ID: {{ numeric_id }}</span>
      {% endif %}
      <span id="savedProfileBadge" class="saved-badge">端末に保存済み</span>
      <button type="button" id="clearProfileBtn" class="sub-btn" style="margin-left:6px;">端末の保存を消去</button>
    </div>

    <div class="row">
      <label>アイコン画像 (写真フォルダから選択・任意):<br>
      <input type="file" id="iconInput" name="icon" accept="image/*"></label>
      <div class="meta">対応形式: PNG/JPG/JPEG/GIF/WEBP・最大5MB (切り抜いたアイコンも端末に保存されます)</div>
      <input type="hidden" id="croppedIconData" name="cropped_icon">

      <div id="miniIconBox" class="mini-icon-box">
        <img id="miniIconImg" src="" alt="投稿一覧サイズのアイコン" class="mini-icon-img">
        <div style="flex: 1;">
          <div style="font-size: 13px; font-weight:bold;">アイコン決定済み（投稿一覧サイズ 42×42px）</div>
          <div class="crop-actions" style="margin-top:4px;">
            <button type="button" id="expandCropBtn" class="sub-btn">位置を調整</button>
            <button type="button" id="removeIconBtn" class="sub-btn">画像をはずす</button>
          </div>
        </div>
      </div>

      <div id="cropperBox" class="cropper-box">
        <div class="meta" style="margin-bottom: 6px; text-align:center;">
          1本指で位置移動、2本指のピンチまたはスライダーで拡大・縮小できます。「決定」で投稿一覧サイズに縮小されます
        </div>
        <canvas id="cropCanvas" width="260" height="260"></canvas>
        <div class="crop-controls">
          <label>拡大・縮小:
            <input type="range" id="zoomSlider" min="0.5" max="3" step="0.02" value="1">
          </label>
          <div class="crop-actions">
            <button type="button" id="shrinkCropBtn" class="done-btn">決定</button>
            <button type="button" id="resetCropBtn" class="sub-btn">位置をリセット</button>
          </div>
        </div>
      </div>
    </div>

    <div class="row">
      <label>LINE か Discord を選択:<br>
      <select id="typeSelect" name="type">
        <option value="">選択してください</option>
        <option value="LINE">LINE</option>
        <option value="Discord">Discord</option>
      </select></label>
    </div>

    <div id="categoryStep" class="row" style="display: none;">
      <label>宣伝かイベントを選択:<br>
      <select id="categorySelect" name="category">
        <option value="宣伝">宣伝</option>
        <option value="イベント">イベント</option>
      </select></label>
    </div>

    <div id="subcategoryStep" class="row" style="display: none;">
      <label>カテゴリーを選択:<br></label>
      <input type="hidden" id="subcategoryInput" name="subcategory">
      <div id="subcategoryButtons" class="cat-btn-group"></div>
    </div>

    <div id="eventFields" class="event-fields">
      <div class="row">
        <label>開催日:<br>
        <input type="date" id="eventDateInput" name="event_date"></label>
      </div>
      <div class="row" style="margin-bottom:0;">
        <label>時間:<br>
        <input type="time" id="eventTimeInput" name="event_time"></label>
      </div>
    </div>

    <div id="postDetailsFields" style="display: none;">
      <div class="row">
        <label>タイトル:<br>
        <input type="text" id="titleInput" name="title" required disabled></label>
      </div>
      <div class="row">
        <label>紹介文:<br>
        <input type="text" id="descInput" name="desc" required disabled></label>
      </div>
      <div class="row">
        <label>招待 URL:<br>
        <input type="url" id="urlInput" name="url" required placeholder="https://..." disabled></label>
      </div>
    </div>
    <button type="submit">投稿する</button>
  </form>

  <hr>
  <h2>投稿一覧</h2>

  {% if is_admin and (ban_target_name or ban_target_numeric_id) %}
    <div class="filter-active-bar">
      <span>
        <strong>垢バン対象利用者の投稿を表示中:</strong>
        {% if ban_target_name %}名前「{{ ban_target_name }}」{% endif %}
        {% if ban_target_numeric_id %}ID「{{ ban_target_numeric_id }}」{% endif %}
      </span>
      <a href="{{ url_for('index', active_admin_panel='ban') }}" class="sub-btn">すべて表示に戻す</a>
    </div>
  {% endif %}

  <form id="searchForm" method="GET" action="{{ url_for('index') }}" class="search-bar">
    <input type="hidden" id="searchServiceInput" name="service" value="{{ selected_service }}">
    <input type="hidden" id="searchItemInput" name="item" value="{{ selected_item }}">
    <input type="hidden" id="searchSortInput" name="sort" value="{{ sort_order }}">
    {% if is_admin and ban_target_name %}
      <input type="hidden" name="ban_target_name" value="{{ ban_target_name }}">
    {% endif %}
    {% if is_admin and ban_target_numeric_id %}
      <input type="hidden" name="ban_target_numeric_id" value="{{ ban_target_numeric_id }}">
    {% endif %}
    <select id="searchCategorySelect" name="category_filter" aria-label="カテゴリー検索">
      <option value="all" {% if selected_category_filter == 'all' %}selected{% endif %}>カテゴリー: すべて</option>
      {% for subcat in all_subcategories %}
        <option value="{{ subcat }}" {% if selected_category_filter == subcat %}selected{% endif %}>{{ subcat }}</option>
      {% endfor %}
    </select>
    <input type="text" id="searchQueryInput" name="q" value="{{ search_query }}" placeholder="タイトル・紹介文・名前・IDで検索">
    <button type="submit">検索</button>
    <button type="button" id="clearSearchBtn" class="sub-btn" style="{% if not search_query and selected_category_filter == 'all' %}display:none;{% endif %}">検索をクリア</button>
  </form>

  <div class="list-controls">
    <div class="control-group">
      <span class="control-label">使用するサービス</span>
      <a href="{{ url_for('index', service='all', item=selected_item, category_filter=selected_category_filter, sort=sort_order, q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="filter-link {% if selected_service == 'all' %}active{% endif %}">すべて</a>
      <a href="{{ url_for('index', service='LINE', item=selected_item, category_filter=selected_category_filter, sort=sort_order, q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="filter-link {% if selected_service == 'LINE' %}active{% endif %}">LINE</a>
      <a href="{{ url_for('index', service='Discord', item=selected_item, category_filter=selected_category_filter, sort=sort_order, q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="filter-link {% if selected_service == 'Discord' %}active{% endif %}">Discord</a>
    </div>

    <div class="control-group">
      <span class="control-label">探してる項目</span>
      <a href="{{ url_for('index', service=selected_service, item='all', category_filter='all', sort=sort_order, q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="filter-link {% if selected_item == 'all' %}active{% endif %}">すべて</a>
      <a href="{{ url_for('index', service=selected_service, item='宣伝', category_filter='all' if selected_category_filter not in promo_subcategories else selected_category_filter, sort=sort_order, q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="filter-link {% if selected_item == '宣伝' %}active{% endif %}">宣伝</a>
      <a href="{{ url_for('index', service=selected_service, item='イベント', category_filter='all' if selected_category_filter not in event_subcategories else selected_category_filter, sort=sort_order, q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="filter-link {% if selected_item == 'イベント' %}active{% endif %}">イベント</a>
    </div>

    {% if selected_item == '宣伝' %}
      <div class="subcat-filter-row">
        <span class="control-label">宣伝カテゴリー</span>
        <div class="subcat-filter-btns">
          <a href="{{ url_for('index', service=selected_service, item='宣伝', category_filter='all', sort=sort_order, q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="subcat-filter-link {% if selected_category_filter == 'all' %}active{% endif %}">すべて</a>
          {% for subcat in promo_subcategories %}
            <a href="{{ url_for('index', service=selected_service, item='宣伝', category_filter='all' if selected_category_filter == subcat else subcat, sort=sort_order, q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="subcat-filter-link {% if selected_category_filter == subcat %}active{% endif %}">{{ subcat }}</a>
          {% endfor %}
        </div>
      </div>
    {% elif selected_item == 'イベント' %}
      <div class="subcat-filter-row">
        <span class="control-label">イベントカテゴリー</span>
        <div class="subcat-filter-btns">
          <a href="{{ url_for('index', service=selected_service, item='イベント', category_filter='all', sort=sort_order, q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="subcat-filter-link {% if selected_category_filter == 'all' %}active{% endif %}">すべて</a>
          {% for subcat in event_subcategories %}
            <a href="{{ url_for('index', service=selected_service, item='イベント', category_filter='all' if selected_category_filter == subcat else subcat, sort=sort_order, q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="subcat-filter-link {% if selected_category_filter == subcat %}active{% endif %}">{{ subcat }}</a>
          {% endfor %}
        </div>
      </div>
    {% endif %}

    <div class="control-group">
      <span class="control-label">並び順</span>
      <a href="{{ url_for('index', service=selected_service, item=selected_item, category_filter=selected_category_filter, sort='newest', q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="filter-link {% if sort_order == 'newest' %}active{% endif %}">新しい順</a>
      <a href="{{ url_for('index', service=selected_service, item=selected_item, category_filter=selected_category_filter, sort='oldest', q=search_query, ban_target_name=ban_target_name if is_admin else '', ban_target_numeric_id=ban_target_numeric_id if is_admin else '') }}" class="filter-link {% if sort_order == 'oldest' %}active{% endif %}">古い順</a>
    </div>
  </div>

  <div id="postsListContainer">
    {{ posts_list_html|safe }}
  </div>

<script>
(function() {
  const STORAGE_DEVICE_ID_KEY = "board_device_id_v1";
  const STORAGE_NUMERIC_ID_KEY = "board_numeric_id_v1";
  const clientDeviceIdInput = document.getElementById("clientDeviceIdInput");
  const clientNumericIdInput = document.getElementById("clientNumericIdInput");

  (function bindDeviceIdStorage() {
    let devId = clientDeviceIdInput ? clientDeviceIdInput.value : "";
    let numId = clientNumericIdInput ? clientNumericIdInput.value : "";
    try {
      const storedDev = localStorage.getItem(STORAGE_DEVICE_ID_KEY);
      const storedNum = localStorage.getItem(STORAGE_NUMERIC_ID_KEY);
      if (storedDev && !devId) devId = storedDev;
      if (storedNum && /^\\d{8}$/.test(storedNum) && !numId) numId = storedNum;
      if (devId) localStorage.setItem(STORAGE_DEVICE_ID_KEY, devId);
      if (numId && /^\\d{8}$/.test(numId)) localStorage.setItem(STORAGE_NUMERIC_ID_KEY, numId);
    } catch (e) {}
    if (clientDeviceIdInput && devId) clientDeviceIdInput.value = devId;
    if (clientNumericIdInput && numId) clientNumericIdInput.value = numId;
    const badge = document.querySelector("[data-bound-numeric-id]");
    if (badge && numId) {
      badge.textContent = "ID: " + numId;
    }
  })();

  const READ_NOTICE_KEY = "board_read_announcement_id_v1";
  const toggleMailboxBtn = document.getElementById("toggleMailboxBtn");
  const userMailboxBox = document.getElementById("userMailboxBox");

  function syncMailboxGlow() {
    if (!toggleMailboxBtn) return;
    const noticeId = parseInt(toggleMailboxBtn.getAttribute("data-notice-id") || "0", 10);
    if (!noticeId) {
      toggleMailboxBtn.classList.remove("glowing");
      return;
    }
    let lastReadId = 0;
    try {
      lastReadId = parseInt(localStorage.getItem(READ_NOTICE_KEY) || "0", 10) || 0;
    } catch (e) {}
    const isOpened = !!(userMailboxBox && userMailboxBox.style.display !== "none");
    toggleMailboxBtn.classList.toggle("glowing", !isOpened && noticeId > lastReadId);
  }

  function markNoticeAsRead() {
    if (!toggleMailboxBtn) return;
    const noticeId = parseInt(toggleMailboxBtn.getAttribute("data-notice-id") || "0", 10);
    if (!noticeId) return;
    try {
      localStorage.setItem(READ_NOTICE_KEY, String(noticeId));
    } catch (e) {}
    toggleMailboxBtn.classList.remove("glowing");
  }

  if (toggleMailboxBtn && userMailboxBox) {
    toggleMailboxBtn.addEventListener("click", function() {
      const isHidden = userMailboxBox.style.display === "none";
      userMailboxBox.style.display = isHidden ? "block" : "none";
      toggleMailboxBtn.classList.toggle("active", isHidden);
      if (isHidden) {
        markNoticeAsRead();
      } else {
        syncMailboxGlow();
      }
    });
  }
  syncMailboxGlow();

  const publicActiveUsersEl = document.getElementById("publicActiveUsers");
  let lastActivePingMs = Date.now();

  function buildVisitorParams() {
    const params = new URLSearchParams();
    if (clientDeviceIdInput && clientDeviceIdInput.value) {
      params.set("client_device_id", clientDeviceIdInput.value);
    }
    if (clientNumericIdInput && clientNumericIdInput.value) {
      params.set("client_numeric_id", clientNumericIdInput.value);
    }
    return params;
  }

  async function refreshPublicActiveUsers(pingActive) {
    if (!publicActiveUsersEl) return;
    if (document.hidden && pingActive) return;
    try {
      const params = buildVisitorParams();
      if (pingActive) {
        params.set("ping", "1");
        lastActivePingMs = Date.now();
      }
      const query = params.toString();
      const url = "{{ url_for('active_users_api') }}" + (query ? "?" + query : "");
      const res = await fetch(url, {
        headers: { "X-Requested-With": "fetch" }
      });
      if (!res.ok) return;
      const data = await res.json();
      if (typeof data.active_users === "number") {
        publicActiveUsersEl.textContent = String(data.active_users);
      }
    } catch (e) {}
  }

  function notifyVisitorLeft() {
    try {
      const params = buildVisitorParams();
      const query = params.toString();
      const url = "{{ url_for('leave_site_api') }}" + (query ? "?" + query : "");
      if (navigator.sendBeacon) {
        navigator.sendBeacon(url, "");
      } else {
        fetch(url, { method: "POST", keepalive: true }).catch(function() {});
      }
    } catch (e) {}
  }

  if (publicActiveUsersEl) {
    setInterval(function() {
      if (!document.hidden) {
        refreshPublicActiveUsers(true);
      }
    }, 30000);

    document.addEventListener("visibilitychange", function() {
      if (document.hidden) {
        notifyVisitorLeft();
      } else if (Date.now() - lastActivePingMs > 8000) {
        refreshPublicActiveUsers(true);
      }
    });

    window.addEventListener("pagehide", notifyVisitorLeft);
    window.addEventListener("beforeunload", notifyVisitorLeft);
  }

  const panelConfig = [
    {
      btn: document.getElementById("openUsersStatsBtn"),
      drawer: document.getElementById("adminUsersDrawer"),
      focusSelector: null
    },
    {
      btn: document.getElementById("openAddCategoryBtn"),
      drawer: document.getElementById("adminCatDrawer"),
      focusSelector: 'input[name="new_category"]'
    },
    {
      btn: document.getElementById("openAnnouncementBtn"),
      drawer: document.getElementById("adminAnnouncementDrawer"),
      focusSelector: 'textarea[name="announcement"]'
    },
    {
      btn: document.getElementById("openPausePanelBtn"),
      drawer: document.getElementById("adminPauseDrawer"),
      focusSelector: null
    },
    {
      btn: document.getElementById("openBanPanelBtn"),
      drawer: document.getElementById("adminBanDrawer"),
      focusSelector: 'input[name="target_name"]'
    }
  ];

  function openAdminPanel(targetIdx) {
    panelConfig.forEach(function(cfg, idx) {
      if (!cfg.drawer) return;
      const shouldOpen = idx === targetIdx && cfg.drawer.style.display === "none";
      cfg.drawer.style.display = shouldOpen ? "block" : "none";
      if (cfg.btn) cfg.btn.classList.toggle("active", shouldOpen);
      if (shouldOpen && cfg.focusSelector) {
        const el = cfg.drawer.querySelector(cfg.focusSelector);
        if (el) el.focus({ preventScroll: true });
      }
    });
  }

  panelConfig.forEach(function(cfg, idx) {
    if (cfg.btn) {
      cfg.btn.addEventListener("click", function() { openAdminPanel(idx); });
    }
  });

  const adminTotalUsersValue = document.getElementById("adminTotalUsersValue");
  const adminHeaderTotalUsers = document.getElementById("adminHeaderTotalUsers");
  const refreshUserStatsBtn = document.getElementById("refreshUserStatsBtn");

  function applyTotalUsersToDom(data) {
    if (!data || typeof data.total_users !== "number") return;
    if (adminTotalUsersValue) adminTotalUsersValue.textContent = String(data.total_users);
    if (adminHeaderTotalUsers) adminHeaderTotalUsers.textContent = String(data.total_users);
  }

  async function refreshAdminTotalUsers() {
    if (!adminTotalUsersValue && !adminHeaderTotalUsers) return;
    try {
      const res = await fetch("{{ url_for('admin_user_stats_api') }}", {
        headers: { "X-Requested-With": "fetch" }
      });
      if (!res.ok) return;
      const data = await res.json();
      applyTotalUsersToDom(data);
    } catch (e) {}
  }

  if (refreshUserStatsBtn) {
    refreshUserStatsBtn.addEventListener("click", refreshAdminTotalUsers);
  }
  if (adminHeaderTotalUsers || adminTotalUsersValue) {
    setInterval(function() {
      if (!document.hidden) refreshAdminTotalUsers();
    }, 60000);
  }

  const banNameInput = document.getElementById("banNameInput");
  const banNumericIdInput = document.getElementById("banNumericIdInput");
  const banTargetPostsCount = document.getElementById("banTargetPostsCount");
  const banTargetPostsPreview = document.getElementById("banTargetPostsPreview");
  const inspectBanUserPostsBtn = document.getElementById("inspectBanUserPostsBtn");

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  let banPreviewTimer = null;

  async function refreshBanTargetPreview() {
    if (!banNameInput || !banNumericIdInput || !banTargetPostsCount || !banTargetPostsPreview) return;
    const targetName = banNameInput.value.trim();
    const targetNum = banNumericIdInput.value.trim();
    if (!targetName && !targetNum) {
      banTargetPostsCount.textContent = "名前または8桁IDを入力すると一致する投稿を確認できます。";
      banTargetPostsPreview.style.display = "none";
      banTargetPostsPreview.innerHTML = "";
      return;
    }

    const params = new URLSearchParams();
    if (targetName) params.set("name", targetName);
    if (targetNum) params.set("numeric_id", targetNum);

    try {
      const res = await fetch("{{ url_for('admin_ban_target_posts_api') }}?" + params.toString(), {
        headers: { "X-Requested-With": "fetch" }
      });
      if (!res.ok) return;
      const data = await res.json();
      const matched = Array.isArray(data.posts) ? data.posts : [];
      banTargetPostsCount.innerHTML = "一致する投稿: <strong>" + matched.length + "件</strong>";
      if (!matched.length) {
        banTargetPostsPreview.style.display = "block";
        banTargetPostsPreview.innerHTML = '<div class="meta">該当する投稿はありません。</div>';
        return;
      }
      banTargetPostsPreview.style.display = "block";
      banTargetPostsPreview.innerHTML = matched.map(function(p) {
        const idBadge = p.author_numeric_id ? ' <span class="user-id-badge">ID: ' + escapeHtml(p.author_numeric_id) + '</span>' : '';
        const timeText = p.created_at ? ' / 投稿: ' + escapeHtml(p.created_at) : '';
        return (
          '<div class="ban-preview-item">' +
          '<div><strong>' + escapeHtml(p.author_name) + '</strong>' + idBadge + '<span class="meta">' + timeText + '</span></div>' +
          '<div><strong>' + escapeHtml(p.title) + '</strong> - ' + escapeHtml(p.desc) + '</div>' +
          '</div>'
        );
      }).join("");
    } catch (e) {}
  }

  function scheduleBanTargetPreview() {
    clearTimeout(banPreviewTimer);
    banPreviewTimer = setTimeout(refreshBanTargetPreview, 250);
  }

  if (banNameInput) {
    banNameInput.addEventListener("input", scheduleBanTargetPreview);
  }
  if (banNumericIdInput) {
    banNumericIdInput.addEventListener("input", scheduleBanTargetPreview);
  }
  if (inspectBanUserPostsBtn) {
    inspectBanUserPostsBtn.addEventListener("click", function() {
      const targetName = banNameInput ? banNameInput.value.trim() : "";
      const targetNum = banNumericIdInput ? banNumericIdInput.value.trim() : "";
      const params = new URLSearchParams(window.location.search);
      params.set("active_admin_panel", "ban");
      if (targetName) {
        params.set("ban_target_name", targetName);
      } else {
        params.delete("ban_target_name");
      }
      if (targetNum) {
        params.set("ban_target_numeric_id", targetNum);
      } else {
        params.delete("ban_target_numeric_id");
      }
      window.location.href = "{{ url_for('index') }}?" + params.toString();
    });
  }

  const PROMO_CATEGORIES = {{ promo_subcategories|list|tojson }};
  const EVENT_CATEGORIES = {{ event_subcategories|list|tojson }};

  const typeSelect = document.getElementById("typeSelect");
  const categoryStep = document.getElementById("categoryStep");
  const categorySelect = document.getElementById("categorySelect");
  const subcategoryStep = document.getElementById("subcategoryStep");
  const subcategoryInput = document.getElementById("subcategoryInput");
  const subcategoryButtons = document.getElementById("subcategoryButtons");
  const eventFields = document.getElementById("eventFields");
  const eventDateInput = document.getElementById("eventDateInput");
  const eventTimeInput = document.getElementById("eventTimeInput");
  const postDetailsFields = document.getElementById("postDetailsFields");
  const titleInput = document.getElementById("titleInput");
  const urlInput = document.getElementById("urlInput");
  const descInput = document.getElementById("descInput");

  function renderSubcategoryButtons(enabled) {
    if (!categorySelect || !subcategoryInput || !subcategoryButtons) return;
    const cat = categorySelect.value;
    const options = cat === "イベント" ? EVENT_CATEGORIES : PROMO_CATEGORIES;
    const selected = options.includes(subcategoryInput.value) ? subcategoryInput.value : (options[0] || "");
    subcategoryInput.value = selected;
    subcategoryInput.disabled = !enabled;

    const frag = document.createDocumentFragment();
    options.forEach(function(item) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cat-choice-btn" + (item === selected ? " active" : "");
      btn.textContent = item;
      btn.disabled = !enabled;
      btn.addEventListener("click", function() {
        subcategoryInput.value = item;
        renderSubcategoryButtons(true);
      });
      frag.appendChild(btn);
    });
    subcategoryButtons.innerHTML = "";
    subcategoryButtons.appendChild(frag);
  }

  function syncFormSteps() {
    const hasPlatform = !!(typeSelect && (typeSelect.value === "LINE" || typeSelect.value === "Discord"));
    if (categoryStep) {
      categoryStep.style.display = hasPlatform ? "block" : "none";
    }
    if (categorySelect) {
      categorySelect.disabled = !hasPlatform;
    }
    if (postDetailsFields) {
      postDetailsFields.style.display = hasPlatform ? "block" : "none";
    }
    if (titleInput) titleInput.disabled = !hasPlatform;
    if (urlInput) urlInput.disabled = !hasPlatform;
    if (descInput) descInput.disabled = !hasPlatform;

    if (!hasPlatform) {
      if (subcategoryStep) subcategoryStep.style.display = "none";
      renderSubcategoryButtons(false);
      if (eventFields) eventFields.style.display = "none";
      if (eventDateInput) eventDateInput.required = false;
      if (eventTimeInput) eventTimeInput.required = false;
      return;
    }

    if (subcategoryStep) subcategoryStep.style.display = "block";
    renderSubcategoryButtons(true);

    const isEvent = categorySelect && categorySelect.value === "イベント";
    if (eventFields) {
      eventFields.style.display = isEvent ? "block" : "none";
    }
    if (eventDateInput) eventDateInput.required = isEvent;
    if (eventTimeInput) eventTimeInput.required = isEvent;
  }

  if (typeSelect) {
    typeSelect.addEventListener("change", syncFormSteps);
  }
  if (categorySelect) {
    categorySelect.addEventListener("change", syncFormSteps);
  }
  syncFormSteps();

  const searchForm = document.getElementById("searchForm");
  const searchServiceInput = document.getElementById("searchServiceInput");
  const searchItemInput = document.getElementById("searchItemInput");
  const searchSortInput = document.getElementById("searchSortInput");
  const searchCategorySelect = document.getElementById("searchCategorySelect");
  const searchQueryInput = document.getElementById("searchQueryInput");
  const clearSearchBtn = document.getElementById("clearSearchBtn");
  const postsListContainer = document.getElementById("postsListContainer");

  function syncClearSearchButton() {
    if (!clearSearchBtn) return;
    const hasQ = !!(searchQueryInput && searchQueryInput.value.trim());
    const hasCat = !!(searchCategorySelect && searchCategorySelect.value !== "all");
    clearSearchBtn.style.display = (hasQ || hasCat) ? "inline-block" : "none";
  }

  let searchDebounceTimer = null;
  let lastSearchKey = "";

  async function runSearchInPlace(force) {
    if (!postsListContainer) return;
    const params = new URLSearchParams();
    params.set("service", searchServiceInput ? searchServiceInput.value : "all");
    params.set("item", searchItemInput ? searchItemInput.value : "all");
    params.set("sort", searchSortInput ? searchSortInput.value : "newest");
    params.set("category_filter", searchCategorySelect ? searchCategorySelect.value : "all");
    params.set("q", searchQueryInput ? searchQueryInput.value.trim() : "");
    if (banNameInput && banNameInput.value.trim()) {
      params.set("ban_target_name", banNameInput.value.trim());
    }
    if (banNumericIdInput && banNumericIdInput.value.trim()) {
      params.set("ban_target_numeric_id", banNumericIdInput.value.trim());
    }
    syncClearSearchButton();

    const queryKey = params.toString();
    if (!force && queryKey === lastSearchKey) return;
    lastSearchKey = queryKey;

    try {
      const res = await fetch("{{ url_for('search_posts_api') }}?" + queryKey, {
        headers: { "X-Requested-With": "fetch" }
      });
      if (!res.ok) return;
      const data = await res.json();
      if (typeof data.html === "string") {
        postsListContainer.innerHTML = data.html;
      }
    } catch (e) {}
  }

  function scheduleSearchInPlace(delayMs) {
    clearTimeout(searchDebounceTimer);
    searchDebounceTimer = setTimeout(function() {
      runSearchInPlace(false);
    }, delayMs);
  }

  if (searchForm) {
    searchForm.addEventListener("submit", function(e) {
      e.preventDefault();
      clearTimeout(searchDebounceTimer);
      runSearchInPlace(true);
    });
  }

  if (searchCategorySelect) {
    searchCategorySelect.addEventListener("change", function() {
      runSearchInPlace(true);
    });
  }

  if (searchQueryInput) {
    searchQueryInput.addEventListener("input", function() {
      syncClearSearchButton();
      scheduleSearchInPlace(300);
    });
  }

  if (clearSearchBtn) {
    clearSearchBtn.addEventListener("click", function() {
      clearTimeout(searchDebounceTimer);
      if (searchQueryInput) searchQueryInput.value = "";
      if (searchCategorySelect) searchCategorySelect.value = "all";
      runSearchInPlace(true);
    });
  }

  const STORAGE_NAME_KEY = "board_saved_author_name_v1";
  const STORAGE_ICON_KEY = "board_saved_cropped_icon_v1";
  const STORAGE_COMPACT_KEY = "board_icon_compact_v1";

  const authorNameInput = document.getElementById("authorNameInput");
  const savedProfileBadge = document.getElementById("savedProfileBadge");
  const clearProfileBtn = document.getElementById("clearProfileBtn");
  const iconInput = document.getElementById("iconInput");
  const cropperBox = document.getElementById("cropperBox");
  const miniIconBox = document.getElementById("miniIconBox");
  const miniIconImg = document.getElementById("miniIconImg");
  const shrinkCropBtn = document.getElementById("shrinkCropBtn");
  const expandCropBtn = document.getElementById("expandCropBtn");
  const removeIconBtn = document.getElementById("removeIconBtn");
  const canvas = document.getElementById("cropCanvas");
  const zoomSlider = document.getElementById("zoomSlider");
  const resetCropBtn = document.getElementById("resetCropBtn");
  const croppedIconData = document.getElementById("croppedIconData");
  const postForm = document.getElementById("postForm");

  if (!iconInput || !canvas) return;

  const MIN_ZOOM = 0.5;
  const MAX_ZOOM = 3;
  const MAX_SOURCE_DIM = 800;

  const ctx = canvas.getContext("2d");
  let img = new Image();
  let hasImage = false;
  let isCompact = false;
  let baseScale = 1;
  let zoom = 1;
  let offsetX = 0;
  let offsetY = 0;
  let dragging = false;
  let lastX = 0;
  let lastY = 0;
  let pinching = false;
  let pinchStartDist = 0;
  let pinchStartZoom = 1;

  function clampZoom(val) {
    return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, val));
  }

  function setZoom(newZoom, commitSave) {
    if (!hasImage) return;
    zoom = clampZoom(newZoom);
    if (zoomSlider) {
      zoomSlider.value = zoom.toFixed(2);
    }
    drawPreview();
    if (commitSave) {
      croppedIconData.value = buildCroppedDataUrl();
      saveToDevice();
    }
  }

  function getTouchDistance(touches) {
    const dx = touches[0].clientX - touches[1].clientX;
    const dy = touches[0].clientY - touches[1].clientY;
    return Math.hypot(dx, dy);
  }

  function syncCropVisibility() {
    if (!hasImage) {
      cropperBox.style.display = "none";
      miniIconBox.style.display = "none";
      return;
    }
    if (isCompact) {
      cropperBox.style.display = "none";
      miniIconBox.style.display = "flex";
      if (croppedIconData && croppedIconData.value && miniIconImg) {
        miniIconImg.src = croppedIconData.value;
      }
    } else {
      cropperBox.style.display = "block";
      miniIconBox.style.display = "none";
      drawPreview();
    }
  }

  function updateSavedBadge() {
    const hasName = !!(authorNameInput && authorNameInput.value.trim());
    const hasIcon = !!(croppedIconData && croppedIconData.value);
    if (savedProfileBadge) {
      savedProfileBadge.style.display = (hasName || hasIcon) ? "inline-block" : "none";
    }
  }

  function drawPreview() {
    const size = canvas.width;
    ctx.clearRect(0, 0, size, size);
    ctx.fillStyle = "#222";
    ctx.fillRect(0, 0, size, size);
    if (!hasImage) return;
    const drawW = img.width * baseScale * zoom;
    const drawH = img.height * baseScale * zoom;
    const x = (size - drawW) / 2 + offsetX;
    const y = (size - drawH) / 2 + offsetY;
    ctx.drawImage(img, x, y, drawW, drawH);
  }

  function resetPosition() {
    if (!hasImage) return;
    const size = canvas.width;
    baseScale = Math.max(size / img.width, size / img.height);
    zoom = 1;
    offsetX = 0;
    offsetY = 0;
    zoomSlider.value = "1";
    drawPreview();
  }

  function buildCroppedDataUrl() {
    if (!hasImage) return "";
    const outSize = 84;
    const outCanvas = document.createElement("canvas");
    outCanvas.width = outSize;
    outCanvas.height = outSize;
    const octx = outCanvas.getContext("2d");
    octx.imageSmoothingEnabled = true;
    octx.imageSmoothingQuality = "medium";
    const ratio = outSize / canvas.width;
    octx.save();
    octx.beginPath();
    octx.arc(outSize / 2, outSize / 2, outSize / 2, 0, Math.PI * 2);
    octx.closePath();
    octx.clip();
    const drawW = img.width * baseScale * zoom * ratio;
    const drawH = img.height * baseScale * zoom * ratio;
    const x = (outSize - drawW) / 2 + offsetX * ratio;
    const y = (outSize - drawH) / 2 + offsetY * ratio;
    octx.drawImage(img, x, y, drawW, drawH);
    octx.restore();
    return outCanvas.toDataURL("image/png");
  }

  function confirmIconAndShrink() {
    if (!hasImage) return;
    croppedIconData.value = buildCroppedDataUrl();
    isCompact = true;
    syncCropVisibility();
    saveToDevice();
  }

  function saveToDevice() {
    try {
      if (authorNameInput) {
        const nm = authorNameInput.value.trim();
        if (nm) {
          localStorage.setItem(STORAGE_NAME_KEY, nm);
        }
      }
      if (croppedIconData && croppedIconData.value) {
        localStorage.setItem(STORAGE_ICON_KEY, croppedIconData.value);
      }
      localStorage.setItem(STORAGE_COMPACT_KEY, isCompact ? "1" : "0");
    } catch (e) {}
    updateSavedBadge();
  }

  function setWorkingImageFromSource(srcUrl, autoCommit) {
    const rawImg = new Image();
    rawImg.onload = function() {
      const longest = Math.max(rawImg.width || 1, rawImg.height || 1);
      if (longest > MAX_SOURCE_DIM) {
        const scale = MAX_SOURCE_DIM / longest;
        const workCanvas = document.createElement("canvas");
        workCanvas.width = Math.max(1, Math.round(rawImg.width * scale));
        workCanvas.height = Math.max(1, Math.round(rawImg.height * scale));
        const wctx = workCanvas.getContext("2d");
        wctx.imageSmoothingEnabled = true;
        wctx.imageSmoothingQuality = "medium";
        wctx.drawImage(rawImg, 0, 0, workCanvas.width, workCanvas.height);
        img = new Image();
        img.onload = function() {
          hasImage = true;
          resetPosition();
          syncCropVisibility();
          if (autoCommit) {
            croppedIconData.value = buildCroppedDataUrl();
            saveToDevice();
          } else {
            updateSavedBadge();
          }
        };
        img.src = workCanvas.toDataURL("image/png");
      } else {
        img = rawImg;
        hasImage = true;
        resetPosition();
        syncCropVisibility();
        if (autoCommit) {
          croppedIconData.value = buildCroppedDataUrl();
          saveToDevice();
        } else {
          updateSavedBadge();
        }
      }
    };
    rawImg.src = srcUrl;
  }

  function loadFromDevice() {
    try {
      const savedName = localStorage.getItem(STORAGE_NAME_KEY);
      if (savedName && authorNameInput && !authorNameInput.value) {
        authorNameInput.value = savedName;
      }
      isCompact = localStorage.getItem(STORAGE_COMPACT_KEY) === "1";
      const savedIcon = localStorage.getItem(STORAGE_ICON_KEY);
      if (savedIcon && savedIcon.startsWith("data:image/png;base64,")) {
        croppedIconData.value = savedIcon;
        setWorkingImageFromSource(savedIcon, false);
        return;
      }
    } catch (e) {}
    syncCropVisibility();
    updateSavedBadge();
  }

  function clearIconOnly() {
    try {
      localStorage.removeItem(STORAGE_ICON_KEY);
      localStorage.removeItem(STORAGE_COMPACT_KEY);
    } catch (e) {}
    if (iconInput) iconInput.value = "";
    if (croppedIconData) croppedIconData.value = "";
    if (miniIconImg) miniIconImg.src = "";
    hasImage = false;
    isCompact = false;
    syncCropVisibility();
    updateSavedBadge();
  }

  if (shrinkCropBtn) {
    shrinkCropBtn.addEventListener("click", confirmIconAndShrink);
  }

  if (expandCropBtn) {
    expandCropBtn.addEventListener("click", function() {
      if (!hasImage) return;
      isCompact = false;
      syncCropVisibility();
      saveToDevice();
    });
  }

  if (removeIconBtn) {
    removeIconBtn.addEventListener("click", clearIconOnly);
  }

  if (authorNameInput) {
    authorNameInput.addEventListener("input", function() {
      try {
        const nm = authorNameInput.value.trim();
        if (nm) {
          localStorage.setItem(STORAGE_NAME_KEY, nm);
        } else {
          localStorage.removeItem(STORAGE_NAME_KEY);
        }
      } catch (e) {}
      updateSavedBadge();
    });
  }

  if (clearProfileBtn) {
    clearProfileBtn.addEventListener("click", function() {
      try {
        localStorage.removeItem(STORAGE_NAME_KEY);
      } catch (e) {}
      if (authorNameInput) authorNameInput.value = "";
      clearIconOnly();
    });
  }

  iconInput.addEventListener("change", function() {
    const file = iconInput.files && iconInput.files[0];
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      alert("画像サイズは5MB以下にしてください。");
      iconInput.value = "";
      return;
    }
    const reader = new FileReader();
    reader.onload = function(ev) {
      isCompact = false;
      setWorkingImageFromSource(ev.target.result, true);
    };
    reader.readAsDataURL(file);
  });

  zoomSlider.addEventListener("input", function() {
    setZoom(parseFloat(zoomSlider.value) || 1, false);
  });

  zoomSlider.addEventListener("change", function() {
    if (hasImage) {
      setZoom(parseFloat(zoomSlider.value) || 1, true);
    }
  });

  resetCropBtn.addEventListener("click", function() {
    resetPosition();
    if (hasImage) {
      croppedIconData.value = buildCroppedDataUrl();
      saveToDevice();
    }
  });

  function getPointerPos(e) {
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / rect.width;
    const scaleY = canvas.height / rect.height;
    const clientX = e.touches && e.touches.length ? e.touches[0].clientX : e.clientX;
    const clientY = e.touches && e.touches.length ? e.touches[0].clientY : e.clientY;
    return {
      x: (clientX - rect.left) * scaleX,
      y: (clientY - rect.top) * scaleY
    };
  }

  function startDrag(e) {
    if (!hasImage) return;
    if (e.touches && e.touches.length >= 2) {
      dragging = false;
      pinching = true;
      pinchStartDist = Math.max(10, getTouchDistance(e.touches));
      pinchStartZoom = zoom;
      return;
    }
    pinching = false;
    dragging = true;
    const pos = getPointerPos(e);
    lastX = pos.x;
    lastY = pos.y;
  }

  function moveDrag(e) {
    if (!hasImage) return;
    if (e.touches && e.touches.length >= 2) {
      if (e.cancelable) e.preventDefault();
      dragging = false;
      if (!pinching) {
        pinching = true;
        pinchStartDist = Math.max(10, getTouchDistance(e.touches));
        pinchStartZoom = zoom;
      }
      const dist = getTouchDistance(e.touches);
      setZoom(pinchStartZoom * (dist / pinchStartDist), false);
      return;
    }
    if (pinching) return;
    if (!dragging) return;
    if (e.cancelable) e.preventDefault();
    const pos = getPointerPos(e);
    offsetX += pos.x - lastX;
    offsetY += pos.y - lastY;
    lastX = pos.x;
    lastY = pos.y;
    drawPreview();
  }

  function endDrag(e) {
    if (pinching) {
      if (!e || !e.touches || e.touches.length < 2) {
        pinching = false;
        if (hasImage) {
          croppedIconData.value = buildCroppedDataUrl();
          saveToDevice();
        }
        if (e && e.touches && e.touches.length === 1) {
          dragging = true;
          const pos = getPointerPos(e);
          lastX = pos.x;
          lastY = pos.y;
        }
      }
      return;
    }
    if (!dragging) return;
    dragging = false;
    if (hasImage) {
      croppedIconData.value = buildCroppedDataUrl();
      saveToDevice();
    }
  }

  canvas.addEventListener("mousedown", startDrag);
  window.addEventListener("mousemove", moveDrag);
  window.addEventListener("mouseup", endDrag);
  canvas.addEventListener("touchstart", startDrag, { passive: true });
  window.addEventListener("touchmove", moveDrag, { passive: false });
  window.addEventListener("touchend", endDrag);
  window.addEventListener("touchcancel", endDrag);

  if (postForm) {
    postForm.addEventListener("submit", function() {
      if (hasImage) {
        croppedIconData.value = buildCroppedDataUrl();
        saveToDevice();
      }
    });
  }

  loadFromDevice();
})();
</script>
{% endif %}
</body>
</html>
"""


def attach_device_cookies(resp, dev_id: str, num_id: str):
    max_age = 60 * 60 * 24 * 365 * 5
    if dev_id and not request.cookies.get(DEVICE_COOKIE_NAME):
        resp.set_cookie(DEVICE_COOKIE_NAME, dev_id, max_age=max_age, httponly=True, samesite="Lax")
    if num_id and request.cookies.get(NUMERIC_ID_COOKIE_NAME) != num_id:
        resp.set_cookie(NUMERIC_ID_COOKIE_NAME, num_id, max_age=max_age, httponly=False, samesite="Lax")
    return resp


def render_board(
    mode="board",
    message="",
    error="",
    selected_service="all",
    selected_item="all",
    selected_category_filter="all",
    sort_order="newest",
    search_query="",
    active_admin_panel="",
    preview_pause=False,
    preview_ban=False,
    ban_target_name="",
    ban_target_numeric_id="",
    ban_reason_draft="",
):
    admin_flag = is_admin()
    paused_flag = is_site_paused()
    preview_pause_flag = bool(admin_flag and preview_pause)
    preview_ban_flag = bool(admin_flag and preview_ban)
    dev_id = get_current_device_id() or uuid.uuid4().hex
    num_id = get_or_create_numeric_id(dev_id)
    active_ban = None if admin_flag else find_ban_entry(device_id=dev_id, numeric_id=num_id)

    if mode != "login":
        counts = record_user_activity(count_unique=(not admin_flag), is_active_now=(not admin_flag))
    else:
        counts = get_user_counts()

    effective_ban_name = (ban_target_name or "").strip()[:64] if admin_flag else ""
    effective_ban_num = (ban_target_numeric_id or "").strip()[:8] if admin_flag else ""
    ban_matched_posts = find_matching_posts(effective_ban_name, effective_ban_num) if admin_flag else []

    filtered_posts, svc, itm, cat_f, srt = get_filtered_posts(
        selected_service=selected_service,
        selected_item=selected_item,
        selected_category_filter=selected_category_filter,
        sort_order=sort_order,
        search_query=search_query,
        ban_target_name=effective_ban_name,
        ban_target_numeric_id=effective_ban_num,
    )
    posts_list_html = render_template_string(
        POSTS_LIST_FRAGMENT,
        posts=filtered_posts,
        total_posts=len(posts),
        is_admin=admin_flag,
    )
    rendered_html = render_template_string(
        HTML,
        browser_title=BROWSER_TITLE,
        board_title=BOARD_TITLE,
        mode=mode,
        message=message,
        error=error,
        posts=filtered_posts,
        total_posts=len(posts),
        posts_list_html=posts_list_html,
        reports=reports,
        is_admin=admin_flag,
        device_id=dev_id,
        numeric_id=num_id,
        site_paused=paused_flag,
        preview_pause=preview_pause_flag,
        preview_ban=preview_ban_flag,
        pause_message=site_state.get("pause_message", DEFAULT_PAUSE_MESSAGE),
        user_banned=active_ban is not None,
        active_ban=active_ban,
        ban_message=DEFAULT_BAN_MESSAGE,
        banned_users=banned_users,
        ban_target_name=effective_ban_name,
        ban_target_numeric_id=effective_ban_num,
        ban_reason_draft=(ban_reason_draft or "").strip()[:200],
        ban_matched_posts=ban_matched_posts,
        announcement=site_state.get("announcement", ""),
        announcement_updated_at=site_state.get("announcement_updated_at", ""),
        announcement_id=site_state.get("announcement_id", 0),
        active_admin_panel=active_admin_panel if admin_flag else "",
        total_users_count=counts["total_users"],
        active_users_count=counts["active_users"],
        active_window_seconds=ACTIVE_WINDOW_SECONDS,
        user_stats_file=USER_STATS_FILE,
        user_stats_updated_at=counts["updated_at"],
        selected_service=svc,
        selected_item=itm,
        selected_category_filter=cat_f,
        promo_subcategories=get_promo_subcategories(),
        event_subcategories=get_event_subcategories(),
        all_subcategories=get_all_subcategories(),
        sort_order=srt,
        search_query=search_query or "",
    )
    resp = make_response(rendered_html)
    return attach_device_cookies(resp, dev_id, num_id)


@app.route("/api/active-users")
def active_users_api():
    if (is_site_paused() or is_user_banned()) and not is_admin():
        return jsonify({"active_users": 0, "blocked": True}), 403
    ping_flag = request.args.get("ping") == "1"
    if not is_admin() and ping_flag:
        counts = record_user_activity(count_unique=False, is_active_now=True)
    else:
        counts = get_user_counts()
    return jsonify({"active_users": counts["active_users"]})


@app.route("/api/leave", methods=["POST"])
def leave_site_api():
    if is_admin():
        return jsonify({"active_users": get_user_counts()["active_users"]})
    active_count = mark_visitor_inactive()
    return jsonify({"active_users": active_count})


@app.route("/admin/user-stats")
def admin_user_stats_api():
    if not is_admin():
        return jsonify({"error": "forbidden"}), 403
    flush_user_stats_if_needed(force=True)
    counts = get_user_counts()
    return jsonify({
        "total_users": counts["total_users"],
        "updated_at": counts["updated_at"],
    })


@app.route("/admin/ban", methods=["POST"])
def ban_user():
    if not is_admin():
        return render_board(error="垢バン操作は管理者のみ実行できます。")
    raw_name = (request.form.get("target_name") or "").strip()[:64]
    raw_num = (request.form.get("target_numeric_id") or "").strip()[:8]
    ban_reason = (request.form.get("ban_reason") or "").strip()[:200]

    if not raw_name and not raw_num:
        return render_board(
            error="垢バンする利用者名または8桁の数字IDを入力してください。",
            active_admin_panel="ban",
            ban_reason_draft=ban_reason,
        )

    matched_num_id = raw_num if (raw_num.isdigit() and len(raw_num) == 8) else ""
    if raw_num and not matched_num_id:
        return render_board(
            error="8桁IDは半角数字8桁で入力してください。",
            active_admin_panel="ban",
            ban_target_name=raw_name,
            ban_target_numeric_id=raw_num,
            ban_reason_draft=ban_reason,
        )

    matched_dev_id = ""
    if matched_num_id:
        for k, v in device_id_map.items():
            if v == matched_num_id:
                matched_dev_id = k
                break

    existing = find_ban_entry(
        author_name=raw_name,
        device_id=matched_dev_id,
        numeric_id=matched_num_id,
    )
    if existing:
        if raw_name and not existing.get("name"):
            existing["name"] = raw_name
        if matched_num_id and not existing.get("numeric_id"):
            existing["numeric_id"] = matched_num_id
        if matched_dev_id and not existing.get("device_id"):
            existing["device_id"] = matched_dev_id
        if ban_reason:
            existing["reason"] = ban_reason
        save_banned_users(banned_users)
        return render_board(
            message="該当利用者の垢バン設定を更新しました。",
            active_admin_panel="ban",
            ban_target_name=raw_name,
            ban_target_numeric_id=matched_num_id,
        )

    banned_users.insert(0, {
        "id": uuid.uuid4().hex[:12],
        "name": raw_name,
        "device_id": matched_dev_id,
        "numeric_id": matched_num_id,
        "reason": ban_reason,
        "banned_at": now_str(),
    })
    save_banned_users(banned_users)
    label_parts = []
    if raw_name:
        label_parts.append(raw_name)
    if matched_num_id:
        label_parts.append(f"ID: {matched_num_id}")
    label = " / ".join(label_parts)
    return render_board(
        message=f"「{label}」を垢バンしました。",
        active_admin_panel="ban",
        ban_target_name=raw_name,
        ban_target_numeric_id=matched_num_id,
    )


@app.route("/admin/ban/target-posts")
def admin_ban_target_posts_api():
    if not is_admin():
        return jsonify({"posts": [], "count": 0}), 403
    target_name = (request.args.get("name") or "").strip()[:64]
    target_num = (request.args.get("numeric_id") or "").strip()[:8]
    matched = find_matching_posts(target_name, target_num)
    serialized = [
        {
            "id": p.get("id"),
            "author_name": p.get("author_name", ""),
            "author_numeric_id": p.get("author_numeric_id", ""),
            "title": p.get("title", ""),
            "desc": p.get("desc", ""),
            "created_at": p.get("created_at", ""),
        }
        for p in matched
    ]
    return jsonify({"posts": serialized, "count": len(serialized)})


@app.route("/admin/unban", methods=["POST"])
def unban_user():
    if not is_admin():
        return render_board(error="垢バン解除は管理者のみ実行できます。")
    ban_id = (request.form.get("ban_id") or "").strip()
    target = next((b for b in banned_users if b.get("id") == ban_id), None)
    if not target:
        return render_board(error="解除対象の垢バン情報が見つかりませんでした。", active_admin_panel="ban")

    label = target.get("name") or (f"ID: {target['numeric_id']}" if target.get("numeric_id") else "対象ユーザー")
    banned_users[:] = [b for b in banned_users if b.get("id") != ban_id]
    save_banned_users(banned_users)
    return render_board(message=f"「{label}」の垢バンを解除しました。", active_admin_panel="ban")


@app.route("/admin/unban-all", methods=["POST"])
def unban_all_users():
    if not is_admin():
        return render_board(error="垢バン解除は管理者のみ実行できます。")
    if not banned_users:
        return render_board(message="解除対象の垢バンはありません。", active_admin_panel="ban")
    banned_users.clear()
    save_banned_users(banned_users)
    return render_board(message="すべての垢バンを解除しました。", active_admin_panel="ban")


@app.route("/admin/announcement", methods=["POST"])
def update_announcement():
    if not is_admin():
        return render_board(error="お知らせの変更は管理者のみ実行できます。")
    if request.form.get("clear_announcement") == "1":
        site_state["announcement"] = ""
        site_state["announcement_updated_at"] = ""
        site_state["announcement_id"] = int(site_state.get("announcement_id") or 0) + 1
        save_site_state(site_state)
        return render_board(message="お知らせを削除しました。", active_admin_panel="announcement")

    ann = (request.form.get("announcement") or "").strip()[:1000]
    site_state["announcement"] = ann
    if ann:
        site_state["announcement_updated_at"] = now_str()
        site_state["announcement_id"] = int(site_state.get("announcement_id") or 0) + 1
    else:
        site_state["announcement_updated_at"] = ""
        site_state["announcement_id"] = int(site_state.get("announcement_id") or 0) + 1
    save_site_state(site_state)
    if ann:
        return render_board(message="お知らせを保存しました。", active_admin_panel="announcement")
    return render_board(message="お知らせを空にして削除しました。", active_admin_panel="announcement")


@app.route("/admin/site-pause", methods=["POST"])
def toggle_site_pause():
    if not is_admin():
        return render_board(error="利用停止の切り替えは管理者のみ実行できます。")
    custom_msg = (request.form.get("pause_message") or "").strip()
    if custom_msg:
        site_state["pause_message"] = custom_msg[:200]
    else:
        site_state["pause_message"] = DEFAULT_PAUSE_MESSAGE

    if request.form.get("save_message_only") == "1":
        save_site_state(site_state)
        return render_board(message="一時停止中の案内文を保存しました。", active_admin_panel="pause")

    site_state["paused"] = True
    save_site_state(site_state)
    return render_board(message="管理者以外のウェブサイト利用を一時停止しました。", active_admin_panel="pause")


@app.route("/admin/site-resume", methods=["POST"])
def resume_site_pause():
    if not is_admin():
        return render_board(error="利用再開は管理者のみ実行できます。")
    site_state["paused"] = False
    save_site_state(site_state)
    return render_board(message="ウェブサイトの利用を再開しました。", active_admin_panel="pause")


@app.route("/api/search")
def search_posts_api():
    if (is_site_paused() or is_user_banned()) and not is_admin():
        return jsonify({"html": "", "count": 0, "blocked": True}), 403

    if not is_admin():
        record_user_activity(count_unique=False, is_active_now=True)

    selected_service = request.args.get("service", "all")
    selected_item = request.args.get("item", "all")
    selected_category_filter = request.args.get("category_filter", "all")
    sort_order = request.args.get("sort", "newest")
    search_query = (request.args.get("q") or "").strip()
    ban_name = (request.args.get("ban_target_name") or "").strip()[:64] if is_admin() else ""
    ban_num = (request.args.get("ban_target_numeric_id") or "").strip()[:8] if is_admin() else ""

    filtered_posts, _, _, _, _ = get_filtered_posts(
        selected_service=selected_service,
        selected_item=selected_item,
        selected_category_filter=selected_category_filter,
        sort_order=sort_order,
        search_query=search_query,
        ban_target_name=ban_name,
        ban_target_numeric_id=ban_num,
    )
    html_fragment = render_template_string(
        POSTS_LIST_FRAGMENT,
        posts=filtered_posts,
        total_posts=len(posts),
        is_admin=is_admin(),
    )
    return jsonify({"html": html_fragment, "count": len(filtered_posts)})


@app.route("/admin/categories/add", methods=["POST"])
def add_category():
    if not is_admin():
        return render_board(error="カテゴリーの追加は管理者のみ実行できます。")
    target_item = (request.form.get("target_item") or "").strip()
    new_cat = (request.form.get("new_category") or "").strip()
    if target_item not in ALLOWED_CATEGORIES:
        return render_board(error="追加先の項目（宣伝またはイベント）を正しく選択してください。", active_admin_panel="category")
    if not new_cat:
        return render_board(error="追加するカテゴリー名を入力してください。", active_admin_panel="category")
    if len(new_cat) > 20:
        return render_board(error="カテゴリー名は20文字以内で入力してください。", active_admin_panel="category")
    if new_cat in categories_by_item[target_item]:
        return render_board(error=f"「{target_item}」には「{new_cat}」がすでに登録されています。", active_admin_panel="category")

    categories_by_item[target_item].append(new_cat)
    save_categories(categories_by_item)
    return render_board(message=f"「{target_item}」にカテゴリー「{new_cat}」を追加しました。", active_admin_panel="category")


@app.route("/admin/categories/delete", methods=["POST"])
def delete_category():
    if not is_admin():
        return render_board(error="カテゴリーの削除は管理者のみ実行できます。")
    target_item = (request.form.get("target_item") or "").strip()
    cat_name = (request.form.get("category_name") or "").strip()
    if target_item not in ALLOWED_CATEGORIES:
        return render_board(active_admin_panel="category")
    if len(categories_by_item[target_item]) <= 1:
        return render_board(active_admin_panel="category")
    if cat_name in categories_by_item[target_item]:
        categories_by_item[target_item].remove(cat_name)
        save_categories(categories_by_item)
        return render_board(message=f"「{target_item}」からカテゴリー「{cat_name}」を削除しました。", active_admin_panel="category")
    return render_board(active_admin_panel="category")


@app.route("/uploads/<path:filename>")
def uploaded_icon(filename):
    if (is_site_paused() or is_user_banned()) and not is_admin():
        return "", 403
    safe_name = secure_filename(filename)
    resp = make_response(send_from_directory(UPLOAD_FOLDER, safe_name))
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


@app.route("/", methods=["GET", "POST"])
def index():
    global next_post_id
    selected_service = request.args.get("service", "all")
    selected_item = request.args.get("item", "all")
    selected_category_filter = request.args.get("category_filter", "all")
    sort_order = request.args.get("sort", "newest")
    search_query = (request.args.get("q") or "").strip()
    active_admin_panel = (request.args.get("active_admin_panel") or "").strip()
    preview_pause = request.args.get("preview_pause") == "1"
    preview_ban = request.args.get("preview_ban") == "1"
    ban_target_name = (request.args.get("ban_target_name") or "").strip()
    ban_target_numeric_id = (request.args.get("ban_target_numeric_id") or "").strip()

    if request.method == "POST":
        if is_site_paused() and not is_admin():
            return render_board(
                selected_service=selected_service,
                selected_item=selected_item,
                selected_category_filter=selected_category_filter,
                sort_order=sort_order,
                search_query=search_query,
            )

        author_name = (request.form.get("author_name") or "").strip()
        if is_user_banned(author_name):
            return render_board(
                selected_service=selected_service,
                selected_item=selected_item,
                selected_category_filter=selected_category_filter,
                sort_order=sort_order,
                search_query=search_query,
            )

        dev_id = get_current_device_id() or uuid.uuid4().hex
        num_id = get_or_create_numeric_id(dev_id)

        if not is_admin():
            rem_cooldown = get_remaining_post_cooldown(
                dev_id=dev_id,
                num_id=num_id,
                author_name=author_name,
            )
            if rem_cooldown > 0:
                resp = render_board(
                    error=f"連投制限中です。次の投稿まであと{format_cooldown_remaining(rem_cooldown)}お待ちください。",
                    selected_service=selected_service,
                    selected_item=selected_item,
                    selected_category_filter=selected_category_filter,
                    sort_order=sort_order,
                    search_query=search_query,
                )
                return attach_device_cookies(resp, dev_id, num_id)

        post_type = (request.form.get("type") or "").strip()
        category = (request.form.get("category") or "").strip()
        subcategory = (request.form.get("subcategory") or "").strip()
        title = (request.form.get("title") or "").strip()
        url = (request.form.get("url") or "").strip()
        desc = (request.form.get("desc") or "").strip()
        cropped_icon = request.form.get("cropped_icon") or ""
        icon_file = request.files.get("icon")
        event_date = (request.form.get("event_date") or "").strip()
        event_time = (request.form.get("event_time") or "").strip()

        if not author_name or not title or not url or not desc:
            return render_board(
                error="名前、タイトル、紹介文、招待URLはすべて入力してください。",
                selected_service=selected_service,
                selected_item=selected_item,
                selected_category_filter=selected_category_filter,
                sort_order=sort_order,
                search_query=search_query,
            )
        if post_type not in ALLOWED_TYPES:
            return render_board(
                error="先にLINEかDiscordを正しく選択してください。",
                selected_service=selected_service,
                selected_item=selected_item,
                selected_category_filter=selected_category_filter,
                sort_order=sort_order,
                search_query=search_query,
            )
        if category not in ALLOWED_CATEGORIES:
            return render_board(
                error="宣伝かイベントを正しく選択してください。",
                selected_service=selected_service,
                selected_item=selected_item,
                selected_category_filter=selected_category_filter,
                sort_order=sort_order,
                search_query=search_query,
            )

        valid_subcategories = get_promo_subcategories() if category == "宣伝" else get_event_subcategories()
        if subcategory not in valid_subcategories:
            return render_board(
                error="選択した項目に合ったカテゴリーを正しく選んでください。",
                selected_service=selected_service,
                selected_item=selected_item,
                selected_category_filter=selected_category_filter,
                sort_order=sort_order,
                search_query=search_query,
            )

        if not is_safe_http_url(url):
            return render_board(
                error="招待URLは http:// または https:// で始まるものを入力してください。",
                selected_service=selected_service,
                selected_item=selected_item,
                selected_category_filter=selected_category_filter,
                sort_order=sort_order,
                search_query=search_query,
            )
        if category == "イベント" and (not event_date or not event_time):
            return render_board(
                error="イベントを選択した場合は、開催日・時間をすべて入力してください。",
                selected_service=selected_service,
                selected_item=selected_item,
                selected_category_filter=selected_category_filter,
                sort_order=sort_order,
                search_query=search_query,
            )

        saved_icon = save_icon_file(icon_file, cropped_icon)
        if saved_icon == "__INVALID__":
            return render_board(
                error="アイコン画像の形式またはサイズ（5MB以下）が不正です。",
                selected_service=selected_service,
                selected_item=selected_item,
                selected_category_filter=selected_category_filter,
                sort_order=sort_order,
                search_query=search_query,
            )

        timestamp = now_str()
        post = {
            "id": next_post_id,
            "author_name": author_name,
            "author_numeric_id": num_id,
            "icon_filename": saved_icon,
            "type": post_type,
            "category": category,
            "subcategory": subcategory,
            "title": title,
            "url": url,
            "desc": desc,
            "event_date": event_date if category == "イベント" else "",
            "event_time": event_time if category == "イベント" else "",
            "created_at": timestamp,
            "updated_at": timestamp,
            "reports": [],
        }
        posts.append(post)
        next_post_id += 1
        if not is_admin():
            record_post_cooldown(dev_id=dev_id, num_id=num_id, author_name=author_name)
        resp = render_board(
            message="投稿を公開しました。",
            selected_service=selected_service,
            selected_item=selected_item,
            selected_category_filter=selected_category_filter,
            sort_order=sort_order,
            search_query=search_query,
        )
        return attach_device_cookies(resp, dev_id, num_id)

    return render_board(
        selected_service=selected_service,
        selected_item=selected_item,
        selected_category_filter=selected_category_filter,
        sort_order=sort_order,
        search_query=search_query,
        active_admin_panel=active_admin_panel,
        preview_pause=preview_pause,
        preview_ban=preview_ban,
        ban_target_name=ban_target_name,
        ban_target_numeric_id=ban_target_numeric_id,
    )


@app.route("/posts/<int:post_id>/bump", methods=["POST"])
def bump_post(post_id: int):
    if is_site_paused() and not is_admin():
        return render_board()
    if is_user_banned():
        return render_board()
    post = find_post(post_id)
    if not post:
        return render_board(error="対象の投稿が見つかりませんでした。")
    post["updated_at"] = now_str()
    return render_board(message=f"「{post['title']}」を更新して先頭に上げました。")


@app.route("/posts/<int:post_id>/report", methods=["POST"])
def report_post(post_id: int):
    global next_report_id
    if is_site_paused() and not is_admin():
        return render_board()
    if is_user_banned():
        return render_board()
    post = find_post(post_id)
    if not post:
        return render_board(error="対象の投稿が見つかりませんでした。")
    reason = (request.form.get("reason") or "").strip()
    if not reason:
        return render_board(error="通報理由を入力してください。")
    report_entry = {
        "id": next_report_id,
        "post_id": post["id"],
        "post_exists": True,
        "post_type": post["type"],
        "post_category": post["category"],
        "post_subcategory": post.get("subcategory", ""),
        "post_title": post["title"],
        "post_desc": post.get("desc", ""),
        "post_url": post["url"],
        "post_author_name": post.get("author_name", ""),
        "post_author_numeric_id": post.get("author_numeric_id", ""),
        "post_created_at": post.get("created_at", ""),
        "reason": reason,
        "created_at": now_str(),
    }
    reports.append(report_entry)
    post["reports"].append(report_entry["id"])
    next_report_id += 1
    return render_board(message="通報を受け付けました。投稿は残したまま管理者が確認できます。")


@app.route("/posts/<int:post_id>/delete", methods=["POST"])
def delete_post(post_id: int):
    if not is_admin():
        return render_board(error="削除は管理者のみ実行できます。")
    post = find_post(post_id)
    if not post:
        return render_board(error="対象の投稿が見つかりませんでした。")

    icon_name = post.get("icon_filename")
    if icon_name and not any(p["id"] != post_id and p.get("icon_filename") == icon_name for p in posts):
        icon_path = os.path.join(UPLOAD_FOLDER, secure_filename(icon_name))
        if os.path.isfile(icon_path):
            try:
                os.remove(icon_path)
            except OSError:
                pass

    posts[:] = [p for p in posts if p["id"] != post_id]
    for r in reports:
        if r["post_id"] == post_id:
            r["post_exists"] = False
    return render_board(message="投稿を削除しました。")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        password = request.form.get("password") or ""
        if check_password_hash(ADMIN_PASSWORD_HASH, password):
            session["is_admin"] = True
            return render_board(message="管理者としてログインしました。")
        return render_board(mode="login", error="パスワードが正しくありません。")
    return render_board(mode="login")


@app.route("/logout", methods=["POST"])
def logout():
    session.pop("is_admin", None)
    return render_board(message="ログアウトしました。")


@app.route("/reports")
def view_reports():
    if not is_admin():
        return render_board(mode="login", error="通報された投稿を見るには管理者ログインが必要です。")
    return render_board(mode="reports")


@app.route("/reports/<int:report_id>/dismiss", methods=["POST"])
def dismiss_report(report_id: int):
    if not is_admin():
        return render_board(mode="login", error="管理者ログインが必要です。")
    target = next((r for r in reports if r["id"] == report_id), None)
    if target:
        post = find_post(target["post_id"])
        if post and report_id in post["reports"]:
            post["reports"].remove(report_id)
        reports[:] = [r for r in reports if r["id"] != report_id]
    return render_board(mode="reports", message="通報を閉じました。")


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
