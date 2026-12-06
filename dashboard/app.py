# This file is part of NeuraSelf-UwU.
# Copyright (c) 2025-Present Routo
#
# NeuraSelf-UwU is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# You should have received a copy of the GNU General Public License
# along with NeuraSelf-UwU. If not, see <https://www.gnu.org/licenses/>.

"""
Author: Routo
NeuraSelf-UwU - https://github.com/routo-loop/neura-self
"""

from flask import Flask, render_template, jsonify, request, session, redirect, url_for, g, make_response
from functools import wraps
import threading
import time
import json
import logging
import os
import requests
import core.state as state
import utils.utils as utils
import asyncio
import socket
import re
import hmac
import secrets
import tempfile
from collections import defaultdict, deque
from datetime import timedelta
from urllib.parse import urlencode
from werkzeug.security import check_password_hash

# Bypass Cloudflare for owobot API calls
_original_getaddrinfo = socket.getaddrinfo
def patched_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if host == 'owobot.com':
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('104.21.35.189', port))]
    return _original_getaddrinfo(host, port, family, type, proto, flags)
socket.getaddrinfo = patched_getaddrinfo

os.makedirs(state.CONFIG_DIR, exist_ok=True)

AUTH_FILE = os.path.join(state.CONFIG_DIR, 'auth.json')
USERS_FILE = os.path.join(state.CONFIG_DIR, 'users.json')
ACCOUNTS_FILE = os.path.join(state.CONFIG_DIR, 'accounts.json')
SECRET_FILE = os.path.join(state.CONFIG_DIR, 'secret.key')

LOCAL_ADMIN_ID = 'local_admin'
DEFAULT_AVATAR = 'https://cdn.discordapp.com/embed/avatars/0.png'


# ---------------- CONFIG LOADERS ----------------
# Small mtime cache so per-request auth checks do not re-read JSON from disk every time.
_json_cache = {}
_json_cache_lock = threading.Lock()

def _load_json_cached(path, default):
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return default
    with _json_cache_lock:
        entry = _json_cache.get(path)
        if entry and entry[0] == mtime:
            return entry[1]
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        # Unreadable or half-written file: keep serving the last good copy if we have one.
        return entry[1] if entry else default
    with _json_cache_lock:
        _json_cache[path] = (mtime, data)
    return data

def load_auth_config():
    data = _load_json_cached(AUTH_FILE, {})
    return data if isinstance(data, dict) else {}

def load_oauth_config():
    """Discord OAuth config, sourced entirely from environment variables."""
    def _env(name, default=None):
        val = os.environ.get(name)
        return val if val not in (None, '') else default

    def _env_bool(name, default=False):
        val = os.environ.get(name)
        if val is None or val == '':
            return default
        return val.strip().lower() in ('1', 'true', 'yes', 'on')

    admin_ids_env = _env('DISCORD_ADMIN_IDS')
    admin_ids = [s.strip() for s in admin_ids_env.split(',') if s.strip()] if admin_ids_env else []

    return {
        'client_id': _env('DISCORD_CLIENT_ID'),
        'client_secret': _env('DISCORD_CLIENT_SECRET'),
        'redirect_uri': _env('DISCORD_REDIRECT_URI'),
        'bot_token': _env('DISCORD_BOT_TOKEN'),
        'guild_id': _env('DISCORD_GUILD_ID'),
        'admin_ids': admin_ids,
        'cookie_secure': _env_bool('COOKIE_SECURE', False),
        'behind_proxy': _env_bool('BEHIND_PROXY', False),
    }

def protect_large_ints(obj):
    if isinstance(obj, dict):
        return {k: protect_large_ints(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [protect_large_ints(v) for v in obj]
    elif isinstance(obj, int) and (obj > 9007199254740991 or obj < -9007199254740991):
        return str(obj)
    return obj


# ---------------- FLASK APP / SESSION SETUP ----------------
def _load_secret_key():
    env_key = os.environ.get('NOVA_SECRET_KEY')
    if env_key:
        return env_key
    try:
        with open(SECRET_FILE, 'r', encoding='utf-8') as f:
            key = f.read().strip()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = secrets.token_hex(32)
    try:
        fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(key)
    except OSError:
        pass  # Could not persist: key lives for this process only, sessions reset on restart.
    return key

app = Flask(__name__)
app.secret_key = _load_secret_key()
app.config['JSON_SORT_KEYS'] = False
app.config.update(
    SESSION_COOKIE_NAME='nova_session',
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=bool(load_oauth_config().get('cookie_secure', False)),
    PERMANENT_SESSION_LIFETIME=timedelta(days=7),
)
try:
    app.json.sort_keys = False
except AttributeError:
    pass

if load_oauth_config().get('behind_proxy'):
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)


# ---------------- USER STORE ----------------
_users_lock = threading.RLock()

def _read_users():
    data = _load_json_cached(USERS_FILE, {})
    return data if isinstance(data, dict) else {}

def _write_users(users):
    """Atomic replace. Caller must hold _users_lock."""
    fd, tmp_path = tempfile.mkstemp(dir=state.CONFIG_DIR, prefix='users.', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(users, f, indent=4)
        os.replace(tmp_path, USERS_FILE)
    except Exception:
        try: os.remove(tmp_path)
        except OSError: pass
        raise
    with _json_cache_lock:
        _json_cache.pop(USERS_FILE, None)

def _id_set(values):
    return {str(v) for v in (values or [])}

def register_or_update_user(profile, avatar_url, cfg):
    """Create or refresh the stored record for a Discord user.
    Returns (record, None) on success or (None, error_code) when the user may not sign in."""
    uid = str(profile['id'])
    admin_ids = _id_set(cfg.get('admin_ids'))
    allowed_ids = _id_set(cfg.get('allowed_ids'))
    with _users_lock:
        users = dict(_read_users())
        rec = users.get(uid)
        if rec is None:
            if uid not in admin_ids:
                if allowed_ids and uid not in allowed_ids:
                    return None, 'not_allowed'
                if not cfg.get('allow_registration', True):
                    return None, 'registration_closed'
            rec = {'created': time.time(), 'role': 'user'}
        if rec.get('disabled'):
            return None, 'disabled'
        rec['username'] = profile.get('username') or 'unknown'
        rec['avatar'] = avatar_url
        rec['last_login'] = time.time()
        if uid in admin_ids:
            rec['role'] = 'admin'
        users[uid] = rec
        _write_users(users)
        return rec, None


# ---------------- AUTH HELPERS ----------------
def current_user():
    """Return the signed-in user (re-validated against the user store on every call) or None."""
    s = session.get('user')
    if not isinstance(s, dict) or not s.get('id'):
        return None
    uid = str(s['id'])
    if uid == LOCAL_ADMIN_ID:
        if not load_auth_config().get('username'):
            return None  # local login was removed from config: drop the session
        return {'id': uid, 'username': s.get('username', 'admin'), 'avatar': s.get('avatar', DEFAULT_AVATAR),
                'bio': s.get('bio', ''), 'is_admin': True}
    rec = _read_users().get(uid)
    if not isinstance(rec, dict) or rec.get('disabled'):
        return None
    is_admin = rec.get('role') == 'admin' or uid in _id_set(load_oauth_config().get('admin_ids'))
    return {'id': uid, 'username': rec.get('username', s.get('username', 'unknown')),
            'avatar': rec.get('avatar') or DEFAULT_AVATAR, 'bio': s.get('bio', ''), 'is_admin': is_admin}

def _auth_failed():
    if request.path.startswith('/api/'):
        return jsonify({'success': False, 'status': 'error', 'error': 'Authentication required',
                        'login_url': url_for('login')}), 401
    return redirect(url_for('login'))

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = current_user()
        if not user:
            session.pop('user', None)
            return _auth_failed()
        g.user = user
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if not g.user['is_admin']:
            return jsonify({'success': False, 'status': 'error', 'error': 'Admin only'}), 403
        return f(*args, **kwargs)
    return decorated_function

def _start_session(user_dict):
    session.clear()
    session.permanent = True
    session['user'] = user_dict

# Local-login brute force limiter (per IP, in memory)
_login_failures = defaultdict(deque)
_login_failures_lock = threading.Lock()
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW_SECONDS = 300

def _login_rate_limited(ip):
    now = time.time()
    with _login_failures_lock:
        dq = _login_failures[ip]
        while dq and now - dq[0] > LOGIN_WINDOW_SECONDS:
            dq.popleft()
        return len(dq) >= LOGIN_MAX_FAILS

def _login_record_failure(ip):
    with _login_failures_lock:
        _login_failures[ip].append(time.time())

def _login_clear_failures(ip):
    with _login_failures_lock:
        _login_failures.pop(ip, None)

LOGIN_ERRORS = {
    'oauth_denied': 'Discord sign-in was cancelled.',
    'oauth_not_configured': 'Discord sign-in is not configured on this server.',
    'state_mismatch': 'Sign-in session expired. Please try again.',
    'token_failed': 'Discord rejected the sign-in. Please try again.',
    'profile_failed': 'Could not read your Discord profile. Please try again.',
    'not_allowed': 'Your Discord account is not allowed to use this dashboard.',
    'registration_closed': 'New registrations are closed.',
    'disabled': 'This account has been disabled.',
}

def _oauth_ready(cfg):
    return bool(cfg.get('client_id') and cfg.get('client_secret') and cfg.get('redirect_uri'))


# ---------------- AUTHENTICATION ROUTES ----------------
@app.route('/')
@login_required
def home():
    return render_template('index.html', user=g.user)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        cfg = load_auth_config()
        stored_user = cfg.get('username')
        stored_plain = cfg.get('password')
        stored_hash = cfg.get('password_hash')
        if not stored_user or not (stored_plain or stored_hash):
            return jsonify({'success': False, 'error': 'Local auth not configured (config/auth.json missing)'})
        ip = request.remote_addr or 'unknown'
        if _login_rate_limited(ip):
            return jsonify({'success': False, 'error': 'Too many attempts. Try again in a few minutes.'}), 429
        given_user = str(data.get('username', ''))
        given_pass = str(data.get('password', ''))
        user_ok = hmac.compare_digest(given_user.encode('utf-8'), str(stored_user).encode('utf-8'))
        if stored_hash:
            pass_ok = check_password_hash(stored_hash, given_pass)
        else:
            pass_ok = hmac.compare_digest(given_pass.encode('utf-8'), str(stored_plain).encode('utf-8'))
        if user_ok and pass_ok:
            _login_clear_failures(ip)
            _start_session({'id': LOCAL_ADMIN_ID, 'username': str(stored_user), 'avatar': DEFAULT_AVATAR,
                            'bio': 'Local Administrator'})
            return jsonify({'success': True})
        _login_record_failure(ip)
        return jsonify({'success': False, 'error': 'Invalid credentials'}), 401

    if current_user():
        return redirect(url_for('home'))

    oauth_enabled = _oauth_ready(load_oauth_config())
    auth_cfg = load_auth_config()
    local_enabled = bool(auth_cfg.get('username') and (auth_cfg.get('password') or auth_cfg.get('password_hash')))
    err_code = request.args.get('error')
    error_message = LOGIN_ERRORS.get(err_code) if err_code else None
    if err_code and not error_message:
        error_message = 'Sign-in failed. Please try again.'
    # The splash only auto-continues to Discord on a fresh visit. After a sign-out, an error,
    # or an explicit "manual" visit the person stays on the card so there is no redirect loop.
    auto_redirect = oauth_enabled and not (err_code or request.args.get('signed_out') or request.args.get('manual'))
    resp = make_response(render_template('login.html', oauth_enabled=oauth_enabled, local_enabled=local_enabled,
                                         auto_redirect=auto_redirect, error_message=error_message,
                                         signed_out=bool(request.args.get('signed_out'))))
    resp.headers['Cache-Control'] = 'no-store'
    return resp

@app.route('/discord_auth')
def discord_auth():
    if current_user():
        return redirect(url_for('home'))
    cfg = load_oauth_config()
    if not _oauth_ready(cfg):
        return redirect(url_for('login', error='oauth_not_configured'))
    state_token = secrets.token_urlsafe(24)
    session['oauth_state'] = state_token
    # guilds.join is only requested when the server is actually configured to add people to a guild.
    scope = 'identify guilds.join' if (cfg.get('guild_id') and cfg.get('bot_token')) else 'identify'
    query = urlencode({
        'client_id': cfg['client_id'],
        'redirect_uri': cfg['redirect_uri'],
        'response_type': 'code',
        'scope': scope,
        'state': state_token,
    })
    return redirect(f"https://discord.com/api/oauth2/authorize?{query}")

@app.route('/callback')
def callback():
    expected_state = session.pop('oauth_state', None)
    if request.args.get('error'):
        return redirect(url_for('login', error='oauth_denied'))
    code = request.args.get('code')
    if not code:
        return redirect(url_for('login', manual=1))
    returned_state = request.args.get('state', '')
    if not expected_state or not hmac.compare_digest(str(expected_state), str(returned_state)):
        return redirect(url_for('login', error='state_mismatch'))

    cfg = load_oauth_config()
    if not _oauth_ready(cfg):
        return redirect(url_for('login', error='oauth_not_configured'))

    # 1. Exchange code for access token
    token_form = {
        'client_id': cfg['client_id'],
        'client_secret': cfg['client_secret'],
        'grant_type': 'authorization_code',
        'code': code,
        'redirect_uri': cfg['redirect_uri']
    }
    try:
        r = requests.post('https://discord.com/api/oauth2/token', data=token_form,
                          headers={'Content-Type': 'application/x-www-form-urlencoded'}, timeout=10)
        if r.status_code != 200:
            return redirect(url_for('login', error='token_failed'))
        access_token = r.json().get('access_token')
    except (requests.RequestException, ValueError):
        return redirect(url_for('login', error='token_failed'))
    if not access_token:
        return redirect(url_for('login', error='token_failed'))

    # 2. Fetch user profile
    try:
        user_r = requests.get('https://discord.com/api/users/@me',
                              headers={'Authorization': f'Bearer {access_token}'}, timeout=10)
        if user_r.status_code != 200:
            return redirect(url_for('login', error='profile_failed'))
        user_info = user_r.json()
    except (requests.RequestException, ValueError):
        return redirect(url_for('login', error='profile_failed'))
    if not isinstance(user_info, dict) or not user_info.get('id'):
        return redirect(url_for('login', error='profile_failed'))

    # 3. Format avatar
    avatar_url = DEFAULT_AVATAR
    if user_info.get('avatar'):
        avatar_url = f"https://cdn.discordapp.com/avatars/{user_info['id']}/{user_info['avatar']}.png?size=128"

    # 4. Access check + user record (before any side effects such as joining the guild)
    rec, err = register_or_update_user(user_info, avatar_url, cfg)
    if err:
        return redirect(url_for('login', error=err))

    # 5. Force join server (best effort, never blocks sign-in)
    if cfg.get('guild_id') and cfg.get('bot_token'):
        try:
            requests.put(
                f"https://discord.com/api/guilds/{cfg['guild_id']}/members/{user_info['id']}",
                json={'access_token': access_token},
                headers={'Authorization': f"Bot {cfg['bot_token']}", 'Content-Type': 'application/json'},
                timeout=10
            )
        except requests.RequestException:
            pass

    # 6. Start session (fresh session id on every sign-in)
    _start_session({
        'id': str(user_info['id']),
        'username': user_info.get('username') or 'unknown',
        'avatar': avatar_url,
        'bio': user_info.get('bio') or 'No bio set.'
    })
    return redirect(url_for('home'))

@app.route('/logout', methods=['GET', 'POST'])
def logout():
    session.clear()
    if request.method == 'POST':
        return jsonify({'success': True, 'redirect': url_for('login', signed_out=1)})
    return redirect(url_for('login', signed_out=1))

@app.route('/api/me')
@login_required
def me():
    u = g.user
    return jsonify({'id': u['id'], 'username': u['username'], 'avatar': u['avatar'], 'is_admin': u['is_admin']})


# ---------------- PER-USER ACCESS TO BOT ACCOUNTS ----------------
# Ownership comes from config/accounts.json: every entry carries an "owner" (Discord user id of the
# dashboard user who added it). A live bot belongs to the entry whose token equals bot.token.
# Entries without an owner (created before multi-user) are visible to admins only.
_accounts_lock = threading.Lock()
_ACCOUNT_ID_RE = re.compile(r'^\d{1,25}$')

def _valid_account_id(value):
    return bool(value) and bool(_ACCOUNT_ID_RE.match(str(value)))

def _read_accounts_list():
    data = _load_json_cached(ACCOUNTS_FILE, {})
    if isinstance(data, dict):
        data = data.get('accounts', [])
    return [a for a in data if isinstance(a, dict)] if isinstance(data, list) else []

def _accounts_owner_map():
    return {a['token']: str(a['owner']) for a in _read_accounts_list() if a.get('token') and a.get('owner')}

def bot_owner(bot):
    return _accounts_owner_map().get(getattr(bot, 'token', None))

def can_access_bot(bot):
    if g.user['is_admin']:
        return True
    owner = bot_owner(bot)
    return owner is not None and owner == g.user['id']

def accessible_bots():
    return [b for b in state.bot_instances if can_access_bot(b)]

def get_bot(account_id):
    """Strict lookup. A given id must match a live bot the current user may access, otherwise None
    (the old behaviour of silently falling back to the first bot is gone: it would let a request
    act on someone else's account). With no id, returns the first accessible bot."""
    if account_id:
        for bot in state.bot_instances:
            if bot.user and str(bot.user.id) == str(account_id) and can_access_bot(bot):
                return bot
        return None
    bots = accessible_bots()
    return bots[0] if bots else None


# ---------------- DASHBOARD APIs ----------------
@app.route('/api/accounts/list')
@login_required
def account_list():
    accounts = []
    for bot in state.bot_instances:
        if not bot.user or not bot.is_ready: continue
        if not can_access_bot(bot): continue
        uid = str(bot.user.id)
        st = state.account_stats.get(uid, {})
        session_total = st.get('session_hunt_count', 0) + st.get('session_battle_count', 0) + st.get('session_owo_count', 0) + st.get('session_other_count', 0)
        
        accounts.append({
            'id': uid,
            'username': bot.username,
            'avatar': str(bot.user.display_avatar.url) if bot.user.display_avatar else None,
            'paused': bot.paused,
            'cash': st.get('current_cash', 0),
            'session_total': session_total,
            'gems_used': st.get('gems_used', 0)
        })
    return jsonify(accounts)

@app.route('/api/stats')
@login_required
def stats():
    account_id = request.args.get('id')
    bot = get_bot(account_id)
    if account_id and not bot and not g.user['is_admin']:
        return jsonify({'success': False, 'error': 'No access to this account'}), 403
    uid = str(account_id) if account_id else (str(bot.user.id) if bot and bot.user else None)

    if not uid:
        return jsonify({})
        
    st = state.account_stats.get(uid)
    if not st:
        if bot and bot.user:
             st = state.get_empty_stats()
             st['username'] = bot.username
             state.account_stats[uid] = st
        else:
             return jsonify({})
    
    uptime_start = st.get('uptime_start', time.time())
    elapsed = time.time() - uptime_start
    session_cmds = st.get('session_hunt_count', 0) + st.get('session_battle_count', 0) + st.get('session_owo_count', 0) + st.get('session_other_count', 0)
    mins = elapsed / 60
    cpm = round(session_cmds / mins, 1) if mins > 0.1 else 0
    
    cph = 0
    history = st.get('cowoncy_history', [])
    if len(history) > 1:
        first, last = history[0], history[-1]
        time_diff_hrs = (last[0] - first[0]) / 3600
        cash_diff = last[1] - first[1]
        if time_diff_hrs > 0.01:
            cph = round(cash_diff / time_diff_hrs)

    is_active = bot and str(bot.user.id) == uid if bot and bot.user else False
    current_status = ("PAUSED" if bot.paused else "ONLINE") if is_active else "OFFLINE"

    response_data = {
        'uptime': utils.format_seconds(elapsed),
        'cash': st.get('current_cash', 0),
        'logs': [l for l in state.command_logs if str(l.get('bot_id')) == uid][:200],
        'status': current_status,
        'security': {
             'captchas': st.get('captchas_solved', 0),
             'bans': st.get('bans_detected', 0),
             'warnings': st.get('warnings_detected', 0),
             'last_message': st.get('last_captcha_msg', '')
        },
        'analytics': {
            'cph': cph,
            'gems_used': st.get('gems_used', 0)
        },
        'bot': {
            'user_id': uid,
            'username': st.get('username', 'Unknown'),
            'channel_id': bot.channel_id if is_active else None,
            'paused': bot.paused if is_active else True,
            'throttled': (time.time() < bot.throttle_until) if is_active else False,
            'cooldown_remaining': 999999 if (is_active and bot.throttle_until == float('inf')) else (max(0, int(bot.throttle_until - time.time())) if is_active else 0),
            'cooldown_command': bot.last_sent_command if is_active else None
        },
        'chart_data': {
            'hunt': st.get('hunt_count', 0),
            'battle': st.get('battle_count', 0),
            'session_hunt': st.get('session_hunt_count', 0),
            'session_battle': st.get('session_battle_count', 0),
            'session_owo': st.get('session_owo_count', 0),
            'other': st.get('other_count', 0),
            'owo': st.get('owo_count', 0),
            'total': st.get('total_cmd_count', 0),
            'perf_bpm': cpm
        },
        'system': {
            'last_cash_update': st.get('last_cash_update', 0),
            'pending_commands': len(st.get('pending_commands', []))
        },
        'quest_data': st.get('quest_data', []),
        'next_quest_timer': st.get('next_quest_timer'),
        'cmd_states': {k: {**v, 'content': '[Dynamic function]' if callable(v.get('content')) else v.get('content')} for k, v in bot.cmd_states.items()} if bot else {},
        'gambling_stats': st.get('gambling_stats', {})
    }
    return jsonify(response_data)

@app.route('/api/debug')
@admin_required
def debug():
    return jsonify({
        'account_stats': state.account_stats,
        'bot_instances': len(state.bot_instances),
        'command_logs_count': len(state.command_logs),
        'full_history_count': len(state.full_session_history)
    })

@app.route('/api/debug_status')
@admin_required
def debug_status():
    res = []
    for bot in state.bot_instances:
        res.append({
            'username': bot.username,
            'id': str(bot.user.id) if bot.user else None,
            'ready': bot.is_ready,
            'cmd_count': len(bot.cmd_states),
            'cmds': list(bot.cmd_states.keys())
        })
    return jsonify(res)

@app.route('/api/history')
@login_required
def get_history():
    history = list(reversed(state.full_session_history))
    if g.user['is_admin']:
        return jsonify(history)
    # Non-admins only see entries tagged with one of their own bot ids. Entries without a
    # 'bot_id' are dropped (fails closed). Shape of full_session_history entries is UNVERIFIED.
    own_ids = {str(b.user.id) for b in accessible_bots() if b.user}
    return jsonify([e for e in history if isinstance(e, dict) and str(e.get('bot_id')) in own_ids])

@app.route('/api/history/analytics')
@login_required
def get_analytics():
    if not g.user['is_admin']:
        return jsonify({"error": "Aggregated analytics are admin-only until history_tracker is scoped per account"}), 403
    try:
        from utils import history_tracker
        start_date = request.args.get('start_date')
        end_date = request.args.get('end_date')
        dat = history_tracker.get_analytics_data(start_date=start_date, end_date=end_date)
        dat['recent_logs'] = list(state.full_session_history)[-500:]
        return jsonify(dat)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/settings', methods=['GET', 'POST'])
@login_required
def settings():
    account_id = request.args.get('id')
    is_admin = g.user['is_admin']
    if account_id and not _valid_account_id(account_id):
        return jsonify({"status": "error", "message": "Invalid account id"}), 400
    if not is_admin:
        # Regular users only ever touch settings_<their account id>.json.
        owned_bot = get_bot(account_id)
        if not owned_bot or not owned_bot.user:
            if request.method == 'GET' and not account_id:
                return jsonify({})
            return jsonify({"status": "error", "message": "No access to this account"}), 403
        account_id = str(owned_bot.user.id)
    config_path = os.path.join(state.CONFIG_DIR, f'settings_{account_id}.json') if account_id else os.path.join(state.CONFIG_DIR, 'settings.json')

    if request.method == 'POST':
        new_config = request.get_json(silent=True)
        if not isinstance(new_config, dict):
            return jsonify({"status": "error", "message": "Settings must be a JSON object"}), 400
        try:
            save_to_all = request.args.get('all_accounts') == 'true' or request.args.get('all') == 'true'
            if save_to_all and is_admin:
                global_path = os.path.join(state.CONFIG_DIR, 'settings.json')
                with open(global_path, 'w') as f: json.dump(new_config, f, indent=4)
                for filename in os.listdir(state.CONFIG_DIR):
                    if filename.startswith("settings_") and filename.endswith(".json"):
                        with open(os.path.join(state.CONFIG_DIR, filename), 'w') as f: json.dump(new_config, f, indent=4)
                for bot in state.bot_instances: asyncio.run_coroutine_threadsafe(bot.sync_settings(new_config), bot.loop)
                state.log_command("SYS", "Settings updated for ALL accounts", "success")
            elif save_to_all:
                own_bots = [b for b in accessible_bots() if b.user]
                for bot in own_bots:
                    with open(os.path.join(state.CONFIG_DIR, f'settings_{bot.user.id}.json'), 'w') as f: json.dump(new_config, f, indent=4)
                    asyncio.run_coroutine_threadsafe(bot.sync_settings(new_config), bot.loop)
                state.log_command("SYS", f"Settings updated for {len(own_bots)} account(s) of {g.user['username']}", "success")
            else:
                with open(config_path, 'w') as f: json.dump(new_config, f, indent=4)
                for bot in state.bot_instances:
                    if (not account_id) or (bot.user and str(bot.user.id) == str(account_id)):
                        asyncio.run_coroutine_threadsafe(bot.sync_settings(new_config), bot.loop)
                state.log_command("SYS", f"Settings updated for {'Account ' + account_id if account_id else 'Global'}", "success")
            return jsonify({"status": "success"})
        except Exception as e:
            state.log_command("ERROR", f"Failed to save settings: {e}")
            return jsonify({"status": "error", "message": str(e)}), 500
    else:
        try:
            if os.path.exists(config_path):
                with open(config_path, 'r') as f: return jsonify(protect_large_ints(json.load(f)))
            elif account_id and is_admin:
                # The global file may hold admin secrets (webhooks, solver keys): admins only.
                global_path = os.path.join(state.CONFIG_DIR, 'settings.json')
                if os.path.exists(global_path):
                    with open(global_path, 'r') as f: return jsonify(protect_large_ints(json.load(f)))
            return jsonify({})
        except: return jsonify({})

def _strip_channels(accounts):
    """Channels come from the CHANNEL_ID env var now, so never store them per account."""
    return [{k: v for k, v in a.items() if k != 'channels'} for a in accounts]

@app.route('/api/accounts/config', methods=['GET', 'POST'])
@login_required
def accounts_config_api():
    user = g.user
    if request.method == 'POST':
        payload = request.get_json(silent=True) or {}
        accounts = payload if isinstance(payload, list) else payload.get('accounts', [])
        if not isinstance(accounts, list) or not all(isinstance(a, dict) for a in accounts):
            return jsonify({"status": "error", "message": "accounts must be a list of objects"}), 400
        accounts = _strip_channels(accounts)
        try:
            with _accounts_lock:
                if not user['is_admin']:
                    # A regular user replaces only their own entries and can never take over a token
                    # that is already registered under someone else (or under no owner).
                    existing = _read_accounts_list()
                    foreign_tokens = {a.get('token') for a in existing if a.get('token') and str(a.get('owner')) != user['id']}
                    mine = []
                    for a in accounts:
                        if a.get('token') and a['token'] in foreign_tokens:
                            return jsonify({"status": "error", "message": "One of these tokens is already registered by another user"}), 409
                        mine.append({**a, 'owner': user['id']})
                    accounts = [a for a in existing if str(a.get('owner')) != user['id']] + mine
                with open(ACCOUNTS_FILE, 'w', encoding='utf-8') as f: json.dump({'accounts': accounts}, f, indent=4)
                with _json_cache_lock: _json_cache.pop(ACCOUNTS_FILE, None)
            from utils import proxy_manager
            proxy_manager.sync_proxy_assignments()
            for bot in state.bot_instances: bot.accounts = accounts
            state.log_command("SYS", "Accounts config updated. Restart recommended.", "success")
            return jsonify({"status": "success"})
        except Exception as e: return jsonify({"status": "error", "message": str(e)}), 500
    try:
        from utils import proxy_manager
        accounts = _read_accounts_list()
        if not user['is_admin']:
            accounts = [a for a in accounts if str(a.get('owner')) == user['id']]
        out = []
        for acc in accounts:
            acc = dict(acc)  # never mutate the cached copy
            acc.pop('channels', None)
            if acc.get('token'): acc['token_masked'] = proxy_manager.mask_token(acc['token'])
            out.append(acc)
        return jsonify({'accounts': out})
    except Exception: return jsonify({'accounts': []})

@app.route('/api/accounts', methods=['GET', 'POST'])
@admin_required
def accounts_api():
    if request.method == 'POST':
        new_accounts = request.json
        try:
            accounts_path = os.path.join(state.CONFIG_DIR, 'accounts.json')
            with open(accounts_path, 'w') as f: json.dump(new_accounts, f, indent=4)
            for bot in state.bot_instances: bot.accounts = new_accounts.get('accounts', new_accounts) if isinstance(new_accounts, dict) else new_accounts
            state.log_command("SYS", "Accounts updated successfully. Restart recommended.", "success")
            return jsonify({"status": "success"})
        except Exception as e: return jsonify({"status": "error", "message": str(e)}), 500
    else:
        try:
            accounts_path = os.path.join(state.CONFIG_DIR, 'accounts.json')
            with open(accounts_path, 'r') as f: return jsonify(json.load(f))
        except Exception: return jsonify([])

@app.route('/api/proxies', methods=['GET', 'POST'])
@admin_required
def proxies_api():
    from utils import proxy_manager
    if request.method == 'POST':
        payload = request.json or {}
        proxies = payload.get('proxies', [])
        proxy_manager.save_proxies(proxies)
        proxy_manager.sync_proxy_assignments()
        state.log_command("SYS", "Proxy pool saved", "success")
        return jsonify({"status": "success", "proxies": proxy_manager.load_proxies()})
    return jsonify({"proxies": proxy_manager.load_proxies()})

@app.route('/api/proxies/bulk', methods=['POST'])
@admin_required
def proxies_bulk():
    from utils import proxy_manager
    text = (request.json or {}).get('text', '')
    result = proxy_manager.bulk_import(text)
    state.log_command("SYS", f"Bulk imported {len(result['added'])} proxies", "success")
    return jsonify({"status": "success", "added": len(result['added']), "errors": result['errors'], "proxies": proxy_manager.load_proxies()})

@app.route('/api/proxies/test', methods=['POST'])
@admin_required
def proxies_test():
    from utils import proxy_manager
    payload = request.json or {}
    proxy_id = payload.get('id')
    async def _run():
        if proxy_id:
            proxy = proxy_manager.get_proxy_by_id(proxy_id)
            if not proxy: return {"ok": False, "error": "not found"}
            ok = await proxy_manager.test_proxy(proxy)
            proxies = proxy_manager.load_proxies()
            for p in proxies:
                if p.get('id') == proxy_id:
                    p['status'] = proxy['status']
                    p['last_check'] = proxy['last_check']
            proxy_manager.save_proxies(proxies)
            return {"ok": ok, "id": proxy_id, "status": proxy['status']}
        results = await proxy_manager.test_all_proxies()
        return {"results": results, "proxies": proxy_manager.load_proxies()}
    result = asyncio.run(_run())
    return jsonify({"status": "success", **result})

@app.route('/api/proxies/assign', methods=['POST'])
@admin_required
def proxies_assign():
    from utils import proxy_manager
    assigned = proxy_manager.auto_assign()
    state.log_command("SYS", f"Auto-assigned {len(assigned)} proxies to accounts", "success")
    return jsonify({"status": "success", "assigned": assigned, "proxies": proxy_manager.load_proxies()})

@app.route('/api/proxies/<proxy_id>', methods=['DELETE'])
@admin_required
def proxies_delete(proxy_id):
    from utils import proxy_manager
    proxy_manager.remove_proxy(proxy_id)
    state.log_command("SYS", f"Removed proxy {proxy_id}", "info")
    return jsonify({"status": "success", "proxies": proxy_manager.load_proxies()})

@app.route('/api/proxies/all', methods=['DELETE'])
@admin_required
def proxies_delete_all():
    from utils import proxy_manager
    proxy_manager.remove_all_proxies()
    state.log_command("SYS", "Deleted ALL proxies", "info")
    return jsonify({"status": "success", "proxies": []})

@app.route('/api/proxies/failed', methods=['DELETE'])
@admin_required
def proxies_delete_failed():
    from utils import proxy_manager
    count = proxy_manager.remove_failed_proxies()
    state.log_command("SYS", f"Deleted {count} failed proxies", "info")
    return jsonify({"status": "success", "count": count, "proxies": proxy_manager.load_proxies()})

@app.route('/api/security/test', methods=['POST'])
@login_required
def test_security():
    account_id = request.args.get('id')
    bot = get_bot(account_id)
    if not bot: return jsonify({'status': 'error', 'message': 'Bot not found'}), 404
    sec = bot.get_cog('Security')
    if sec:
        asyncio.run_coroutine_threadsafe(sec.play_beep(), bot.loop)
        sec._show_desktop_notification("Test: Neura Security Alert working!")
        sec._send_webhook("SYSTEM TEST", "This is a test of your security notification system. All systems are operational.")
        return jsonify({'status': 'success', 'message': 'Test signals sent'})
    return jsonify({'status': 'error', 'message': 'Security module not loaded'}), 500

@app.route('/api/control', methods=['POST'])
@login_required
def control():
    data = request.json
    action = data.get('action')
    account_id = data.get('id')
    bot = get_bot(account_id)
    if not bot: return jsonify({'success': False, 'error': 'Bot not found'})
    
    if action == 'stop':
        bot.paused = True
        bot.log("SYS", "Bot STOPPED via Dashboard")
    elif action == 'start':
        bot.paused = False
        bot.throttle_until = 0
        bot.log("SYS", "Bot RESUMED via Dashboard")
    elif action == 'cash':
        asyncio.run_coroutine_threadsafe(bot.send_message(f"{bot.prefix}cash", skip_typing=True, priority=True), bot.loop)
        state.log_command("CMD", "Manual Cash Check Sent", "info", bot_name=bot.username)
    return jsonify({'success': True})

@app.route('/api/security', methods=['POST'])
@login_required
def security():
    data = request.json
    action = data.get('action')
    account_id = data.get('id')
    bot = get_bot(account_id)
    if not bot: return jsonify({'success': False, 'error': 'Bot not found'})
    if action == 'resume':
        bot.paused = False
        bot.throttle_until = 0
        state.log_command("SEC", f"User Resumed {bot.username} from Security Alert", "success")
    return jsonify({'success': True})

@app.route('/api/captcha/current')
@login_required
def captcha_current():
    account_id = request.args.get('id')
    bot = get_bot(account_id)
    if not bot: return jsonify({'success': False})
    st = bot.stats
    captcha_data = st.get('current_captcha')
    if captcha_data and captcha_data.get('image_url'):
        timestamp = captcha_data.get('timestamp', 0)
        if time.time() - timestamp < 600:
            return jsonify({'success': True, 'url': captcha_data['image_url'], 'cash': captcha_data.get('cash', 16000), 'command': captcha_data.get('command_template', 'owo autohunt {cash} {password}'), 'age_seconds': int(time.time() - timestamp)})
        else:
            if 'current_captcha' in st: del st['current_captcha']
    return jsonify({'success': False, 'message': 'No active captcha'})

@app.route('/api/captcha/submit', methods=['POST'])
@login_required
def captcha_submit():
    data = request.json
    code = data.get('code', '').strip()
    account_id = data.get('id')
    bot = get_bot(account_id)
    if not bot: return jsonify({'success': False, 'error': 'Bot not found'})
    if not code: return jsonify({'success': False, 'error': 'No password provided'})
    
    st = bot.stats
    captcha_data = st.get('current_captcha')
    if not captcha_data: return jsonify({'success': False, 'error': 'No active captcha'})
    
    cash = captcha_data.get('cash', 16000)
    command_template = captcha_data.get('command_template', f"owo autohunt {cash} {{password}}")
    full_command = command_template.replace('{password}', code)
    
    asyncio.run_coroutine_threadsafe(bot.send_message(full_command, skip_typing=True, priority=True), bot.loop)
    if 'current_captcha' in st: del st['current_captcha']
    st['captchas_solved_today'] = st.get('captchas_solved_today', 0) + 1
    st['captcha_success_count'] = st.get('captcha_success_count', 0) + 1
    state.log_command("CMD", f"Captcha solution sent: {full_command}", bot_name=bot.username)
    return jsonify({'success': True, 'message': f'Captcha solution sent: {full_command}'})

@app.route('/api/captcha/balance', methods=['GET', 'POST'])
@login_required
def captcha_balance():
    account_id = request.args.get('id')
    bot = get_bot(account_id)
    if not bot: return jsonify({'balance': None, 'service': 'unknown', 'error': 'Bot not found'})
    
    cfg = bot.config.get('security', {}).get('captcha_solver', {})
    service = cfg.get('service', 'yescaptcha')
    api_key = ''
    
    if request.method == 'POST':
        data = request.json or {}
        if 'service' in data: service = data['service']
        if 'api_key' in data: api_key = data['api_key']
            
    if not api_key:
        if service == 'nopecha': api_key = cfg.get('nopecha_api_key', cfg.get('api_key', ''))
        elif service == 'anticaptcha': api_key = cfg.get('anticaptcha_api_key', cfg.get('api_key', ''))
        elif service == 'captchaly': api_key = cfg.get('captchaly_api_key', cfg.get('api_key', ''))
        else: api_key = cfg.get('yescaptcha_api_key', cfg.get('api_key', ''))

    temp_solver = None
    if service == 'nopecha':
        from modules.services.nopecha import NopeCaptchaService
        temp_solver = NopeCaptchaService(bot, api_key, "")
    elif service == 'anticaptcha':
        from modules.services.anticaptcha import AntiCaptchaService
        temp_solver = AntiCaptchaService(bot, api_key, "")
    elif service == 'captchaly':
        from modules.services.captchaly import CaptchalyService
        temp_solver = CaptchalyService(bot, api_key, "")
    else:
        from modules.services.yescaptcha import YesCaptchaService
        temp_solver = YesCaptchaService(bot, api_key, "")

    try:
        future = asyncio.run_coroutine_threadsafe(temp_solver.get_balance(), bot.loop)
        balance = future.result(timeout=10)
        return jsonify({'balance': balance, 'service': service, 'enabled': cfg.get('enabled', False)})
    except Exception as e:
        return jsonify({'balance': None, 'service': service, 'error': str(e)})

@app.route('/api/captcha/stats')
@login_required
def captcha_stats():
    account_id = request.args.get('id')
    bot = get_bot(account_id)
    st = bot.stats if bot else {}
    solved = st.get('captchas_solved_today', 0)
    success = st.get('captcha_success_count', 0)
    return jsonify({'solved': solved, 'success_rate': 100 if solved == 0 else round((success / max(solved, 1)) * 100)})

@app.route('/api/bot/command', methods=['POST'])
@login_required
def bot_command():
    data = request.json
    command = data.get('command', '').strip()
    account_id = data.get('id')
    bot = get_bot(account_id)
    if not bot: return jsonify({'success': False, 'error': 'Bot not found'})
    if not command: return jsonify({'success': False, 'error': 'No command provided'})
    asyncio.run_coroutine_threadsafe(bot.send_message(command, skip_typing=True, priority=True), bot.loop)
    state.log_command("CMD", f"Manual command sent: {command}", bot_name=bot.username)
    return jsonify({'success': True, 'message': f'Command sent: {command}'})

_pending_captchas = {}
def _visible_pending():
    if g.user['is_admin']:
        return dict(_pending_captchas)
    return {k: v for k, v in _pending_captchas.items() if get_bot(k)}

@app.route('/api/captcha_challenge', methods=['GET'])
@login_required
def get_captcha_challenge():
    account_id = request.args.get('account_id', type=str)
    pending = _visible_pending()
    if account_id and account_id in pending:
        return jsonify({'success': True, 'challenge': pending[account_id]})
    if pending:
        for acc_id, challenge in pending.items():
            return jsonify({'success': True, 'challenge': challenge, 'account_id': acc_id})
    return jsonify({'success': False, 'message': 'No captcha pending'})

@app.route('/api/captcha_solve', methods=['POST'])
@login_required
def submit_captcha_solution():
    import socket, requests
    data = request.get_json()
    account_id, token = data.get('account_id', ''), data.get('token', '')
    if not account_id or not token: return jsonify({'success': False, 'error': 'Missing account_id or token'})
    bot = get_bot(account_id)
    if not bot: return jsonify({'success': False, 'error': 'Bot not found'})
    
    _original_getaddrinfo = socket.getaddrinfo
    def patched_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        if host == 'owobot.com': return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('104.21.35.189', port))]
        return _original_getaddrinfo(host, port, family, type, proto, flags)
    socket.getaddrinfo = patched_getaddrinfo
    
    headers = {"Authorization": bot.token, "Content-Type": "application/json", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    try:
        response = requests.post("https://owobot.com/api/captcha/verify", json={"token": token}, headers=headers, verify=False, timeout=10)
        socket.getaddrinfo = _original_getaddrinfo
        if response.status_code == 200:
            from modules.web_solver import WebSolver
            WebSolver.mark_verification_done(account_id)
            clear_captcha_challenge(account_id)
            state.log_command("SEC", f"Captcha verified for account {account_id}", "success")
            return jsonify({'success': True, 'message': 'Captcha verified successfully'})
        else:
            state.log_command("SEC", f"Captcha verification failed: {response.text}", "error")
            return jsonify({'success': False, 'error': 'Invalid captcha token'})
    except Exception as e:
        socket.getaddrinfo = _original_getaddrinfo
        state.log_command("SEC", f"Verification error: {e}", "error")
        return jsonify({'success': False, 'error': str(e)})
    
@app.route('/api/captcha/oauth_url', methods=['POST'])
@login_required
def captcha_oauth_url():
    data = request.get_json()
    account_id = data.get('account_id')
    if not account_id: return jsonify({'success': False, 'error': 'Missing account_id'})
    bot = get_bot(account_id)
    if not bot: return jsonify({'success': False, 'error': 'Bot not found'})
    
    import aiohttp, asyncio
    auth_url = "https://discord.com/api/v9/oauth2/authorize?client_id=408785106942164992&response_type=code&redirect_uri=https://owobot.com/api/auth/discord/redirect&scope=identify guilds"
    
    async def get_redirect_url():
        headers = {"Authorization": bot.token, "Content-Type": "application/json", "User-Agent": "Mozilla/5.0"}
        async with aiohttp.ClientSession(headers=headers) as session:
            auth_payload = {"authorize": True, "permissions": "0", "integration_type": 0, "location_context": {"guild_id": "10000", "channel_id": "10000", "channel_type": 10000}}
            async with session.post(auth_url, json=auth_payload) as resp:
                if resp.status != 200: return None
                return (await resp.json()).get("location")
    
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    redirect_url = loop.run_until_complete(get_redirect_url())
    loop.close()
    if not redirect_url: return jsonify({'success': False, 'error': 'Failed to get OAuth URL'})
    return jsonify({'success': True, 'url': redirect_url})

@app.route('/api/captcha/pending', methods=['GET'])
@login_required
def pending_captchas():
    pending = [{'account_id': k, 'account_name': v.get('account_name', k), 'created_at': v.get('created_at', time.time())} for k, v in _visible_pending().items()]
    return jsonify({'pending': pending})

def register_captcha_challenge(account_id, challenge_data):
    _pending_captchas[account_id] = {'account_id': account_id, 'created_at': time.time(), **challenge_data}
    state.log_command("SEC", f"Captcha challenge registered for account {account_id}", "info")

def clear_captcha_challenge(account_id):
    if account_id in _pending_captchas:
        _pending_captchas.pop(account_id, None)
        state.log_command("SEC", f"Captcha challenge cleared for account {account_id}", "info")
