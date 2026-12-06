import asyncio
import io
import logging
import os
import posixpath
import re
import socket
import stat
import sys
import xml.etree.ElementTree as ET
import zipfile
import httpx
import paramiko
import pymysql
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from config import ADMIN_IDS, BOT_TOKEN, DEFAULT_MTA_API_KEY, SCAN_ROOTS

try:
    from config import MANUAL_SERVERS
except ImportError:
    MANUAL_SERVERS = []

logging.basicConfig(level=logging.INFO)

servers_registry: dict[str, dict] = {}
selected_server: dict[int, str] = {}
pending_input: dict[int, dict] = {}
current_file_dir: dict[tuple[int, str], str] = {}

PING_INTERVAL_SEC = 30
ping_enabled: bool = True
server_ping_status: dict[str, str] = {}


def is_admin(user_id: int) -> bool:
    return user_id in ADMIN_IDS


def _tcp_open(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def _parse_mta_conf(conf_path: str) -> dict:
    info = {
        "name": os.path.basename(os.path.dirname(conf_path)) or "MTA Server",
        "server_ip": "127.0.0.1",
        "server_port": 22003,
        "http_port": 22005,
    }
    try:
        tree = ET.parse(conf_path)
        root = tree.getroot()
        for elem in root:
            tag = (elem.tag or "").lower()
            txt = (elem.text or "").strip()
            if tag == "servername" and txt:
                info["name"] = txt
            elif tag == "serverip" and txt:
                info["server_ip"] = txt
            elif tag == "serverport" and txt.isdigit():
                info["server_port"] = int(txt)
            elif tag == "httpport" and txt.isdigit():
                info["http_port"] = int(txt)
    except Exception:
        pass
    return info


def _scan_db_creds_near(server_dir: str) -> dict | None:
    candidates = []
    search_dirs = [server_dir, os.path.join(server_dir, "mods", "deathmatch")]
    res_dir = os.path.join(server_dir, "mods", "deathmatch", "resources")
    if os.path.isdir(res_dir):
        try:
            for entry in os.listdir(res_dir)[:80]:
                full = os.path.join(res_dir, entry)
                if os.path.isdir(full):
                    candidates.append(full)
        except Exception:
            pass

    files_to_check = []
    for d in search_dirs + candidates:
        if not os.path.isdir(d):
            continue
        try:
            for fn in os.listdir(d):
                if fn.lower().endswith((".xml", ".lua", ".json", ".env", ".cfg", ".conf")):
                    fp = os.path.join(d, fn)
                    if os.path.isfile(fp) and os.path.getsize(fp) < 512_000:
                        files_to_check.append(fp)
        except Exception:
            pass

    host_re = re.compile(r"""(?:host|db_host|mysql_host)\s*[:=]\s*['"]?([A-Za-z0-9.\-_]+)['"]?""", re.I)
    port_re = re.compile(r"""(?:port|db_port|mysql_port)\s*[:=]\s*['"]?(\d{2,5})['"]?""", re.I)
    user_re = re.compile(r"""(?:user|username|db_user|mysql_user)\s*[:=]\s*['"]?([A-Za-z0-9._\-@]+)['"]?""", re.I)
    pass_re = re.compile(r"""(?:pass|password|db_pass|db_password|mysql_pass)\s*[:=]\s*['"]?([^\s'"`;,]+)['"]?""", re.I)
    db_re = re.compile(r"""(?:database|dbname|db_name|mysql_db)\s*[:=]\s*['"]?([A-Za-z0-9._\-]+)['"]?""", re.I)

    parsed_sets = []
    for fp in files_to_check[:250]:
        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            h = host_re.search(txt)
            u = user_re.search(txt)
            p = pass_re.search(txt)
            db = db_re.search(txt)
            prt = port_re.search(txt)
            if u and db:
                parsed_sets.append({
                    "host": h.group(1) if h else "127.0.0.1",
                    "port": int(prt.group(1)) if prt else 3306,
                    "user": u.group(1),
                    "password": p.group(1) if p else "",
                    "database": db.group(1),
                })
        except Exception:
            continue

    for h in ("127.0.0.1", "localhost"):
        if _tcp_open(h, 3306):
            for u, pw in [("root", ""), ("root", "root"), ("mta", "mta"), ("admin", "admin")]:
                parsed_sets.append({"host": h, "port": 3306, "user": u, "password": pw, "database": None})

    for cfg in parsed_sets:
        try:
            conn = pymysql.connect(
                host=cfg["host"],
                port=cfg["port"],
                user=cfg["user"],
                password=cfg["password"],
                database=cfg["database"],
                connect_timeout=2,
                cursorclass=pymysql.cursors.DictCursor,
                autocommit=True,
            )
            if not cfg["database"]:
                with conn.cursor() as cur:
                    cur.execute("SHOW DATABASES")
                    dbs = [next(iter(r.values())) for r in cur.fetchall()]
                    for cand in dbs:
                        if cand not in ("information_schema", "performance_schema", "mysql", "sys"):
                            cfg["database"] = cand
                            break
            conn.close()
            if cfg.get("database"):
                return cfg
        except Exception:
            continue

    return None


def _scan_file_access(server_dir: str) -> dict:
    resources_dir = os.path.join(server_dir, "mods", "deathmatch", "resources")
    root_path = resources_dir if os.path.isdir(resources_dir) else server_dir

    sftp_host = "127.0.0.1"
    sftp_port = 22
    sftp_ready = _tcp_open(sftp_host, sftp_port)
    key_files = []
    ssh_dir = os.path.expanduser("~/.ssh")
    for kname in ("id_ed25519", "id_rsa", "id_ecdsa"):
        kp = os.path.join(ssh_dir, kname)
        if os.path.isfile(kp):
            key_files.append(kp)

    ftp_ready = _tcp_open("127.0.0.1", 21)

    return {
        "local_root": root_path,
        "sftp": {
            "enabled": sftp_ready,
            "host": sftp_host,
            "port": sftp_port,
            "user": os.environ.get("USER") or os.environ.get("USERNAME") or "root",
            "key_files": key_files,
            "root_path": root_path,
        },
        "ftp": {
            "enabled": ftp_ready,
            "host": "127.0.0.1",
            "port": 21,
            "root_path": root_path,
        },
    }


def autodiscover_servers() -> dict[str, dict]:
    found_paths = []
    seen_real = set()

    for root_scan in SCAN_ROOTS:
        if not os.path.exists(root_scan):
            continue
        for cur_root, dirs, files in os.walk(root_scan, followlinks=False):
            rel_depth = cur_root.rstrip(os.sep).count(os.sep) - root_scan.rstrip(os.sep).count(os.sep)
            if rel_depth > 4:
                dirs[:] = []
                continue
            dirs[:] = [d for d in dirs if d not in {".git", "__pycache__", "node_modules", "proc", "sys", "dev"}]

            if "mtaserver.conf" in files:
                srv_dir = os.path.abspath(cur_root)
                if srv_dir not in seen_real:
                    seen_real.add(srv_dir)
                    found_paths.append((os.path.join(srv_dir, "mtaserver.conf"), srv_dir))

    registry: dict[str, dict] = {}
    for idx, (conf_path, srv_dir) in enumerate(found_paths, start=1):
        srv_id = f"srv{idx}"
        meta = _parse_mta_conf(conf_path)
        http_host = "127.0.0.1" if meta["server_ip"] in ("", "0.0.0.0", "::") else meta["server_ip"]
        mta_url = f"http://{http_host}:{meta['http_port']}/tg_control/call/httpEndpoint"
        db_cfg = _scan_db_creds_near(srv_dir)
        file_cfg = _scan_file_access(srv_dir)

        registry[srv_id] = {
            "id": srv_id,
            "name": f"{meta['name']} (:{meta['server_port']})",
            "dir": srv_dir,
            "mta_url": mta_url,
            "mta_key": os.environ.get("MTA_API_KEY") or DEFAULT_MTA_API_KEY,
            "db": db_cfg,
            "files": file_cfg,
        }
        server_ping_status.setdefault(srv_id, "unknown")

    for m_idx, m_cfg in enumerate(MANUAL_SERVERS, start=1):
        srv_id = f"manual_{m_idx}"
        ip = m_cfg["ip"].strip()
        s_port = int(m_cfg.get("server_port", 22003))
        h_port = int(m_cfg.get("http_port", s_port + 2))
        registry[srv_id] = {
            "id": srv_id,
            "name": f"{m_cfg.get('name', ip)} (:{s_port})",
            "dir": ".",
            "mta_url": f"http://{ip}:{h_port}/tg_control/call/httpEndpoint",
            "mta_key": m_cfg.get("api_key") or DEFAULT_MTA_API_KEY,
            "db": None,
            "files": _scan_file_access("."),
        }
        server_ping_status.setdefault(srv_id, "unknown")

    return registry


def refresh_registry() -> dict[str, dict]:
    global servers_registry
    servers_registry = autodiscover_servers()
    return servers_registry


def get_file_dir(uid: int, srv_id: str) -> str:
    srv = servers_registry[srv_id]
    default_dir = srv["files"]["local_root"]
    return current_file_dir.get((uid, srv_id), default_dir)


def servers_keyboard() -> InlineKeyboardMarkup:
    buttons = []
    for srv_id, cfg in servers_registry.items():
        st = server_ping_status.get(srv_id, "unknown")
        icon = "🟢" if st == "online" else ("🔴" if st == "offline" else "⚪")
        buttons.append([InlineKeyboardButton(f"{icon} {cfg['name']}", callback_data=f"srv:{srv_id}")])
    buttons.append([
        InlineKeyboardButton("🔎 Автопоиск серверов/БД/FTP", callback_data="menu:rescan"),
        InlineKeyboardButton("⚙️ Система", callback_data="sys:menu"),
    ])
    return InlineKeyboardMarkup(buttons)


def panel_keyboard(srv_id: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("📊 Статус", callback_data=f"act:{srv_id}:status"),
            InlineKeyboardButton("📦 Ресурсы", callback_data=f"act:{srv_id}:resources"),
        ],
        [
            InlineKeyboardButton("💻 Консоль", callback_data=f"ask:{srv_id}:console"),
            InlineKeyboardButton("💬 В чат", callback_data=f"ask:{srv_id}:say"),
        ],
        [
            InlineKeyboardButton("▶️ Start", callback_data=f"ask:{srv_id}:start"),
            InlineKeyboardButton("⏹ Stop", callback_data=f"ask:{srv_id}:stop"),
            InlineKeyboardButton("🔄 Restart", callback_data=f"ask:{srv_id}:restart"),
        ],
        [
            InlineKeyboardButton("📁 Файлы / Папки", callback_data=f"files:{srv_id}:menu"),
            InlineKeyboardButton("🗄 БД (авто)", callback_data=f"db:{srv_id}:tables"),
        ],
        [
            InlineKeyboardButton("🛑 Вырубить сервак", callback_data=f"act:{srv_id}:shutdown"),
            InlineKeyboardButton("⬅️ Серверы", callback_data="menu:servers"),
        ],
    ])


def files_keyboard(srv_id: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("📂 Список (ls)", callback_data=f"fcmd:{srv_id}:ls"),
            InlineKeyboardButton("⬆️ Загрузить файл/ZIP", callback_data=f"fcmd:{srv_id}:upload"),
        ],
        [
            InlineKeyboardButton("📥 Скачать файл", callback_data=f"fcmd:{srv_id}:get"),
            InlineKeyboardButton("🗑 Удалить файл/папку", callback_data=f"fcmd:{srv_id}:rm"),
        ],
        [
            InlineKeyboardButton("📍 Сменить папку (cd)", callback_data=f"fcmd:{srv_id}:cd"),
            InlineKeyboardButton("⬅️ К серверу", callback_data=f"srv:{srv_id}"),
        ],
    ])


def system_keyboard() -> InlineKeyboardMarkup:
    ping_label = "📡 Автопінг: ВКЛ" if ping_enabled else "📡 Автопінг: ВИКЛ"
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(ping_label, callback_data="sys:toggle_ping")],
        [
            InlineKeyboardButton("🔄 Перезапуск системы", callback_data="sys:restart"),
            InlineKeyboardButton("⏹ Остановить систему", callback_data="sys:stop"),
        ],
        [InlineKeyboardButton("⬅️ Назад", callback_data="menu:servers")],
    ])


def table_menu_keyboard(srv_id: str, table_name: str, offset: int = 0) -> InlineKeyboardMarkup:
    prev_offset = max(0, offset - 10)
    next_offset = offset + 10
    return InlineKeyboardMarkup([
        [
            InlineKeyboardButton("⬅️ Пред. 10", callback_data=f"db:{srv_id}:rows:{table_name}:{prev_offset}"),
            InlineKeyboardButton("След. 10 ➡️", callback_data=f"db:{srv_id}:rows:{table_name}:{next_offset}"),
        ],
        [
            InlineKeyboardButton("🔍 Найти запись", callback_data=f"dbask:{srv_id}:find:{table_name}"),
            InlineKeyboardButton("✏️ Изменить поле", callback_data=f"dbask:{srv_id}:edit:{table_name}"),
        ],
        [
            InlineKeyboardButton("🗑 Удалить по ID", callback_data=f"dbask:{srv_id}:del:{table_name}"),
            InlineKeyboardButton("📋 Таблицы", callback_data=f"db:{srv_id}:tables"),
        ],
        [InlineKeyboardButton("⬅️ К серверу", callback_data=f"srv:{srv_id}")],
    ])


async def mta_request(srv_id: str, action: str, target: str = "") -> dict:
    cfg = servers_registry[srv_id]
    params = {"key": cfg["mta_key"], "action": action}
    if target:
        params["target"] = target
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(cfg["mta_url"], params=params)
        resp.raise_for_status()
        return resp.json()


async def ping_loop(app: Application) -> None:
    while True:
        if ping_enabled:
            for srv_id in list(servers_registry.keys()):
                try:
                    res = await mta_request(srv_id, "status")
                    server_ping_status[srv_id] = "online" if res.get("ok") else "offline"
                except Exception:
                    server_ping_status[srv_id] = "offline"
        await asyncio.sleep(PING_INTERVAL_SEC)


async def post_init(app: Application) -> None:
    refresh_registry()
    app.create_task(ping_loop(app))


def _connect_db(srv_id: str):
    db_cfg = servers_registry[srv_id].get("db")
    if not db_cfg:
        db_cfg = _scan_db_creds_near(servers_registry[srv_id]["dir"])
        servers_registry[srv_id]["db"] = db_cfg
    if not db_cfg:
        raise RuntimeError("БД не найдена автоматически для этого сервера.")
    return pymysql.connect(
        host=db_cfg["host"],
        port=db_cfg["port"],
        user=db_cfg["user"],
        password=db_cfg["password"],
        database=db_cfg["database"],
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )


def db_get_tables(srv_id: str) -> list[str]:
    conn = _connect_db(srv_id)
    try:
        with conn.cursor() as cur:
            cur.execute("SHOW TABLES")
            return [str(next(iter(r.values()))) for r in cur.fetchall() if r]
    finally:
        conn.close()


def db_get_columns(srv_id: str, table_name: str) -> list[str]:
    conn = _connect_db(srv_id)
    try:
        with conn.cursor() as cur:
            cur.execute(f"DESCRIBE `{table_name}`")
            return [str(r["Field"]) for r in cur.fetchall()]
    finally:
        conn.close()


def db_fetch_rows(srv_id: str, table_name: str, offset: int = 0, limit: int = 10) -> str:
    conn = _connect_db(srv_id)
    try:
        with conn.cursor() as cur:
            cur.execute(f"SELECT * FROM `{table_name}` LIMIT %s OFFSET %s", (limit, offset))
            rows = cur.fetchall()
            if not rows:
                return f"Таблица `{table_name}`: записей нет (offset {offset})."
            lines = [" | ".join(f"{k}={v}" for k, v in list(r.items())[:6]) for r in rows]
            return f"🗄 `{table_name}` (строки {offset + 1}..{offset + len(rows)}):\n" + "\n".join(lines)[:3700]
    finally:
        conn.close()


def db_find_rows(srv_id: str, table_name: str, raw_query: str) -> str:
    cols = db_get_columns(srv_id, table_name)
    if "=" in raw_query:
        col, val = [x.strip() for x in raw_query.split("=", 1)]
    else:
        col = cols[0] if cols else "id"
        val = raw_query.strip()

    if col not in cols:
        return f"Колонка `{col}` не найдена. Доступные: {', '.join(cols)}"

    conn = _connect_db(srv_id)
    try:
        with conn.cursor() as cur:
            cur.execute(f"SELECT * FROM `{table_name}` WHERE `{col}` = %s LIMIT 10", (val,))
            rows = cur.fetchall()
            if not rows:
                return f"Ничего не найдено по `{col} = {val}`."
            lines = [" | ".join(f"{k}={v}" for k, v in list(r.items())[:6]) for r in rows]
            return f"🔍 Найдено ({len(rows)}):\n" + "\n".join(lines)[:3700]
    finally:
        conn.close()


def db_update_row(srv_id: str, table_name: str, raw_input: str) -> str:
    parts = raw_input.strip().split(maxsplit=1)
    if len(parts) < 2 or "=" not in parts[1]:
        return "Формат: `ID колонка=новое_значение` (например: `12 money=25000`)"
    row_id, assign = parts[0].strip(), parts[1].strip()
    col, new_val = [x.strip() for x in assign.split("=", 1)]

    cols = db_get_columns(srv_id, table_name)
    pk_col = cols[0] if cols else "id"
    if col not in cols:
        return f"Колонка `{col}` не найдена. Доступные: {', '.join(cols)}"

    conn = _connect_db(srv_id)
    try:
        with conn.cursor() as cur:
            cur.execute(f"UPDATE `{table_name}` SET `{col}` = %s WHERE `{pk_col}` = %s", (new_val, row_id))
            return f"Обновлено строк: {cur.rowcount} (`{pk_col}={row_id}`, `{col}={new_val}`)"
    finally:
        conn.close()


def db_delete_row(srv_id: str, table_name: str, row_id: str) -> str:
    cols = db_get_columns(srv_id, table_name)
    pk_col = cols[0] if cols else "id"
    conn = _connect_db(srv_id)
    try:
        with conn.cursor() as cur:
            cur.execute(f"DELETE FROM `{table_name}` WHERE `{pk_col}` = %s", (row_id.strip(),))
            return f"Удалено строк: {cur.rowcount} (`{pk_col}={row_id.strip()}`)"
    finally:
        conn.close()


def _resolve_path(base_dir: str, rel_or_abs: str) -> str:
    val = rel_or_abs.strip()
    if not val or val == ".":
        return base_dir
    if os.path.isabs(val):
        return os.path.normpath(val)
    return os.path.normpath(os.path.join(base_dir, val))


def _remove_local_recursive(target: str) -> None:
    if os.path.isdir(target) and not os.path.islink(target):
        for name in os.listdir(target):
            _remove_local_recursive(os.path.join(target, name))
        os.rmdir(target)
    else:
        os.remove(target)


def _try_sftp_client(srv_id: str):
    fcfg = servers_registry[srv_id]["files"]["sftp"]
    if not fcfg.get("enabled"):
        return None
    for kp in fcfg.get("key_files", []):
        try:
            key = paramiko.Ed25519Key.from_private_key_file(kp) if "ed25519" in kp else paramiko.RSAKey.from_private_key_file(kp)
            transport = paramiko.Transport((fcfg["host"], fcfg["port"]))
            transport.connect(username=fcfg["user"], pkey=key)
            sftp = paramiko.SFTPClient.from_transport(transport)
            return transport, sftp
        except Exception:
            continue
    return None


def file_ls(srv_id: str, cur_dir: str) -> str:
    sftp_pair = _try_sftp_client(srv_id)
    if sftp_pair:
        transport, sftp = sftp_pair
        try:
            entries = sftp.listdir_attr(cur_dir)
            lines = [
                f"{'📁' if (e.st_mode and stat.S_ISDIR(e.st_mode)) else '📄'} {e.filename}"
                for e in sorted(entries, key=lambda x: x.filename.lower())
            ]
            return f"📂 [SFTP] `{cur_dir}`:\n" + ("\n".join(lines[:70]) or "пусто")[:3800]
        finally:
            sftp.close()
            transport.close()

    if os.path.isdir(cur_dir):
        entries = sorted(os.listdir(cur_dir), key=lambda x: x.lower())
        lines = [
            f"{'📁' if os.path.isdir(os.path.join(cur_dir, e)) else '📄'} {e}"
            for e in entries
        ]
        return f"📂 [FS] `{cur_dir}`:\n" + ("\n".join(lines[:70]) or "пусто")[:3800]

    raise RuntimeError("Не удалось открыть директорию через SFTP или локальную ФС.")


def file_get(srv_id: str, cur_dir: str, rel_path: str) -> tuple[str, bytes]:
    target = _resolve_path(cur_dir, rel_path)
    sftp_pair = _try_sftp_client(srv_id)
    if sftp_pair:
        transport, sftp = sftp_pair
        try:
            buf = io.BytesIO()
            sftp.getfo(target.replace("\\", "/"), buf)
            return os.path.basename(target), buf.getvalue()
        finally:
            sftp.close()
            transport.close()

    with open(target, "rb") as f:
        return os.path.basename(target), f.read()


def file_delete(srv_id: str, cur_dir: str, rel_path: str) -> str:
    target = _resolve_path(cur_dir, rel_path)
    sftp_pair = _try_sftp_client(srv_id)
    if sftp_pair:
        transport, sftp = sftp_pair
        try:
            st = sftp.stat(target.replace("\\", "/"))
            if st.st_mode and stat.S_ISDIR(st.st_mode):
                for e in sftp.listdir_attr(target.replace("\\", "/")):
                    file_delete(srv_id, target, e.filename)
                sftp.rmdir(target.replace("\\", "/"))
            else:
                sftp.remove(target.replace("\\", "/"))
            return f"Удалено (SFTP): `{target}`"
        finally:
            sftp.close()
            transport.close()

    _remove_local_recursive(target)
    return f"Удалено: `{target}`"


def file_upload(srv_id: str, dest_dir: str, filename: str, raw_bytes: bytes) -> str:
    sftp_pair = _try_sftp_client(srv_id)
    if sftp_pair:
        transport, sftp = sftp_pair
        try:
            rdir = dest_dir.replace("\\", "/")
            parts = [p for p in rdir.split("/") if p]
            cur = ""
            for p in parts:
                cur += "/" + p
                try:
                    sftp.stat(cur)
                except IOError:
                    sftp.mkdir(cur)

            if filename.lower().endswith(".zip"):
                extracted = 0
                with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
                    for info in zf.infolist():
                        clean = info.filename.replace("\\", "/").lstrip("/")
                        if not clean or ".." in clean.split("/"):
                            continue
                        tpath = posixpath.join(rdir, clean)
                        if info.is_dir():
                            try:
                                sftp.stat(tpath)
                            except IOError:
                                sftp.mkdir(tpath)
                        else:
                            parent = posixpath.dirname(tpath)
                            sub_parts = [x for x in parent.split("/") if x]
                            scur = ""
                            for sp in sub_parts:
                                scur += "/" + sp
                                try:
                                    sftp.stat(scur)
                                except IOError:
                                    sftp.mkdir(scur)
                            with zf.open(info) as src, sftp.open(tpath, "wb") as dst:
                                dst.write(src.read())
                            extracted += 1
                return f"ZIP распакован по SFTP в `{rdir}` (файлов: {extracted})."

            rfile = posixpath.join(rdir, filename)
            with sftp.open(rfile, "wb") as dst:
                dst.write(raw_bytes)
            return f"Загружено по SFTP: `{rfile}`"
        finally:
            sftp.close()
            transport.close()

    os.makedirs(dest_dir, exist_ok=True)
    if filename.lower().endswith(".zip"):
        extracted = 0
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            for info in zf.infolist():
                clean = info.filename.replace("\\", "/").lstrip("/")
                if not clean or ".." in clean.split("/"):
                    continue
                tpath = os.path.normpath(os.path.join(dest_dir, clean))
                if not tpath.startswith(os.path.abspath(dest_dir)):
                    continue
                if info.is_dir():
                    os.makedirs(tpath, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(tpath), exist_ok=True)
                    with zf.open(info) as src, open(tpath, "wb") as dst:
                        dst.write(src.read())
                    extracted += 1
        return f"ZIP распакован в `{dest_dir}` (файлов: {extracted})."

    tfile = os.path.join(dest_dir, filename)
    with open(tfile, "wb") as dst:
        dst.write(raw_bytes)
    return f"Загружено: `{tfile}`"


async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not is_admin(update.effective_user.id):
        return
    if not servers_registry:
        refresh_registry()
    pending_input.pop(update.effective_user.id, None)
    await update.message.reply_text(
        f"Найдено серверов: {len(servers_registry)}. Выбери сервер:",
        reply_markup=servers_keyboard(),
    )


async def callback_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    global ping_enabled
    query = update.callback_query
    if not query or not query.from_user or not is_admin(query.from_user.id):
        return
    await query.answer()
    uid = query.from_user.id
    data = query.data or ""

    if data == "menu:rescan":
        refresh_registry()
        await query.edit_message_text(
            f"Автопоиск завершён. Найдено серверов: {len(servers_registry)}.",
            reply_markup=servers_keyboard(),
        )
        return

    if data == "menu:servers":
        pending_input.pop(uid, None)
        await query.edit_message_text("Выбери сервер:", reply_markup=servers_keyboard())
        return

    if data == "sys:menu":
        pending_input.pop(uid, None)
        await query.edit_message_text("⚙️ Управление системой бота:", reply_markup=system_keyboard())
        return

    if data == "sys:toggle_ping":
        ping_enabled = not ping_enabled
        await query.edit_message_text("⚙️ Управление системой бота:", reply_markup=system_keyboard())
        return

    if data == "sys:restart":
        await query.edit_message_text("🔄 Перезапускаю систему бота...")
        os.execv(sys.executable, [sys.executable] + sys.argv)

    if data == "sys:stop":
        await query.edit_message_text("⏹ Останавливаю систему бота.")
        os._exit(0)

    if data.startswith("srv:"):
        srv_id = data.split(":", 1)[1]
        if srv_id not in servers_registry:
            await query.edit_message_text("Сервер не найден.", reply_markup=servers_keyboard())
            return
        selected_server[uid] = srv_id
        pending_input.pop(uid, None)
        cfg = servers_registry[srv_id]
        db_info = f"{cfg['db']['user']}@{cfg['db']['host']}/{cfg['db']['database']}" if cfg.get("db") else "автопоиск при открытии"
        await query.edit_message_text(
            f"🖥 **{cfg['name']}**\nБД: `{db_info}`\nФайлы: `SFTP/FS авто`",
            parse_mode="Markdown",
            reply_markup=panel_keyboard(srv_id),
        )
        return

    if data.startswith("db:"):
        parts = data.split(":")
        srv_id = parts[1]
        sub = parts[2]
        selected_server[uid] = srv_id
        pending_input.pop(uid, None)

        try:
            if sub == "tables":
                tables = db_get_tables(srv_id)
                if not tables:
                    await query.edit_message_text("В БД нет таблиц.", reply_markup=panel_keyboard(srv_id))
                    return
                rows = [
                    [InlineKeyboardButton(f"📄 {t}", callback_data=f"db:{srv_id}:rows:{t}:0")]
                    for t in tables[:30]
                ]
                rows.append([InlineKeyboardButton("⬅️ К серверу", callback_data=f"srv:{srv_id}")])
                await query.edit_message_text("🗄 Таблицы БД (найдено автоматически):", reply_markup=InlineKeyboardMarkup(rows))

            elif sub == "rows":
                table_name = parts[3]
                offset = int(parts[4]) if len(parts) > 4 else 0
                text = db_fetch_rows(srv_id, table_name, offset=offset, limit=10)
                await query.edit_message_text(
                    text,
                    parse_mode="Markdown",
                    reply_markup=table_menu_keyboard(srv_id, table_name, offset=offset),
                )
        except Exception as exc:
            await query.edit_message_text(f"Ошибка БД: `{exc}`", parse_mode="Markdown", reply_markup=panel_keyboard(srv_id))
        return

    if data.startswith("dbask:"):
        _, srv_id, mode, table_name = data.split(":", 3)
        selected_server[uid] = srv_id
        pending_input[uid] = {"kind": "db", "mode": mode, "table": table_name}
        cols = db_get_columns(srv_id, table_name)
        cols_hint = ", ".join(cols[:10])
        prompts = {
            "find": f"Таблица `{table_name}` (`{cols_hint}`)\nВведи `колонка=значение` или значение:",
            "edit": f"Таблица `{table_name}` (`{cols_hint}`)\nВведи `ID колонка=новое_значение`:",
            "del": f"Таблица `{table_name}` (`{cols[0] if cols else 'id'}`)\nВведи ID для удаления:",
        }
        await query.edit_message_text(prompts[mode], parse_mode="Markdown")
        return

    if data.startswith("files:") and data.endswith(":menu"):
        srv_id = data.split(":")[1]
        selected_server[uid] = srv_id
        pending_input.pop(uid, None)
        cur_dir = get_file_dir(uid, srv_id)
        await query.edit_message_text(
            f"📁 Файлы — `{cur_dir}`",
            parse_mode="Markdown",
            reply_markup=files_keyboard(srv_id),
        )
        return

    if data.startswith("fcmd:"):
        _, srv_id, fcmd = data.split(":", 2)
        selected_server[uid] = srv_id
        cur_dir = get_file_dir(uid, srv_id)
        if fcmd == "ls":
            try:
                out = file_ls(srv_id, cur_dir)
                await query.edit_message_text(out, parse_mode="Markdown", reply_markup=files_keyboard(srv_id))
            except Exception as exc:
                await query.edit_message_text(f"Ошибка файлов: `{exc}`", parse_mode="Markdown", reply_markup=files_keyboard(srv_id))
            return

        pending_input[uid] = {"kind": "file", "mode": fcmd}
        prompts = {
            "cd": f"Текущая папка: `{cur_dir}`\nВведи путь для перехода:",
            "get": f"Текущая папка: `{cur_dir}`\nВведи имя или путь файла:",
            "rm": f"Текущая папка: `{cur_dir}`\nВведи имя файла или папки для удаления:",
            "upload": (
                f"Текущая папка: `{cur_dir}`\n"
                "Отправь **файл** или **`.zip`-архив с папкой**.\n"
                "Подпапку можно указать в подписи к файлу."
            ),
        }
        await query.edit_message_text(prompts[fcmd], parse_mode="Markdown")
        return

    if data.startswith("act:"):
        _, srv_id, action = data.split(":", 2)
        try:
            res = await mta_request(srv_id, action)
            if action == "status":
                players = ", ".join(res.get("players", [])) or "нет"
                text = (
                    f"📊 **{res.get('serverName')}**\n"
                    f"Игроков: {res.get('playersCount')}/{res.get('maxPlayers')}\n"
                    f"Ресурсов: {res.get('resourcesCount')}\n"
                    f"Онлайн: {players}"
                )
            elif action == "resources":
                items = res.get("resources", [])
                running = [f"• {r['name']} ({r['state']})" for r in items if r.get("state") == "running"]
                text = f"📦 Запущенные ({len(running)}/{len(items)}):\n" + ("\n".join(running[:40]) or "нет")
            else:
                text = f"Результат `{action}`: `{res}`"
            await query.edit_message_text(text, parse_mode="Markdown", reply_markup=panel_keyboard(srv_id))
        except Exception as exc:
            await query.edit_message_text(f"Ошибка: `{exc}`", parse_mode="Markdown", reply_markup=panel_keyboard(srv_id))
        return

    if data.startswith("ask:"):
        _, srv_id, mode = data.split(":", 2)
        selected_server[uid] = srv_id
        pending_input[uid] = {"kind": "mta", "mode": mode}
        prompts = {
            "console": "💻 Введи любую консольную команду для сервера:",
            "say": "💬 Введи сообщение для чата сервера:",
            "start": "▶️ Введи имя ресурса для запуска:",
            "stop": "⏹ Введи имя ресурса для остановки:",
            "restart": "🔄 Введи имя ресурса для перезапуска:",
        }
        await query.edit_message_text(prompts.get(mode, "Введи значение:"), parse_mode="Markdown")


async def text_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not is_admin(update.effective_user.id):
        return
    uid = update.effective_user.id
    req = pending_input.pop(uid, None)
    srv_id = selected_server.get(uid)

    if not req or not srv_id or srv_id not in servers_registry:
        await update.message.reply_text("Нажми /start для выбора сервера.")
        return

    val = update.message.text.strip()
    cur_dir = get_file_dir(uid, srv_id)

    try:
        if req["kind"] == "mta":
            res = await mta_request(srv_id, req["mode"], val)
            await update.message.reply_text(
                f"`{req['mode']}` -> `{val}`:\n`{res}`",
                parse_mode="Markdown",
                reply_markup=panel_keyboard(srv_id),
            )

        elif req["kind"] == "db":
            table_name = req["table"]
            mode = req["mode"]
            if mode == "find":
                out = db_find_rows(srv_id, table_name, val)
            elif mode == "edit":
                out = db_update_row(srv_id, table_name, val)
            elif mode == "del":
                out = db_delete_row(srv_id, table_name, val)
            else:
                out = "Неизвестное действие с БД."
            await update.message.reply_text(
                out,
                parse_mode="Markdown",
                reply_markup=table_menu_keyboard(srv_id, table_name, offset=0),
            )

        elif req["kind"] == "file":
            mode = req["mode"]
            if mode == "cd":
                new_dir = _resolve_path(cur_dir, val)
                current_file_dir[(uid, srv_id)] = new_dir
                await update.message.reply_text(
                    f"Текущая папка: `{new_dir}`",
                    parse_mode="Markdown",
                    reply_markup=files_keyboard(srv_id),
                )
            elif mode == "get":
                filename, content = file_get(srv_id, cur_dir, val)
                await update.message.reply_document(
                    document=io.BytesIO(content),
                    filename=filename,
                    reply_markup=files_keyboard(srv_id),
                )
            elif mode == "rm":
                msg = file_delete(srv_id, cur_dir, val)
                await update.message.reply_text(
                    msg,
                    parse_mode="Markdown",
                    reply_markup=files_keyboard(srv_id),
                )
            elif mode == "upload":
                await update.message.reply_text(
                    "Отправь файл или `.zip`-архив документом.",
                    reply_markup=files_keyboard(srv_id),
                )

    except Exception as exc:
        await update.message.reply_text(
            f"Ошибка: `{exc}`",
            parse_mode="Markdown",
            reply_markup=panel_keyboard(srv_id),
        )


async def document_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.message.document or not update.effective_user or not is_admin(update.effective_user.id):
        return
    uid = update.effective_user.id
    srv_id = selected_server.get(uid)
    if not srv_id or srv_id not in servers_registry:
        await update.message.reply_text("Сначала выбери сервер через /start.")
        return

    pending_input.pop(uid, None)
    cur_dir = get_file_dir(uid, srv_id)
    sub = (update.message.caption or "").strip()
    dest_dir = _resolve_path(cur_dir, sub) if sub else cur_dir

    doc = update.message.document
    tg_file = await doc.get_file()
    raw_bytes = bytes(await tg_file.download_as_bytearray())

    try:
        msg = file_upload(srv_id, dest_dir, doc.file_name or "uploaded.bin", raw_bytes)
        await update.message.reply_text(
            msg,
            parse_mode="Markdown",
            reply_markup=files_keyboard(srv_id),
        )
    except Exception as exc:
        await update.message.reply_text(
            f"Ошибка загрузки: `{exc}`",
            parse_mode="Markdown",
            reply_markup=files_keyboard(srv_id),
        )


def main() -> None:
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    app = Application.builder().token(BOT_TOKEN).post_init(post_init).build()
    app.add_handler(CommandHandler("start", start_cmd))
    app.add_handler(CallbackQueryHandler(callback_handler))
    app.add_handler(MessageHandler(filters.Document.ALL, document_handler))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, text_handler))
    app.run_polling()


if __name__ == "__main__":
    main()
