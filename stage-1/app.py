#!/usr/bin/env python3
import json
import os
import sqlite3
import threading
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PORT = int(os.environ.get("PORT", "8080"))
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "state.db")

VERSION_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

def needs_idempotency(method, path):
    if method != "POST":
        return False
    if path in ("/releases", "/advisories", "/tokens", "/plans"):
        return True
    # /advisories/{id}/exploited
    m = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
    if m:
        return True
    # /deployments/{id}/scans
    m = re.fullmatch(r"/deployments/([^/]+)/scans", path)
    if m:
        return True
    # /deployments/{id}/changes
    m = re.fullmatch(r"/deployments/([^/]+)/changes", path)
    if m:
        return True
    return False

def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)

def parse_version(s):
    if not isinstance(s, str):
        return None
    m = VERSION_RE.match(s)
    if not m:
        return None
    return tuple(int(x) for x in m.groups())

def version_str(t):
    return f"{t[0]}.{t[1]}.{t[2]}"

def cmp_version(a, b):
    return (a > b) - (a < b)

def in_range(vt, r):
    intro = r.get("introduced")
    fixed = r.get("fixed")
    if intro is not None:
        it = parse_version(intro)
        if it is None or cmp_version(vt, it) < 0:
            return False
    if fixed is not None:
        ft = parse_version(fixed)
        if ft is None or cmp_version(vt, ft) >= 0:
            return False
    return True

def validate_version_field(v):
    return isinstance(v, str) and parse_version(v) is not None

def validate_name(pkg):
    return isinstance(pkg, str) and NAME_RE.match(pkg) is not None

def validate_id(s):
    return isinstance(s, str) and ID_RE.match(s) is not None

def parse_day(v):
    if not is_int(v) or v < 0:
        return None
    return v

def json_dumps(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, sort_keys=False)

class AppError(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.code = code
        self.message = message

def bad(status, code, message):
    raise AppError(status, code, message)

def ensure_obj(body):
    if not isinstance(body, dict):
        bad(422, "validation_failed", "body must be object")

def ensure_keys(obj, allowed, required=None):
    ensure_obj(obj)
    keys = set(obj.keys())
    allowed = set(allowed)
    if required is None:
        required = allowed
    required = set(required)
    if not required.issubset(keys):
        bad(422, "validation_failed", "missing field")
    if not keys.issubset(allowed):
        bad(422, "validation_failed", "unknown field")

def parse_version_required(v, field="version"):
    if not isinstance(v, str) or parse_version(v) is None:
        bad(422, "validation_failed", f"invalid {field}")
    return v

def parse_pkg(v):
    if not validate_name(v):
        bad(422, "validation_failed", "invalid package")
    return v

def parse_id_field(v, field="id"):
    if not validate_id(v):
        bad(422, "validation_failed", f"invalid {field}")
    return v

def parse_day_required(v):
    d = parse_day(v)
    if d is None:
        bad(422, "validation_failed", "invalid day")
    return d

class DB:
    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self._init()

    def _init(self):
        c = self.conn
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=FULL")
        c.executescript("""
        CREATE TABLE IF NOT EXISTS meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS teams (
            team_id TEXT PRIMARY KEY
        );
        CREATE TABLE IF NOT EXISTS deployments (
            deployment_id TEXT PRIMARY KEY,
            team_id TEXT NOT NULL,
            criticality INTEGER NOT NULL,
            windows TEXT NOT NULL,
            last_scan_day INTEGER
        );
        CREATE TABLE IF NOT EXISTS deployment_packages (
            deployment_id TEXT NOT NULL,
            package TEXT NOT NULL,
            version TEXT NOT NULL,
            PRIMARY KEY (deployment_id, package)
        );
        CREATE TABLE IF NOT EXISTS releases (
            package TEXT NOT NULL,
            version TEXT NOT NULL,
            day INTEGER NOT NULL,
            PRIMARY KEY (package, version)
        );
        CREATE TABLE IF NOT EXISTS advisories (
            advisory_id TEXT PRIMARY KEY,
            package TEXT NOT NULL,
            ranges_json TEXT NOT NULL,
            severity INTEGER NOT NULL,
            likelihood INTEGER NOT NULL,
            published_day INTEGER NOT NULL,
            exploited_day INTEGER
        );
        CREATE TABLE IF NOT EXISTS tokens (
            role TEXT PRIMARY KEY,
            token TEXT NOT NULL UNIQUE
        );
        CREATE TABLE IF NOT EXISTS token_history (
            token TEXT PRIMARY KEY
        );
        CREATE TABLE IF NOT EXISTS idempotency (
            scope TEXT NOT NULL,
            idem_key TEXT NOT NULL,
            method TEXT NOT NULL,
            path TEXT NOT NULL,
            body_hash TEXT NOT NULL,
            status INTEGER NOT NULL,
            response_json TEXT NOT NULL,
            PRIMARY KEY(scope, idem_key)
        );
        CREATE TABLE IF NOT EXISTS plans (
            day INTEGER PRIMARY KEY,
            slots INTEGER NOT NULL,
            upgrades_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS exposure_episodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            deployment_id TEXT NOT NULL,
            advisory_id TEXT NOT NULL,
            package TEXT NOT NULL,
            opened_day INTEGER NOT NULL,
            fix_by INTEGER NOT NULL,
            closed_day INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_exposure_open ON exposure_episodes(deployment_id, advisory_id, closed_day);
        CREATE INDEX IF NOT EXISTS idx_exposure_lookup ON exposure_episodes(advisory_id, deployment_id, closed_day);
        """)
        c.execute("BEGIN IMMEDIATE")
        c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('max_day','0')")
        c.execute("INSERT OR IGNORE INTO meta(k,v) VALUES('initialized','0')")
        c.execute("COMMIT")

    def begin(self):
        self.conn.execute("BEGIN IMMEDIATE")

    def commit(self):
        self.conn.execute("COMMIT")

    def rollback(self):
        self.conn.execute("ROLLBACK")

    def max_day(self):
        row = self.conn.execute("SELECT v FROM meta WHERE k='max_day'").fetchone()
        return int(row["v"]) if row else 0

    def set_max_day(self, day):
        self.conn.execute("UPDATE meta SET v=? WHERE k='max_day'", (str(int(day)),))

    def has_state(self):
        row = self.conn.execute("SELECT v FROM meta WHERE k='initialized'").fetchone()
        return bool(row and row["v"] == "1")

    def get_role(self, token):
        row = self.conn.execute("SELECT role FROM tokens WHERE token=?", (token,)).fetchone()
        return row["role"] if row else None

    def role_kind(self, role):
        if role is None:
            return None
        if role.startswith("team:"):
            return "team"
        return role

    def role_team(self, role):
        if role and role.startswith("team:"):
            return role.split(":", 1)[1]
        return None

    def get_deployment(self, dep_id):
        return self.conn.execute("SELECT * FROM deployments WHERE deployment_id=?", (dep_id,)).fetchone()

    def get_deployment_packages(self, dep_id):
        rows = self.conn.execute(
            "SELECT package, version FROM deployment_packages WHERE deployment_id=? ORDER BY package",
            (dep_id,),
        ).fetchall()
        return [{"package": r["package"], "version": r["version"]} for r in rows]

    def deployment_obj(self, row):
        return {
            "deployment_id": row["deployment_id"],
            "team_id": row["team_id"],
            "criticality": row["criticality"],
            "windows": json.loads(row["windows"]),
            "packages": self.get_deployment_packages(row["deployment_id"]),
            "last_scan_day": row["last_scan_day"],
        }

    def get_advisory(self, advisory_id):
        return self.conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()

    def advisory_obj(self, row):
        return {
            "advisory_id": row["advisory_id"],
            "package": row["package"],
            "ranges": json.loads(row["ranges_json"]),
            "severity": row["severity"],
            "likelihood": row["likelihood"],
            "published_day": row["published_day"],
            "exploited_day": row["exploited_day"],
        }

    def list_advisories(self):
        return self.conn.execute("SELECT * FROM advisories ORDER BY advisory_id").fetchall()

    def has_release(self, package, version):
        row = self.conn.execute("SELECT 1 FROM releases WHERE package=? AND version=?", (package, version)).fetchone()
        return row is not None

    def list_releases_for_package(self, package):
        rows = self.conn.execute("SELECT version FROM releases WHERE package=?", (package,)).fetchall()
        return [r["version"] for r in rows]

def validate_range(r):
    if not isinstance(r, dict):
        bad(422, "validation_failed", "range must be object")
    ensure_keys(r, {"introduced", "fixed"}, {"introduced", "fixed"})
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None and not validate_version_field(intro):
        bad(422, "validation_failed", "invalid introduced")
    if fixed is not None and not validate_version_field(fixed):
        bad(422, "validation_failed", "invalid fixed")
    if intro is not None and fixed is not None:
        if cmp_version(parse_version(intro), parse_version(fixed)) >= 0:
            bad(422, "validation_failed", "introduced must be older than fixed")
    return {"introduced": intro, "fixed": fixed}

def advisory_affects_row(advisory_row, package, version_s):
    if advisory_row["package"] != package:
        return False
    vt = parse_version(version_s)
    if vt is None:
        return False
    ranges = json.loads(advisory_row["ranges_json"])
    for r in ranges:
        if in_range(vt, r):
            return True
    return False

def fix_by_for(severity, opened_day):
    if severity >= 90:
        delta = 7
    elif severity >= 70:
        delta = 30
    elif severity >= 40:
        delta = 90
    else:
        delta = 180
    return opened_day + delta

def weight_for(criticality, severity, exploited_day, fix_by, day):
    w = criticality * severity
    w *= 10 if (exploited_day is not None and exploited_day <= day) else 1
    w *= 5 if day > fix_by else 1
    return w

class Service:
    def __init__(self, db):
        self.db = db

    # ---- auth / checks ----
    def authenticate(self, headers):
        auth = headers.get("Authorization")
        if not auth or not auth.startswith("Bearer "):
            bad(401, "unauthenticated", "missing or invalid token")
        token = auth[len("Bearer "):]
        if not token:
            bad(401, "unauthenticated", "missing token")
        role = self.db.get_role(token)
        if role is None:
            bad(401, "unauthenticated", "unknown token")
        return role

    def require_role(self, role, allowed_kinds, allowed_team=None):
        kind = self.db.role_kind(role)
        if kind == "team":
            if "team" not in allowed_kinds:
                bad(403, "forbidden", "forbidden")
            if allowed_team is not None and self.db.role_team(role) != allowed_team:
                # caller team but not this one; handled elsewhere as 404 for other team dep
                return False
            return True
        else:
            if kind not in allowed_kinds:
                bad(403, "forbidden", "forbidden")
            return True

    def require_dep_access(self, role, dep_row):
        kind = self.db.role_kind(role)
        if kind == "ops":
            return
        if kind == "team":
            if self.db.role_team(role) != dep_row["team_id"]:
                bad(404, "not_found", "deployment not found")
            return
        bad(403, "forbidden", "forbidden")

    def parse_body_json(self, raw):
        if raw is None or raw == b"":
            bad(422, "validation_failed", "missing body")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            bad(422, "validation_failed", "malformed json")
        return obj

    def idempotency_precheck(self, role, method, path, body_obj, key):
        # key validation handled by caller
        scope = role  # scoped to caller (role identity), not token
        body_hash = json_dumps(body_obj)
        row = self.db.conn.execute(
            "SELECT * FROM idempotency WHERE scope=? AND idem_key=?",
            (scope, key),
        ).fetchone()
        if row is None:
            return None, body_hash
        # repeat
        if row["method"] != method or row["path"] != path or row["body_hash"] != body_hash:
            bad(409, "idempotency_key_reuse", "idempotency key reuse")
        return row, body_hash

    def store_idempotency(self, scope, key, method, path, body_hash, status, response_obj):
        self.db.conn.execute(
            "INSERT INTO idempotency(scope,idem_key,method,path,body_hash,status,response_json) VALUES(?,?,?,?,?,?,?)",
            (scope, key, method, path, body_hash, status, json_dumps(response_obj)),
        )

    # ---- exposure engine ----
    def open_episode_if_needed(self, dep_id, advisory_row, pkg, version, opened_day):
        # Is there already an open episode for this dep/advisory?
        row = self.db.conn.execute(
            "SELECT id FROM exposure_episodes WHERE deployment_id=? AND advisory_id=? AND closed_day IS NULL",
            (dep_id, advisory_row["advisory_id"]),
        ).fetchone()
        if row:
            # should not happen if state consistent, but keep safe
            return
        fix_by = fix_by_for(advisory_row["severity"], opened_day)
        self.db.conn.execute(
            "INSERT INTO exposure_episodes(deployment_id,advisory_id,package,opened_day,fix_by,closed_day) VALUES(?,?,?,?,?,NULL)",
            (dep_id, advisory_row["advisory_id"], pkg, opened_day, fix_by),
        )

    def close_episode_if_open(self, dep_id, advisory_id, closed_day):
        row = self.db.conn.execute(
            "SELECT id FROM exposure_episodes WHERE deployment_id=? AND advisory_id=? AND closed_day IS NULL",
            (dep_id, advisory_id),
        ).fetchone()
        if row:
            self.db.conn.execute("UPDATE exposure_episodes SET closed_day=? WHERE id=?", (closed_day, row["id"]))

    def recompute_for_deployment_package(self, dep_id, pkg, version_s, event_day, scan_like=True):
        # Determine which advisories affect this package/version
        advs = self.db.conn.execute("SELECT * FROM advisories WHERE package=?", (pkg,)).fetchall()
        affected = set()
        for adv in advs:
            if advisory_affects_row(adv, pkg, version_s):
                affected.add(adv["advisory_id"])
        # close open episodes for advisories not affected (or no longer affected)
        open_rows = self.db.conn.execute(
            "SELECT id, advisory_id FROM exposure_episodes WHERE deployment_id=? AND package=? AND closed_day IS NULL",
            (dep_id, pkg),
        ).fetchall()
        for r in open_rows:
            if r["advisory_id"] not in affected:
                self.db.conn.execute("UPDATE exposure_episodes SET closed_day=? WHERE id=?", (event_day, r["id"]))
        # open episodes for affected advisories not currently open
        for adv in advs:
            if adv["advisory_id"] in affected:
                # need to know opened day: event day (scan/advisory publish)
                self.open_episode_if_needed(dep_id, adv, pkg, version_s, event_day)

    def recompute_deployment_on_scan(self, dep_id, packages_map, day):
        # packages_map: package -> version
        # close/open per package present
        # also close episodes for packages no longer present
        existing_pkgs = set(packages_map.keys())
        # close open episodes for packages not in scan at all
        open_rows = self.db.conn.execute(
            "SELECT id, package, advisory_id FROM exposure_episodes WHERE deployment_id=? AND closed_day IS NULL",
            (dep_id,),
        ).fetchall()
        for r in open_rows:
            if r["package"] not in existing_pkgs:
                self.db.conn.execute("UPDATE exposure_episodes SET closed_day=? WHERE id=?", (day, r["id"]))
        # recompute for packages in scan
        for pkg, ver in packages_map.items():
            self.recompute_for_deployment_package(dep_id, pkg, ver, day, scan_like=True)

    def recompute_on_new_advisory(self, advisory_row, day):
        # For all deployments currently running the package at affected version, open exposure.
        dep_rows = self.db.conn.execute(
            "SELECT dp.deployment_id, dp.version FROM deployment_packages dp WHERE dp.package=?",
            (advisory_row["package"],),
        ).fetchall()
        for dr in dep_rows:
            if advisory_affects_row(advisory_row, advisory_row["package"], dr["version"]):
                self.open_episode_if_needed(dr["deployment_id"], advisory_row, advisory_row["package"], dr["version"], day)
        # Also close? no, new advisory can't close existing exposures.

    def recompute_on_advisory_not_needed(self):
        pass

    # ---- handlers ----
    def handle_reset(self, body_obj):
        # validate reset body
        ensure_obj(body_obj)
        allowed = {"teams","deployments","feed_token","scanner_token","ops_token"}
        if set(body_obj.keys()) != allowed:
            bad(422, "validation_failed", "wrong fields")
        teams = body_obj["teams"]
        deployments = body_obj["deployments"]
        feed_token = body_obj["feed_token"]
        scanner_token = body_obj["scanner_token"]
        ops_token = body_obj["ops_token"]
        if not isinstance(teams, list) or not isinstance(deployments, list):
            bad(422, "validation_failed", "teams/deployments must be lists")
        if not isinstance(feed_token, str) or not feed_token:
            bad(422, "validation_failed", "invalid feed_token")
        if not isinstance(scanner_token, str) or not scanner_token:
            bad(422, "validation_failed", "invalid scanner_token")
        if not isinstance(ops_token, str) or not ops_token:
            bad(422, "validation_failed", "invalid ops_token")
        seen_tokens = set()
        def add_token(t):
            if not isinstance(t, str) or not t:
                return False
            if t in seen_tokens:
                return False
            seen_tokens.add(t)
            return True
        if not add_token(feed_token): bad(422, "validation_failed", "duplicate token")
        if not add_token(scanner_token): bad(422, "validation_failed", "duplicate token")
        if not add_token(ops_token): bad(422, "validation_failed", "duplicate token")
        team_rows = []
        seen_team_ids = set()
        for t in teams:
            if not isinstance(t, dict): bad(422, "validation_failed", "team must be object")
            if set(t.keys()) != {"team_id","token"}: bad(422, "validation_failed", "team fields")
            tid = t["team_id"]; tok = t["token"]
            if not validate_id(tid): bad(422, "validation_failed", "bad team_id")
            if tid in seen_team_ids: bad(422, "validation_failed", "duplicate team_id")
            if not add_token(tok): bad(422, "validation_failed", "duplicate token")
            seen_team_ids.add(tid)
            team_rows.append((tid, tok))
        dep_rows = []
        seen_dep_ids = set()
        for d in deployments:
            if not isinstance(d, dict): bad(422, "validation_failed", "deployment must be object")
            if set(d.keys()) != {"deployment_id","team_id","criticality","windows"}:
                bad(422, "validation_failed", "deployment fields")
            did = d["deployment_id"]; tid = d["team_id"]; crit = d["criticality"]; windows = d["windows"]
            if not validate_id(did): bad(422, "validation_failed", "bad deployment_id")
            if did in seen_dep_ids: bad(422, "validation_failed", "duplicate deployment_id")
            if not isinstance(tid, str) or tid not in seen_team_ids: bad(422, "validation_failed", "unknown team")
            if not is_int(crit) or crit < 1 or crit > 5: bad(422, "validation_failed", "bad criticality")
            if not isinstance(windows, list) or len(windows) == 0: bad(422, "validation_failed", "bad windows")
            seen_w = set()
            for w in windows:
                if not is_int(w) or w < 0 or w > 6: bad(422, "validation_failed", "bad window")
                if w in seen_w: bad(422, "validation_failed", "duplicate window")
                seen_w.add(w)
            seen_dep_ids.add(did)
            dep_rows.append((did, tid, crit, json_dumps(windows), None))

        with self.db.lock:
            self.db.begin()
            try:
                for table in ["idempotency","plans","exposure_episodes","deployment_packages","releases","advisories","deployments","teams","tokens","token_history","meta"]:
                    self.db.conn.execute(f"DELETE FROM {table}")
                self.db.conn.execute("INSERT INTO meta(k,v) VALUES('max_day','0')")
                self.db.conn.execute("INSERT INTO meta(k,v) VALUES('initialized','1')")
                for tid, tok in team_rows:
                    self.db.conn.execute("INSERT INTO teams(team_id) VALUES(?)", (tid,))
                    self.db.conn.execute("INSERT INTO tokens(role,token) VALUES(?,?)", (f"team:{tid}", tok))
                    self.db.conn.execute("INSERT OR IGNORE INTO token_history(token) VALUES(?)", (tok,))
                for row in dep_rows:
                    self.db.conn.execute(
                        "INSERT INTO deployments(deployment_id,team_id,criticality,windows,last_scan_day) VALUES(?,?,?,?,?)",
                        row,
                    )
                self.db.conn.execute("INSERT INTO tokens(role,token) VALUES('feed',?)", (feed_token,))
                self.db.conn.execute("INSERT INTO tokens(role,token) VALUES('scanner',?)", (scanner_token,))
                self.db.conn.execute("INSERT INTO tokens(role,token) VALUES('ops',?)", (ops_token,))
                for tok in (feed_token, scanner_token, ops_token):
                    self.db.conn.execute("INSERT OR IGNORE INTO token_history(token) VALUES(?)", (tok,))
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise
        return 204, None

    def handle_release(self, role, body, idem_key):
        self.require_role(role, {"feed"})
        ensure_obj(body)
        ensure_keys(body, {"package","version","day"}, {"package","version","day"})
        pkg = parse_pkg(body["package"])
        ver = parse_version_required(body["version"])
        day = parse_day_required(body["day"])

        with self.db.lock:
            self.db.begin()
            try:
                if idem_key is not None:
                    row, body_hash = self.idempotency_precheck(role, "POST", "/releases", body, idem_key)
                    if row is not None:
                        self.db.rollback()
                        return row["status"], json.loads(row["response_json"])
                else:
                    body_hash = json_dumps(body)
                try:
                    max_day = self.db.max_day()
                    if day < max_day:
                        bad(409, "stale_time", "day is stale")
                    exists = self.db.conn.execute("SELECT 1 FROM releases WHERE package=? AND version=?", (pkg, ver)).fetchone()
                    if exists:
                        bad(409, "already_released", "already released")
                    self.db.conn.execute("INSERT INTO releases(package,version,day) VALUES(?,?,?)", (pkg, ver, day))
                    if day > max_day:
                        self.db.set_max_day(day)
                    resp = {"release": {"package": pkg, "version": ver, "day": day}}
                    status = 201
                except AppError as e:
                    if idem_key is not None:
                        err_resp = {"error": {"code": e.code, "message": e.message}}
                        self.store_idempotency(role, idem_key, "POST", "/releases", body_hash, e.status, err_resp)
                        self.db.commit()
                        return e.status, err_resp
                    raise
                if idem_key is not None:
                    self.store_idempotency(role, idem_key, "POST", "/releases", body_hash, status, resp)
                self.db.commit()
                return status, resp
            except AppError:
                self.db.rollback()
                raise
            except Exception:
                self.db.rollback()
                raise

    def handle_create_advisory(self, role, body, idem_key):
        self.require_role(role, {"feed"})
        ensure_obj(body)
        ensure_keys(body, {"advisory_id","package","ranges","severity","likelihood","day"},
                    {"advisory_id","package","ranges","severity","likelihood","day"})
        advisory_id = parse_id_field(body["advisory_id"], "advisory_id")
        pkg = parse_pkg(body["package"])
        ranges = body["ranges"]
        if not isinstance(ranges, list) or len(ranges) < 1 or len(ranges) > 10:
            bad(422, "validation_failed", "invalid ranges")
        norm_ranges = [validate_range(r) for r in ranges]
        severity = body["severity"]
        likelihood = body["likelihood"]
        if not is_int(severity) or severity < 0 or severity > 100:
            bad(422, "validation_failed", "invalid severity")
        if not is_int(likelihood) or likelihood < 0 or likelihood > 1000:
            bad(422, "validation_failed", "invalid likelihood")
        day = parse_day_required(body["day"])

        with self.db.lock:
            self.db.begin()
            try:
                if idem_key is not None:
                    row, body_hash = self.idempotency_precheck(role, "POST", "/advisories", body, idem_key)
                    if row is not None:
                        self.db.rollback()
                        return row["status"], json.loads(row["response_json"])
                else:
                    body_hash = json_dumps(body)
                try:
                    max_day = self.db.max_day()
                    if day < max_day:
                        bad(409, "stale_time", "day is stale")
                    exists = self.db.conn.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                    if exists:
                        bad(409, "already_exists", "advisory exists")
                    self.db.conn.execute(
                        "INSERT INTO advisories(advisory_id,package,ranges_json,severity,likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,NULL)",
                        (advisory_id, pkg, json_dumps(norm_ranges), severity, likelihood, day),
                    )
                    adv = self.db.conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                    self.recompute_on_new_advisory(adv, day)
                    if day > max_day:
                        self.db.set_max_day(day)
                    resp = {"advisory": self.db.advisory_obj(adv)}
                    status = 201
                except AppError as e:
                    if idem_key is not None:
                        err_resp = {"error": {"code": e.code, "message": e.message}}
                        self.store_idempotency(role, idem_key, "POST", "/advisories", body_hash, e.status, err_resp)
                        self.db.commit()
                        return e.status, err_resp
                    raise
                if idem_key is not None:
                    self.store_idempotency(role, idem_key, "POST", "/advisories", body_hash, status, resp)
                self.db.commit()
                return status, resp
            except AppError:
                self.db.rollback()
                raise
            except Exception:
                self.db.rollback()
                raise

    def handle_exploit_advisory(self, role, advisory_id, body, idem_key):
        self.require_role(role, {"feed"})
        advisory_id = parse_id_field(advisory_id, "advisory_id")
        path = f"/advisories/{advisory_id}/exploited"
        ensure_obj(body)
        ensure_keys(body, {"day"}, {"day"})
        day = parse_day_required(body["day"])
        with self.db.lock:
            self.db.begin()
            try:
                if idem_key is not None:
                    row, body_hash = self.idempotency_precheck(role, "POST", path, body, idem_key)
                    if row is not None:
                        self.db.rollback()
                        return row["status"], json.loads(row["response_json"])
                else:
                    body_hash = json_dumps(body)
                try:
                    adv = self.db.conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                    if not adv:
                        bad(404, "not_found", "advisory not found")
                    max_day = self.db.max_day()
                    if day < max_day:
                        bad(409, "stale_time", "day is stale")
                    if adv["exploited_day"] is not None:
                        bad(409, "already_exploited", "already exploited")
                    self.db.conn.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (day, advisory_id))
                    adv2 = self.db.conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                    if day > max_day:
                        self.db.set_max_day(day)
                    resp = {"advisory": self.db.advisory_obj(adv2)}
                    status = 200
                except AppError as e:
                    if idem_key is not None:
                        err_resp = {"error": {"code": e.code, "message": e.message}}
                        self.store_idempotency(role, idem_key, "POST", path, body_hash, e.status, err_resp)
                        self.db.commit()
                        return e.status, err_resp
                    raise
                if idem_key is not None:
                    self.store_idempotency(role, idem_key, "POST", path, body_hash, status, resp)
                self.db.commit()
                return status, resp
            except AppError:
                self.db.rollback()
                raise
            except Exception:
                self.db.rollback()
                raise

    def handle_get_advisory(self, role, advisory_id):
        self.require_role(role, {"ops"})
        advisory_id = parse_id_field(advisory_id, "advisory_id")
        with self.db.lock:
            self.db.begin()
            try:
                adv = self.db.conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
                if not adv:
                    bad(404, "not_found", "advisory not found")
                resp = {"advisory": self.db.advisory_obj(adv)}
                self.db.commit()
                return 200, resp
            except Exception:
                self.db.rollback()
                raise

    def _check_stale(self, day):
        max_day = self.db.max_day()
        if day < max_day:
            bad(409, "stale_time", "day is stale")

    def _bump_day(self, day):
        max_day = self.db.max_day()
        if day > max_day:
            self.db.set_max_day(day)

    def handle_scan(self, role, deployment_id, body, idem_key):
        self.require_role(role, {"scanner"})
        deployment_id = parse_id_field(deployment_id, "deployment_id")
        path = f"/deployments/{deployment_id}/scans"
        with self.db.lock:
            self.db.begin()
            try:
                dep = self.db.conn.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                if not dep:
                    bad(404, "not_found", "deployment not found")
                ensure_obj(body)
                ensure_keys(body, {"day","packages"}, {"day","packages"})
                day = parse_day_required(body["day"])
                packages = body["packages"]
                if not isinstance(packages, list):
                    bad(422, "validation_failed", "packages must be list")
                seen = set()
                norm = []
                for item in packages:
                    if not isinstance(item, dict):
                        bad(422, "validation_failed", "package item must be object")
                    ensure_keys(item, {"package","version"}, {"package","version"})
                    pkg = parse_pkg(item["package"])
                    ver = parse_version_required(item["version"])
                    if pkg in seen:
                        bad(422, "validation_failed", "duplicate package")
                    seen.add(pkg)
                    norm.append((pkg, ver))
                norm.sort(key=lambda x: x[0])

                if idem_key is not None:
                    row, body_hash = self.idempotency_precheck(role, "POST", path, body, idem_key)
                    if row is not None:
                        self.db.rollback()
                        return row["status"], json.loads(row["response_json"])
                else:
                    body_hash = json_dumps(body)
                try:
                    self._check_stale(day)
                    for pkg, ver in norm:
                        if not self.db.has_release(pkg, ver):
                            bad(409, "unknown_release", "unknown release")
                    self.db.conn.execute("DELETE FROM deployment_packages WHERE deployment_id=?", (deployment_id,))
                    for pkg, ver in norm:
                        self.db.conn.execute(
                            "INSERT INTO deployment_packages(deployment_id,package,version) VALUES(?,?,?)",
                            (deployment_id, pkg, ver),
                        )
                    self.db.conn.execute("UPDATE deployments SET last_scan_day=? WHERE deployment_id=?", (day, deployment_id))
                    pkg_map = {pkg: ver for pkg, ver in norm}
                    self.recompute_deployment_on_scan(deployment_id, pkg_map, day)
                    self._bump_day(day)
                    dep2 = self.db.conn.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                    resp = {"deployment": self.db.deployment_obj(dep2)}
                    status = 200
                except AppError as e:
                    if idem_key is not None:
                        err_resp = {"error": {"code": e.code, "message": e.message}}
                        self.store_idempotency(role, idem_key, "POST", path, body_hash, e.status, err_resp)
                        self.db.commit()
                        return e.status, err_resp
                    raise
                if idem_key is not None:
                    self.store_idempotency(role, idem_key, "POST", path, body_hash, status, resp)
                self.db.commit()
                return status, resp
            except AppError:
                self.db.rollback()
                raise
            except Exception:
                self.db.rollback()
                raise

    def handle_get_deployment(self, role, deployment_id):
        deployment_id = parse_id_field(deployment_id, "deployment_id")
        kind = self.db.role_kind(role)
        if kind not in ("team", "ops"):
            bad(403, "forbidden", "forbidden")
        with self.db.lock:
            self.db.begin()
            try:
                dep = self.db.conn.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                if not dep:
                    bad(404, "not_found", "deployment not found")
                self.require_dep_access(role, dep)
                resp = {"deployment": self.db.deployment_obj(dep)}
                self.db.commit()
                return 200, resp
            except Exception:
                self.db.rollback()
                raise

    def handle_change_deployment(self, role, deployment_id, body, idem_key):
        self.require_role(role, {"ops"})
        deployment_id = parse_id_field(deployment_id, "deployment_id")
        path = f"/deployments/{deployment_id}/changes"
        with self.db.lock:
            self.db.begin()
            try:
                dep = self.db.conn.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                if not dep:
                    bad(404, "not_found", "deployment not found")
                ensure_obj(body)
                ensure_keys(body, {"day","criticality","windows"}, {"day"})
                day = parse_day_required(body["day"])
                has_crit = "criticality" in body
                has_win = "windows" in body
                if not has_crit and not has_win:
                    bad(422, "validation_failed", "need change field")
                crit = None
                windows = None
                if has_crit:
                    crit = body["criticality"]
                    if not is_int(crit) or crit < 1 or crit > 5:
                        bad(422, "validation_failed", "bad criticality")
                if has_win:
                    windows = body["windows"]
                    if not isinstance(windows, list) or len(windows) == 0:
                        bad(422, "validation_failed", "bad windows")
                    seen = set()
                    for w in windows:
                        if not is_int(w) or w < 0 or w > 6:
                            bad(422, "validation_failed", "bad window")
                        if w in seen:
                            bad(422, "validation_failed", "duplicate window")
                        seen.add(w)
                if idem_key is not None:
                    row, body_hash = self.idempotency_precheck(role, "POST", path, body, idem_key)
                    if row is not None:
                        self.db.rollback()
                        return row["status"], json.loads(row["response_json"])
                else:
                    body_hash = json_dumps(body)
                try:
                    self._check_stale(day)
                    if crit is not None:
                        self.db.conn.execute("UPDATE deployments SET criticality=? WHERE deployment_id=?", (crit, deployment_id))
                    if windows is not None:
                        self.db.conn.execute("UPDATE deployments SET windows=? WHERE deployment_id=?", (json_dumps(windows), deployment_id))
                    self._bump_day(day)
                    dep2 = self.db.conn.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                    resp = {"deployment": self.db.deployment_obj(dep2)}
                    status = 200
                except AppError as e:
                    if idem_key is not None:
                        err_resp = {"error": {"code": e.code, "message": e.message}}
                        self.store_idempotency(role, idem_key, "POST", path, body_hash, e.status, err_resp)
                        self.db.commit()
                        return e.status, err_resp
                    raise
                if idem_key is not None:
                    self.store_idempotency(role, idem_key, "POST", path, body_hash, status, resp)
                self.db.commit()
                return status, resp
            except AppError:
                self.db.rollback()
                raise
            except Exception:
                self.db.rollback()
                raise

    def handle_tokens(self, role, body, idem_key):
        self.require_role(role, {"ops"})
        ensure_obj(body)
        keys = set(body.keys())
        if keys == {"role", "token", "day"}:
            role_name = body["role"]
            if role_name not in ("feed", "scanner"):
                bad(422, "validation_failed", "invalid role")
            target_role = role_name
            target_team = None
        elif keys == {"team_id", "token", "day"}:
            tid = body["team_id"]
            if not isinstance(tid, str) or not validate_id(tid):
                bad(422, "validation_failed", "invalid team_id")
            target_role = f"team:{tid}"
            target_team = tid
        else:
            bad(422, "validation_failed", "bad fields")
        token = body["token"]
        if not isinstance(token, str) or not token:
            bad(422, "validation_failed", "invalid token")
        day = parse_day_required(body["day"])

        with self.db.lock:
            self.db.begin()
            try:
                if idem_key is not None:
                    row, body_hash = self.idempotency_precheck(role, "POST", "/tokens", body, idem_key)
                    if row is not None:
                        self.db.rollback()
                        return row["status"], json.loads(row["response_json"])
                else:
                    body_hash = json_dumps(body)
                try:
                    self._check_stale(day)
                    if target_team is not None:
                        team = self.db.conn.execute("SELECT 1 FROM teams WHERE team_id=?", (target_team,)).fetchone()
                        if not team:
                            bad(404, "not_found", "unknown team")
                    seen = self.db.conn.execute("SELECT 1 FROM token_history WHERE token=?", (token,)).fetchone()
                    if seen:
                        bad(409, "token_taken", "token taken")
                    existing = self.db.conn.execute("SELECT token FROM tokens WHERE role=?", (target_role,)).fetchone()
                    if not existing:
                        if target_team is not None:
                            bad(404, "not_found", "unknown team")
                        bad(404, "not_found", "unknown role")
                    self.db.conn.execute("UPDATE tokens SET token=? WHERE role=?", (token, target_role))
                    self.db.conn.execute("INSERT INTO token_history(token) VALUES(?)", (token,))
                    self._bump_day(day)
                    if target_team is not None:
                        resp = {"token": {"team_id": target_team, "day": day}}
                    else:
                        resp = {"token": {"role": target_role, "day": day}}
                    status = 200
                except AppError as e:
                    if idem_key is not None:
                        err_resp = {"error": {"code": e.code, "message": e.message}}
                        self.store_idempotency(role, idem_key, "POST", "/tokens", body_hash, e.status, err_resp)
                        self.db.commit()
                        return e.status, err_resp
                    raise
                if idem_key is not None:
                    self.store_idempotency(role, idem_key, "POST", "/tokens", body_hash, status, resp)
                self.db.commit()
                return status, resp
            except AppError:
                self.db.rollback()
                raise
            except Exception:
                self.db.rollback()
                raise

    def _list_open_exposures(self, now_day, deployment_id=None, team_id=None):
        # Return open exposures as dicts
        params = []
        where = ["e.closed_day IS NULL"]
        if deployment_id is not None:
            where.append("e.deployment_id=?")
            params.append(deployment_id)
        if team_id is not None:
            where.append("d.team_id=?")
            params.append(team_id)
        sql = (
            "SELECT e.deployment_id, e.advisory_id, e.package, e.opened_day, e.fix_by, "
            "a.severity, a.exploited_day, d.team_id, d.criticality, "
            "dp.version as version "
            "FROM exposure_episodes e "
            "JOIN advisories a ON a.advisory_id=e.advisory_id "
            "JOIN deployments d ON d.deployment_id=e.deployment_id "
            "JOIN deployment_packages dp ON dp.deployment_id=e.deployment_id AND dp.package=e.package "
            "WHERE " + " AND ".join(where) + " "
            "ORDER BY e.deployment_id, e.advisory_id"
        )
        rows = self.db.conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            out.append({
                "deployment_id": r["deployment_id"],
                "advisory_id": r["advisory_id"],
                "package": r["package"],
                "version": r["version"],
                "opened_day": r["opened_day"],
                "fix_by": r["fix_by"],
                "exploited": r["exploited_day"] is not None,
                "overdue": now_day > r["fix_by"],
                "_severity": r["severity"],
                "_criticality": r["criticality"],
                "_exploited_day": r["exploited_day"],
                "_team_id": r["team_id"],
            })
        return out

    def handle_exposures(self, role, query):
        kind = self.db.role_kind(role)
        if kind not in ("team", "ops"):
            bad(403, "forbidden", "forbidden")
        # parse query params
        allowed = {"deployment_id", "limit", "after"}
        for k in query.keys():
            if k not in allowed:
                # unknown query param? spec says 422 for bad limit/after; be strict about unknowns not stated
                # Better ignore? no, better be safe: treat as validation issue only when specified. But spec doesn't mention.
                pass
        deployment_id = None
        if "deployment_id" in query:
            vals = query.get("deployment_id")
            if len(vals) != 1:
                bad(422, "validation_failed", "bad deployment_id")
            deployment_id = vals[0]
            if not validate_id(deployment_id):
                bad(422, "validation_failed", "bad deployment_id")
        limit = 100
        if "limit" in query:
            vals = query.get("limit")
            if len(vals) != 1:
                bad(422, "validation_failed", "bad limit")
            try:
                limit = int(vals[0])
            except Exception:
                bad(422, "validation_failed", "bad limit")
            if limit < 1 or limit > 500:
                bad(422, "validation_failed", "bad limit")
        after = None
        if "after" in query:
            vals = query.get("after")
            if len(vals) != 1:
                bad(422, "validation_failed", "bad after")
            after = vals[0]
            if "/" not in after:
                bad(422, "validation_failed", "bad after")
            a_dep, a_adv = after.split("/", 1)
            if not validate_id(a_dep) or not validate_id(a_adv):
                bad(422, "validation_failed", "bad after")
            after = (a_dep, a_adv)

        with self.db.lock:
            self.db.begin()
            try:
                now_day = self.db.max_day()
                team_id = None
                if kind == "team":
                    team_id = self.db.role_team(role)
                if deployment_id is not None:
                    dep = self.db.conn.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
                    if not dep:
                        bad(404, "not_found", "deployment not found")
                    if kind == "team" and dep["team_id"] != team_id:
                        bad(404, "not_found", "deployment not found")
                rows = self._list_open_exposures(now_day, deployment_id=deployment_id, team_id=team_id)
                # apply after
                if after is not None:
                    a_dep, a_adv = after
                    rows = [r for r in rows if (r["deployment_id"], r["advisory_id"]) > (a_dep, a_adv)]
                has_more = len(rows) > limit
                rows = rows[:limit]
                exposures = []
                for r in rows:
                    exposures.append({
                        "deployment_id": r["deployment_id"],
                        "advisory_id": r["advisory_id"],
                        "package": r["package"],
                        "version": r["version"],
                        "opened_day": r["opened_day"],
                        "fix_by": r["fix_by"],
                        "exploited": r["exploited"],
                        "overdue": r["overdue"],
                    })
                self.db.commit()
                return 200, {"exposures": exposures, "has_more": has_more}
            except AppError:
                self.db.rollback()
                raise
            except Exception:
                self.db.rollback()
                raise

    def _advisory_rows_by_id(self):
        rows = self.db.conn.execute("SELECT * FROM advisories").fetchall()
        return {r["advisory_id"]: r for r in rows}

    def _released_versions_sorted(self, package):
        rows = self.db.conn.execute("SELECT version FROM releases WHERE package=?", (package,)).fetchall()
        versions = [r["version"] for r in rows]
        versions.sort(key=lambda v: parse_version(v))
        return versions

    def _version_outside_all_ranges(self, advisory_row, version_s):
        vt = parse_version(version_s)
        ranges = json.loads(advisory_row["ranges_json"])
        # "lies outside every range of that advisory" means not inside any range?
        # in_range checks inside a range. So outside every range => no range contains it.
        for r in ranges:
            if in_range(vt, r):
                return False
        return True

    def _candidate_fix_versions(self, advisory_row, package, current_version):
        cur = parse_version(current_version)
        rels = self._released_versions_sorted(package)
        out = []
        for v in rels:
            vt = parse_version(v)
            if cmp_version(vt, cur) > 0 and self._version_outside_all_ranges(advisory_row, v):
                out.append(v)
        return out  # sorted ascending (oldest newer first)

    def handle_plan(self, role, body, idem_key):
        self.require_role(role, {"ops"})
        ensure_obj(body)
        ensure_keys(body, {"day","slots"}, {"day","slots"})
        day = parse_day_required(body["day"])
        slots = body["slots"]
        if not is_int(slots) or slots < 0 or slots > 1000:
            bad(422, "validation_failed", "invalid slots")
        with self.db.lock:
            self.db.begin()
            try:
                if idem_key is not None:
                    row, body_hash = self.idempotency_precheck(role, "POST", "/plans", body, idem_key)
                    if row is not None:
                        self.db.rollback()
                        return row["status"], json.loads(row["response_json"])
                else:
                    body_hash = json_dumps(body)
                try:
                    self._check_stale(day)
                    existing = self.db.conn.execute("SELECT 1 FROM plans WHERE day=?", (day,)).fetchone()
                    if existing:
                        bad(409, "already_planned", "already planned")
                    plan_day = day

                    open_rows = self._list_open_exposures(plan_day)
                    candidates = []
                    for r in open_rows:
                        dep = self.db.conn.execute("SELECT windows FROM deployments WHERE deployment_id=?", (r["deployment_id"],)).fetchone()
                        windows = json.loads(dep["windows"])
                        if (plan_day % 7) not in windows:
                            continue
                        adv = self.db.conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (r["advisory_id"],)).fetchone()
                        fixes = self._candidate_fix_versions(adv, r["package"], r["version"])
                        if not fixes:
                            continue
                        w = weight_for(r["_criticality"], r["_severity"], r["_exploited_day"], r["fix_by"], plan_day)
                        candidates.append({
                            "deployment_id": r["deployment_id"],
                            "advisory_id": r["advisory_id"],
                            "package": r["package"],
                            "current_version": r["version"],
                            "weight": w,
                            "fixes": fixes,
                        })
                    candidates.sort(key=lambda x: (-x["weight"], x["deployment_id"], x["advisory_id"]))

                    upgrades = []
                    used = set()
                    for c in candidates:
                        if len(upgrades) >= slots:
                            break
                        keyp = (c["deployment_id"], c["package"])
                        if keyp in used:
                            continue
                        chosen = c["fixes"][0]
                        upgrades.append({
                            "deployment_id": c["deployment_id"],
                            "package": c["package"],
                            "version": chosen,
                        })
                        used.add(keyp)

                    resp = {"plan": {"day": plan_day, "slots": slots, "upgrades": upgrades}}
                    self.db.conn.execute("INSERT INTO plans(day,slots,upgrades_json) VALUES(?,?,?)", (plan_day, slots, json_dumps(upgrades)))
                    self._bump_day(day)
                    status = 201
                except AppError as e:
                    if idem_key is not None:
                        err_resp = {"error": {"code": e.code, "message": e.message}}
                        self.store_idempotency(role, idem_key, "POST", "/plans", body_hash, e.status, err_resp)
                        self.db.commit()
                        return e.status, err_resp
                    raise
                if idem_key is not None:
                    self.store_idempotency(role, idem_key, "POST", "/plans", body_hash, status, resp)
                self.db.commit()
                return status, resp
            except AppError:
                self.db.rollback()
                raise
            except Exception:
                self.db.rollback()
                raise

    def handle_summary(self, role):
        self.require_role(role, {"ops"})
        with self.db.lock:
            self.db.begin()
            try:
                now_day = self.db.max_day()
                rows = self._list_open_exposures(now_day)
                open_exposures = len(rows)
                overdue = sum(1 for r in rows if r["overdue"])
                exploited_open = sum(1 for r in rows if r["exploited"])
                risk = 0
                for r in rows:
                    risk += weight_for(r["_criticality"], r["_severity"], r["_exploited_day"], r["fix_by"], now_day)
                self.db.commit()
                return 200, {"day": now_day, "open_exposures": open_exposures, "overdue": overdue, "exploited_open": exploited_open, "risk": risk}
            except Exception:
                self.db.rollback()
                raise

    def _export_state(self):
        # Build a self-contained JSON document.
        with self.db.lock:
            self.db.begin()
            try:
                data = {}
                data["format"] = "exposure-stage1-v1"
                data["meta"] = {r["k"]: r["v"] for r in self.db.conn.execute("SELECT k,v FROM meta").fetchall()}
                data["teams"] = [dict(r) for r in self.db.conn.execute("SELECT team_id FROM teams ORDER BY team_id").fetchall()]
                data["deployments"] = []
                for r in self.db.conn.execute("SELECT * FROM deployments ORDER BY deployment_id").fetchall():
                    data["deployments"].append({
                        "deployment_id": r["deployment_id"],
                        "team_id": r["team_id"],
                        "criticality": r["criticality"],
                        "windows": json.loads(r["windows"]),
                        "last_scan_day": r["last_scan_day"],
                    })
                data["deployment_packages"] = [dict(r) for r in self.db.conn.execute("SELECT deployment_id,package,version FROM deployment_packages ORDER BY deployment_id,package").fetchall()]
                data["releases"] = [dict(r) for r in self.db.conn.execute("SELECT package,version,day FROM releases ORDER BY package,version").fetchall()]
                data["advisories"] = []
                for r in self.db.conn.execute("SELECT * FROM advisories ORDER BY advisory_id").fetchall():
                    data["advisories"].append({
                        "advisory_id": r["advisory_id"],
                        "package": r["package"],
                        "ranges": json.loads(r["ranges_json"]),
                        "severity": r["severity"],
                        "likelihood": r["likelihood"],
                        "published_day": r["published_day"],
                        "exploited_day": r["exploited_day"],
                    })
                data["tokens"] = [dict(r) for r in self.db.conn.execute("SELECT role,token FROM tokens ORDER BY role").fetchall()]
                data["token_history"] = [r["token"] for r in self.db.conn.execute("SELECT token FROM token_history ORDER BY token").fetchall()]
                data["idempotency"] = [dict(r) for r in self.db.conn.execute("SELECT scope,idem_key,method,path,body_hash,status,response_json FROM idempotency ORDER BY scope,idem_key").fetchall()]
                data["plans"] = []
                for r in self.db.conn.execute("SELECT day,slots,upgrades_json FROM plans ORDER BY day").fetchall():
                    data["plans"].append({"day": r["day"], "slots": r["slots"], "upgrades": json.loads(r["upgrades_json"])})
                data["exposure_episodes"] = [dict(r) for r in self.db.conn.execute(
                    "SELECT id,deployment_id,advisory_id,package,opened_day,fix_by,closed_day FROM exposure_episodes ORDER BY id").fetchall()]
                self.db.commit()
                return data
            except Exception:
                self.db.rollback()
                raise

    def handle_export(self):
        data = self._export_state()
        return 200, data

    def handle_import(self, body):
        if not isinstance(body, dict):
            bad(422, "validation_failed", "invalid document")
        if body.get("format") != "exposure-stage1-v1":
            bad(422, "validation_failed", "invalid document")
        # basic structural validation
        required = {"format","meta","teams","deployments","deployment_packages","releases","advisories","tokens","token_history","idempotency","plans","exposure_episodes"}
        if set(body.keys()) != required:
            bad(422, "validation_failed", "invalid document")
        try:
            meta = body["meta"]
            if not isinstance(meta, dict):
                raise ValueError("meta")
            if "max_day" not in meta or "initialized" not in meta:
                raise ValueError("meta keys")
            # validate numeric
            int(meta["max_day"])
            if meta["initialized"] not in ("0","1"):
                raise ValueError("initialized")
            # validate lists
            for k in ["teams","deployments","deployment_packages","releases","advisories","tokens","token_history","idempotency","plans","exposure_episodes"]:
                if not isinstance(body[k], list):
                    raise ValueError(k)
        except Exception:
            bad(422, "validation_failed", "invalid document")

        with self.db.lock:
            self.db.begin()
            try:
                # clear all
                for table in ["idempotency","plans","exposure_episodes","deployment_packages","releases","advisories","deployments","teams","tokens","token_history","meta"]:
                    self.db.conn.execute(f"DELETE FROM {table}")
                for k, v in body["meta"].items():
                    self.db.conn.execute("INSERT INTO meta(k,v) VALUES(?,?)", (str(k), str(v)))
                for t in body["teams"]:
                    if not isinstance(t, dict) or set(t.keys()) != {"team_id"}: raise ValueError("team")
                    self.db.conn.execute("INSERT INTO teams(team_id) VALUES(?)", (t["team_id"],))
                for d in body["deployments"]:
                    if not isinstance(d, dict): raise ValueError("dep")
                    self.db.conn.execute(
                        "INSERT INTO deployments(deployment_id,team_id,criticality,windows,last_scan_day) VALUES(?,?,?,?,?)",
                        (d["deployment_id"], d["team_id"], d["criticality"], json_dumps(d["windows"]), d["last_scan_day"]),
                    )
                for r in body["deployment_packages"]:
                    self.db.conn.execute("INSERT INTO deployment_packages(deployment_id,package,version) VALUES(?,?,?)",
                                         (r["deployment_id"], r["package"], r["version"]))
                for r in body["releases"]:
                    self.db.conn.execute("INSERT INTO releases(package,version,day) VALUES(?,?,?)",
                                         (r["package"], r["version"], r["day"]))
                for a in body["advisories"]:
                    self.db.conn.execute(
                        "INSERT INTO advisories(advisory_id,package,ranges_json,severity,likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?)",
                        (a["advisory_id"], a["package"], json_dumps(a["ranges"]), a["severity"], a["likelihood"], a["published_day"], a["exploited_day"]),
                    )
                for t in body["tokens"]:
                    self.db.conn.execute("INSERT INTO tokens(role,token) VALUES(?,?)", (t["role"], t["token"]))
                for tok in body["token_history"]:
                    self.db.conn.execute("INSERT OR IGNORE INTO token_history(token) VALUES(?)", (tok,))
                for r in body["idempotency"]:
                    self.db.conn.execute(
                        "INSERT INTO idempotency(scope,idem_key,method,path,body_hash,status,response_json) VALUES(?,?,?,?,?,?,?)",
                        (r["scope"], r["idem_key"], r["method"], r["path"], r["body_hash"], r["status"], r["response_json"]),
                    )
                for p in body["plans"]:
                    self.db.conn.execute("INSERT INTO plans(day,slots,upgrades_json) VALUES(?,?,?)",
                                         (p["day"], p["slots"], json_dumps(p["upgrades"])))
                for e in body["exposure_episodes"]:
                    self.db.conn.execute(
                        "INSERT INTO exposure_episodes(id,deployment_id,advisory_id,package,opened_day,fix_by,closed_day) VALUES(?,?,?,?,?,?,?)",
                        (e["id"], e["deployment_id"], e["advisory_id"], e["package"], e["opened_day"], e["fix_by"], e["closed_day"]),
                    )
                self.db.commit()
                return 204, None
            except Exception:
                self.db.rollback()
                bad(422, "validation_failed", "invalid document")

class Handler(BaseHTTPRequestHandler):
    server_version = "Exposure/0.1"

    def log_message(self, fmt, *args):
        # keep quiet
        return

    def _send_json(self, status, obj):
        body = json_dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_error(self, status, code, message):
        self._send_json(status, {"error": {"code": code, "message": message}})

    def _read_body(self):
        length = self.headers.get("Content-Length")
        if length is None:
            # some clients send no body; treat as empty
            return b""
        try:
            n = int(length)
        except Exception:
            raise AppError(422, "validation_failed", "invalid content length")
        if n < 0:
            raise AppError(422, "validation_failed", "invalid content length")
        return self.rfile.read(n)

    def _parse_json(self):
        raw = self._read_body()
        if raw == b"":
            raise AppError(422, "validation_failed", "missing body")
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            raise AppError(422, "validation_failed", "malformed json")

    def _auth_role(self):
        return self.server.service.authenticate(self.headers)

    def _require_idempotency_key(self, method, path):
        if not needs_idempotency(method, path):
            return None
        key = self.headers.get("Idempotency-Key")
        if key is None or not isinstance(key, str) or len(key) < 1 or len(key) > 200:
            raise AppError(422, "validation_failed", "invalid idempotency key")
        return key

    def _route(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)
        method = self.command
        svc = self.server.service

        if method == "GET" and path == "/health":
            return 200, {"ok": True}

        # auth for everything except /health and /_test/*
        if path == "/_test/reset" and method == "POST":
            body = self._parse_json()
            status, resp = svc.handle_reset(body)
            return status, resp
        if path == "/_test/export" and method == "GET":
            return svc.handle_export()
        if path == "/_test/import" and method == "POST":
            body = self._parse_json()
            return svc.handle_import(body)

        # all others require auth
        role = self._auth_role()

        # route matching
        if method == "POST" and path == "/releases":
            key = self._require_idempotency_key(method, path)
            body = self._parse_json()
            return svc.handle_release(role, body, key)

        if method == "POST" and path == "/advisories":
            key = self._require_idempotency_key(method, path)
            body = self._parse_json()
            return svc.handle_create_advisory(role, body, key)

        m = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
        if method == "POST" and m:
            key = self._require_idempotency_key(method, path)
            body = self._parse_json()
            return svc.handle_exploit_advisory(role, m.group(1), body, key)

        m = re.fullmatch(r"/advisories/([^/]+)", path)
        if method == "GET" and m:
            return svc.handle_get_advisory(role, m.group(1))

        m = re.fullmatch(r"/deployments/([^/]+)/scans", path)
        if method == "POST" and m:
            key = self._require_idempotency_key(method, path)
            body = self._parse_json()
            return svc.handle_scan(role, m.group(1), body, key)

        m = re.fullmatch(r"/deployments/([^/]+)/changes", path)
        if method == "POST" and m:
            key = self._require_idempotency_key(method, path)
            body = self._parse_json()
            return svc.handle_change_deployment(role, m.group(1), body, key)

        m = re.fullmatch(r"/deployments/([^/]+)", path)
        if method == "GET" and m:
            return svc.handle_get_deployment(role, m.group(1))

        if method == "GET" and path == "/exposures":
            return svc.handle_exposures(role, query)

        if method == "POST" and path == "/plans":
            key = self._require_idempotency_key(method, path)
            body = self._parse_json()
            return svc.handle_plan(role, body, key)

        if method == "GET" and path == "/summary":
            return svc.handle_summary(role)

        if method == "POST" and path == "/tokens":
            key = self._require_idempotency_key(method, path)
            body = self._parse_json()
            return svc.handle_tokens(role, body, key)

        # Not found / method not allowed -> 404? spec only defines 404 for unknown id in path.
        # For unknown routes return 404 not_found to be safe.
        raise AppError(404, "not_found", "not found")

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def _handle(self):
        try:
            status, resp = self._route()
            if status == 204:
                self._send_empty(204)
            else:
                self._send_json(status, resp)
        except AppError as e:
            self._send_error(e.status, e.code, e.message)
        except Exception as e:
            # Avoid leaking internals; but don't crash server
            self._send_error(500, "internal_error", "internal error")


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    db = DB(DB_PATH)
    svc = Service(db)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.service = svc
    print(f"listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
