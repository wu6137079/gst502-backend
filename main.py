# -*- coding: utf-8 -*-
from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import jwt
import paho.mqtt.client as mqtt
import psycopg2
import psycopg2.extras
import requests
from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from passlib.context import CryptContext
from pydantic import BaseModel, Field

DB_HOST = os.getenv("DB_HOST", "postgres")
DB_PORT = int(os.getenv("DB_PORT", "5432"))
DB_NAME = os.getenv("DB_NAME", "gst5000")
DB_USER = os.getenv("DB_USER", "gst5000")
DB_PASSWORD = os.getenv("DB_PASSWORD", "change_me_db_password")

MQTT_HOST = os.getenv("MQTT_HOST", "emqx")
MQTT_PORT = int(os.getenv("MQTT_PORT", "1883"))
MQTT_USERNAME = os.getenv("MQTT_USERNAME", "")
MQTT_PASSWORD = os.getenv("MQTT_PASSWORD", "")
MQTT_TOPIC = os.getenv("MQTT_TOPIC", "fire/gst5000/+/+/#")
OFFLINE_SECONDS = int(os.getenv("OFFLINE_SECONDS", "180"))

JWT_SECRET = os.getenv("JWT_SECRET", "please_change_this_secret_in_production")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "1440"))
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123456")

SMS_WEBHOOK_URL = os.getenv("SMS_WEBHOOK_URL", "")
WECHAT_WEBHOOK_URL = os.getenv("WECHAT_WEBHOOK_URL", "")
PHONE_WEBHOOK_URL = os.getenv("PHONE_WEBHOOK_URL", "")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
app = FastAPI(title="GST5000 Operations Platform", version="4.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

websockets: List[Dict[str, Any]] = []
main_loop: Optional[asyncio.AbstractEventLoop] = None


class LoginIn(BaseModel):
    username: str
    password: str


class ChangePasswordIn(BaseModel):
    oldPassword: str
    newPassword: str = Field(min_length=6)


class UserCreateIn(BaseModel):
    username: str
    password: str = Field(min_length=6)
    displayName: Optional[str] = None
    role: str = "user"
    projectIds: List[str] = []
    phone: Optional[str] = None
    email: Optional[str] = None
    wechat: Optional[str] = None
    notifySms: bool = True
    notifyWechat: bool = True
    notifyPhone: bool = False


class UserUpdateIn(BaseModel):
    displayName: Optional[str] = None
    role: Optional[str] = None
    isActive: Optional[bool] = None
    phone: Optional[str] = None
    email: Optional[str] = None
    wechat: Optional[str] = None
    notifySms: Optional[bool] = None
    notifyWechat: Optional[bool] = None
    notifyPhone: Optional[bool] = None


class ResetPasswordIn(BaseModel):
    newPassword: str = Field(min_length=6)


class AssignProjectsIn(BaseModel):
    projectIds: List[str]


class AckEventIn(BaseModel):
    note: Optional[str] = None


class ProcessEventIn(BaseModel):
    status: str = Field(pattern="^(processing|resolved|closed)$")
    note: Optional[str] = None


class ManualNotifyIn(BaseModel):
    channels: List[str] = ["sms", "wechat"]
    message: Optional[str] = None


def get_conn():
    return psycopg2.connect(host=DB_HOST, port=DB_PORT, dbname=DB_NAME, user=DB_USER, password=DB_PASSWORD)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    return pwd_context.verify(password, hashed)


def create_token(user: Dict[str, Any]) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {"sub": str(user["id"]), "username": user["username"], "role": user["role"], "exp": expire}
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def decode_token(token: str) -> Dict[str, Any]:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except Exception:
        raise HTTPException(status_code=401, detail="登录已失效，请重新登录")


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
              SELECT id, username, display_name AS "displayName", role, is_active AS "isActive",
                     phone, email, wechat, notify_sms AS "notifySms",
                     notify_wechat AS "notifyWechat", notify_phone AS "notifyPhone"
              FROM users WHERE id=%s;
            """, (user_id,))
            row = cur.fetchone()
            return dict(row) if row else None


def current_user(authorization: str = Header(default="")) -> Dict[str, Any]:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="请先登录")
    payload = decode_token(authorization.replace("Bearer ", "", 1))
    user = get_user_by_id(int(payload["sub"]))
    if not user or not user["isActive"]:
        raise HTTPException(status_code=401, detail="用户不存在或已禁用")
    return user


def admin_required(user: Dict[str, Any] = Depends(current_user)) -> Dict[str, Any]:
    if user["role"] not in ("admin", "super_admin"):
        raise HTTPException(status_code=403, detail="需要管理员权限")
    return user


def audit(action: str, actor: Optional[str], target_type: str = "", target_id: str = "", detail: Any = None):
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                  INSERT INTO audit_logs(action, actor, target_type, target_id, detail)
                  VALUES(%s,%s,%s,%s,%s::jsonb);
                """, (action, actor, target_type, target_id, json.dumps(detail or {}, ensure_ascii=False)))
            conn.commit()
    except Exception as exc:
        print("audit failed:", exc)


def user_project_ids(user: Dict[str, Any]) -> Optional[List[str]]:
    if user["role"] in ("admin", "super_admin"):
        return None
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT project_id FROM user_projects WHERE user_id=%s;", (user["id"],))
            return [r[0] for r in cur.fetchall()]


def build_project_filter(user: Dict[str, Any], alias: str = ""):
    ids = user_project_ids(user)
    if ids is None:
        return "", []
    if not ids:
        return " AND 1=0 ", []
    prefix = f"{alias}." if alias else ""
    placeholders = ",".join(["%s"] * len(ids))
    return f" AND {prefix}project_id IN ({placeholders}) ", ids


def init_db():
    for _ in range(60):
        try:
            conn = get_conn()
            conn.close()
            break
        except Exception as exc:
            print(f"Waiting for DB: {exc}")
            time.sleep(2)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
              id BIGSERIAL PRIMARY KEY,
              username TEXT NOT NULL UNIQUE,
              password_hash TEXT NOT NULL,
              display_name TEXT,
              role TEXT NOT NULL DEFAULT 'user',
              is_active BOOLEAN NOT NULL DEFAULT TRUE,
              phone TEXT,
              email TEXT,
              wechat TEXT,
              notify_sms BOOLEAN DEFAULT TRUE,
              notify_wechat BOOLEAN DEFAULT TRUE,
              notify_phone BOOLEAN DEFAULT FALSE,
              created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
              updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            """)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS user_projects (
              user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
              project_id TEXT NOT NULL,
              created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
              PRIMARY KEY(user_id, project_id)
            );
            """)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS devices (
              id BIGSERIAL PRIMARY KEY,
              project_id TEXT NOT NULL,
              gateway_id TEXT NOT NULL,
              project_name TEXT,
              gateway_name TEXT,
              panel_model TEXT,
              region TEXT,
              address TEXT,
              status TEXT DEFAULT 'unknown',
              online BOOLEAN DEFAULT FALSE,
              active_alarm_count INTEGER DEFAULT 0,
              active_fault_count INTEGER DEFAULT 0,
              last_heartbeat_at TIMESTAMPTZ,
              last_status_at TIMESTAMPTZ,
              last_event_at TIMESTAMPTZ,
              last_raw_at TIMESTAMPTZ,
              last_payload JSONB,
              created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
              updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
              UNIQUE(project_id, gateway_id)
            );
            """)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS events (
              id BIGSERIAL PRIMARY KEY,
              project_id TEXT NOT NULL,
              gateway_id TEXT NOT NULL,
              project_name TEXT,
              panel_model TEXT,
              event_code TEXT,
              event_name TEXT,
              level TEXT,
              status TEXT,
              loop_no INTEGER,
              address_no INTEGER,
              building TEXT,
              floor TEXT,
              zone TEXT,
              device_name TEXT,
              device_type TEXT,
              location TEXT,
              point_mapped BOOLEAN,
              payload JSONB NOT NULL,
              event_time TIMESTAMPTZ,
              received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
              ack_status TEXT DEFAULT 'unacked',
              ack_user TEXT,
              ack_time TIMESTAMPTZ,
              process_status TEXT DEFAULT 'new',
              process_user TEXT,
              process_note TEXT,
              process_time TIMESTAMPTZ,
              closed_time TIMESTAMPTZ
            );
            """)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS mqtt_messages (
              id BIGSERIAL PRIMARY KEY,
              topic TEXT NOT NULL,
              message_type TEXT,
              project_id TEXT,
              gateway_id TEXT,
              panel_model TEXT,
              payload JSONB NOT NULL,
              raw_payload TEXT,
              received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            """)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS notification_logs (
              id BIGSERIAL PRIMARY KEY,
              event_id BIGINT,
              project_id TEXT,
              gateway_id TEXT,
              user_id BIGINT,
              username TEXT,
              channel TEXT,
              recipient TEXT,
              message TEXT,
              status TEXT,
              response TEXT,
              created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            """)
            cur.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
              id BIGSERIAL PRIMARY KEY,
              action TEXT NOT NULL,
              actor TEXT,
              target_type TEXT,
              target_id TEXT,
              detail JSONB,
              created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_devices_project ON devices(project_id);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_project ON events(project_id);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_received ON events(received_at DESC);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_notifications_created ON notification_logs(created_at DESC);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);")

            cur.execute("SELECT id FROM users WHERE username=%s;", (ADMIN_USERNAME,))
            if not cur.fetchone():
                cur.execute("""
                  INSERT INTO users(username, password_hash, display_name, role, phone, notify_sms, notify_wechat, notify_phone)
                  VALUES(%s,%s,'平台管理员','admin','',false,false,false);
                """, (ADMIN_USERNAME, hash_password(ADMIN_PASSWORD)))

            cur.execute("SELECT id FROM users WHERE username='user001';")
            if not cur.fetchone():
                cur.execute("""
                  INSERT INTO users(username, password_hash, display_name, role, phone, notify_sms, notify_wechat, notify_phone)
                  VALUES('user001', %s, '项目用户001', 'user', '13800000000', true, true, false)
                  RETURNING id;
                """, (hash_password("user123456"),))
                uid = cur.fetchone()[0]
                for pid in ("P001", "P002"):
                    cur.execute("INSERT INTO user_projects(user_id, project_id) VALUES(%s,%s) ON CONFLICT DO NOTHING;", (uid, pid))
        conn.commit()


def parse_topic(topic: str) -> Dict[str, str]:
    parts = topic.split("/")
    if len(parts) >= 5:
        return {"projectId": parts[2], "gatewayId": parts[3], "topicType": parts[4]}
    return {}


def normalize_payload(topic: str, text: str) -> Dict[str, Any]:
    try:
        data = json.loads(text)
        if not isinstance(data, dict):
            data = {"value": data}
    except Exception:
        data = {"rawText": text}
    t = parse_topic(topic)
    data.setdefault("projectId", t.get("projectId", "UNKNOWN"))
    data.setdefault("gatewayId", t.get("gatewayId", "UNKNOWN"))
    data.setdefault("type", t.get("topicType", "unknown"))
    return data


def calc_project_status(payload: Dict[str, Any], message_type: str) -> str:
    if message_type == "event":
        code = str(payload.get("eventCode") or "").upper()
        level = str(payload.get("level") or "").lower()
        status = str(payload.get("status") or "").lower()
        if status in ("recovered", "restore", "normal"):
            return "normal"
        if "FIRE" in code or level == "critical":
            return "fire"
        if "FAULT" in code or level == "warning":
            return "fault"
    if payload.get("fireAlarm") is True:
        return "fire"
    if payload.get("commonFault") is True or payload.get("fault") is True:
        return "fault"
    return "normal"


def upsert_device(cur, payload: Dict[str, Any], message_type: str):
    project_id = str(payload.get("projectId") or "UNKNOWN")
    gateway_id = str(payload.get("gatewayId") or "UNKNOWN")
    project_name = payload.get("projectName") or payload.get("project_name")
    gateway_name = payload.get("gatewayName") or payload.get("gateway_name")
    panel_model = payload.get("panelModel") or "GST5000"
    region = payload.get("region")
    address = payload.get("addressText") or payload.get("projectAddress")
    new_status = calc_project_status(payload, message_type)
    time_field = {
        "heartbeat": "last_heartbeat_at",
        "status": "last_status_at",
        "event": "last_event_at",
        "raw_rs232": "last_raw_at",
        "raw": "last_raw_at",
    }.get(message_type, "last_status_at")

    cur.execute(f"""
    INSERT INTO devices (
      project_id, gateway_id, project_name, gateway_name, panel_model, region, address,
      status, online, {time_field}, last_payload, updated_at
    )
    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,true,NOW(),%s::jsonb,NOW())
    ON CONFLICT(project_id, gateway_id) DO UPDATE SET
      project_name = COALESCE(EXCLUDED.project_name, devices.project_name),
      gateway_name = COALESCE(EXCLUDED.gateway_name, devices.gateway_name),
      panel_model = COALESCE(EXCLUDED.panel_model, devices.panel_model),
      region = COALESCE(EXCLUDED.region, devices.region),
      address = COALESCE(EXCLUDED.address, devices.address),
      status = CASE
        WHEN EXCLUDED.status IN ('fire','fault') THEN EXCLUDED.status
        WHEN devices.status IN ('fire','fault') AND %s != 'event' THEN devices.status
        ELSE EXCLUDED.status
      END,
      online = true,
      {time_field} = NOW(),
      last_payload = EXCLUDED.last_payload,
      updated_at = NOW();
    """, (
        project_id, gateway_id, project_name, gateway_name, panel_model, region, address,
        new_status, json.dumps(payload, ensure_ascii=False), message_type
    ))


def update_counts(cur, project_id: str, gateway_id: str):
    cur.execute("""
      SELECT
        COUNT(*) FILTER (WHERE level='critical' AND COALESCE(status,'active') NOT IN ('recovered','normal') AND process_status NOT IN ('resolved','closed')) AS fire_count,
        COUNT(*) FILTER (WHERE level='warning' AND COALESCE(status,'active') NOT IN ('recovered','normal') AND process_status NOT IN ('resolved','closed')) AS fault_count
      FROM events
      WHERE project_id=%s AND gateway_id=%s AND received_at > NOW() - INTERVAL '24 hours';
    """, (project_id, gateway_id))
    fire_count, fault_count = cur.fetchone()
    fire_count, fault_count = fire_count or 0, fault_count or 0
    status = "fire" if fire_count > 0 else "fault" if fault_count > 0 else "normal"
    cur.execute("""
      UPDATE devices SET active_alarm_count=%s, active_fault_count=%s, status=%s, updated_at=NOW()
      WHERE project_id=%s AND gateway_id=%s;
    """, (fire_count, fault_count, status, project_id, gateway_id))


def insert_message(topic: str, payload_text: str, payload: Dict[str, Any]) -> Optional[int]:
    project_id = str(payload.get("projectId") or "UNKNOWN")
    gateway_id = str(payload.get("gatewayId") or "UNKNOWN")
    panel_model = str(payload.get("panelModel") or "GST5000")
    message_type = str(payload.get("type") or parse_topic(topic).get("topicType") or "unknown")
    event_id = None

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("""
              INSERT INTO mqtt_messages(topic, message_type, project_id, gateway_id, panel_model, payload, raw_payload)
              VALUES(%s,%s,%s,%s,%s,%s::jsonb,%s);
            """, (topic, message_type, project_id, gateway_id, panel_model, json.dumps(payload, ensure_ascii=False), payload_text))
            upsert_device(cur, payload, message_type)

            if message_type == "event":
                cur.execute("""
                  INSERT INTO events(
                    project_id, gateway_id, project_name, panel_model,
                    event_code, event_name, level, status,
                    loop_no, address_no, building, floor, zone,
                    device_name, device_type, location, point_mapped,
                    payload, event_time
                  )
                  VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s)
                  RETURNING id;
                """, (
                    project_id, gateway_id, payload.get("projectName"), panel_model,
                    payload.get("eventCode"), payload.get("eventName"), payload.get("level"), payload.get("status"),
                    payload.get("loop"), payload.get("address"), payload.get("building"), payload.get("floor"), payload.get("zone"),
                    payload.get("deviceName"), payload.get("deviceType"), payload.get("location"), payload.get("pointMapped"),
                    json.dumps(payload, ensure_ascii=False), payload.get("timestamp")
                ))
                event_id = cur.fetchone()[0]
                update_counts(cur, project_id, gateway_id)
        conn.commit()

    if event_id is not None:
        threading.Thread(target=auto_notify_for_event, args=(event_id,), daemon=True).start()
    return event_id


def get_event_by_id(event_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
              SELECT id, project_id AS "projectId", gateway_id AS "gatewayId",
                     COALESCE(project_name, project_id) AS "projectName",
                     event_code AS "eventCode", event_name AS "eventName", level, status,
                     loop_no AS "loop", address_no AS "address", building, floor, zone,
                     device_name AS "deviceName", device_type AS "deviceType", location,
                     received_at AS "receivedAt", payload
              FROM events WHERE id=%s;
            """, (event_id,))
            row = cur.fetchone()
            return dict(row) if row else None


def notification_text(event: Dict[str, Any]) -> str:
    return (
        f"【消防告警】项目：{event.get('projectName') or event.get('projectId')}；"
        f"事件：{event.get('eventName') or event.get('eventCode')}；"
        f"级别：{event.get('level')}；"
        f"点位：{event.get('location') or ''} 回路{event.get('loop') or '-'} 地址{event.get('address') or '-'}；"
        f"时间：{event.get('receivedAt')}"
    )


def project_users(project_id: str) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
              SELECT u.id, u.username, u.display_name AS "displayName", u.phone, u.email, u.wechat,
                     u.notify_sms AS "notifySms", u.notify_wechat AS "notifyWechat", u.notify_phone AS "notifyPhone"
              FROM users u
              JOIN user_projects up ON up.user_id=u.id
              WHERE up.project_id=%s AND u.is_active=true;
            """, (project_id,))
            return [dict(r) for r in cur.fetchall()]


def call_webhook(channel: str, recipient: str, text: str, event: Dict[str, Any]) -> Dict[str, Any]:
    url_map = {"sms": SMS_WEBHOOK_URL, "wechat": WECHAT_WEBHOOK_URL, "phone": PHONE_WEBHOOK_URL}
    url = url_map.get(channel, "")
    if not url:
        return {"ok": True, "detail": "webhook not configured, recorded only"}

    try:
        resp = requests.post(url, json={"channel": channel, "recipient": recipient, "message": text, "event": event}, timeout=5)
        return {"ok": 200 <= resp.status_code < 300, "detail": f"HTTP {resp.status_code}: {resp.text[:300]}"}
    except Exception as exc:
        return {"ok": False, "detail": str(exc)}


def insert_notification(event_id: int, event: Dict[str, Any], user: Dict[str, Any], channel: str, recipient: str, text: str, status: str, response: str):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("""
              INSERT INTO notification_logs(event_id, project_id, gateway_id, user_id, username, channel, recipient, message, status, response)
              VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s);
            """, (
                event_id, event.get("projectId"), event.get("gatewayId"), user.get("id"), user.get("username"),
                channel, recipient, text, status, response
            ))
        conn.commit()


def auto_notify_for_event(event_id: int):
    event = get_event_by_id(event_id)
    if not event:
        return
    level = (event.get("level") or "").lower()
    code = (event.get("eventCode") or "").upper()
    if not (level in ("critical", "warning") or "FIRE" in code or "FAULT" in code):
        return

    text = notification_text(event)
    users = project_users(event["projectId"])
    for u in users:
        channels = []
        if u.get("notifySms") and u.get("phone"):
            channels.append(("sms", u["phone"]))
        if u.get("notifyWechat") and (u.get("wechat") or u.get("phone")):
            channels.append(("wechat", u.get("wechat") or u.get("phone")))
        if u.get("notifyPhone") and u.get("phone"):
            channels.append(("phone", u["phone"]))

        for channel, recipient in channels:
            result = call_webhook(channel, recipient, text, event)
            insert_notification(
                event_id, event, u, channel, recipient, text,
                "sent" if result.get("ok") else "failed",
                result.get("detail", "")
            )


async def broadcast(message: Dict[str, Any]):
    dead = []
    for item in list(websockets):
        ws, user = item["ws"], item["user"]
        if user["role"] not in ("admin", "super_admin"):
            payload = message.get("payload") or {}
            if payload.get("projectId") not in (item.get("projectIds") or []):
                continue
        try:
            await ws.send_text(json.dumps(message, ensure_ascii=False, default=str))
        except Exception:
            dead.append(item)
    for item in dead:
        try:
            websockets.remove(item)
        except ValueError:
            pass


def schedule_broadcast(message: Dict[str, Any]):
    if main_loop and main_loop.is_running():
        asyncio.run_coroutine_threadsafe(broadcast(message), main_loop)


def on_connect(client, userdata, flags, rc):
    print("MQTT connected rc=", rc)
    client.subscribe(MQTT_TOPIC, qos=1)


def on_message(client, userdata, msg):
    topic = msg.topic
    text = msg.payload.decode("utf-8", errors="replace")
    payload = normalize_payload(topic, text)
    try:
        event_id = insert_message(topic, text, payload)
        if event_id:
            payload["eventId"] = event_id
    except Exception as exc:
        print("DB insert failed:", exc)
    schedule_broadcast({"topic": topic, "messageType": payload.get("type"), "payload": payload, "receivedAt": datetime.now().astimezone().isoformat(timespec="seconds")})


def start_mqtt():
    def run():
        client = mqtt.Client(client_id="gst5000-cloud-ops-v4", clean_session=True)
        if MQTT_USERNAME:
            client.username_pw_set(MQTT_USERNAME, MQTT_PASSWORD)
        client.on_connect = on_connect
        client.on_message = on_message
        while True:
            try:
                client.connect(MQTT_HOST, MQTT_PORT, 60)
                client.loop_forever()
            except Exception as exc:
                print("MQTT error:", exc)
                time.sleep(5)
    threading.Thread(target=run, daemon=True).start()


@app.on_event("startup")
async def startup():
    global main_loop
    main_loop = asyncio.get_running_loop()
    init_db()
    start_mqtt()


@app.post("/api/auth/login")
def login(data: LoginIn):
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
              SELECT id, username, password_hash, display_name AS "displayName", role, is_active AS "isActive"
              FROM users WHERE username=%s;
            """, (data.username,))
            row = cur.fetchone()
            if not row or not row["isActive"] or not verify_password(data.password, row["password_hash"]):
                audit("login_failed", data.username, "user", data.username, {})
                raise HTTPException(status_code=401, detail="用户名或密码错误")
            user = dict(row)
            audit("login", user["username"], "user", str(user["id"]), {})
            return {"token": create_token(user), "user": {k: user[k] for k in ("id", "username", "displayName", "role")}}


@app.post("/api/auth/change-password")
def change_password(data: ChangePasswordIn, user: Dict[str, Any] = Depends(current_user)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT password_hash FROM users WHERE id=%s;", (user["id"],))
            old_hash = cur.fetchone()[0]
            if not verify_password(data.oldPassword, old_hash):
                raise HTTPException(status_code=400, detail="原密码错误")
            cur.execute("UPDATE users SET password_hash=%s, updated_at=NOW() WHERE id=%s;", (hash_password(data.newPassword), user["id"]))
        conn.commit()
    audit("change_password", user["username"], "user", str(user["id"]), {})
    return {"ok": True}


@app.get("/api/me")
def me(user: Dict[str, Any] = Depends(current_user)):
    return {**user, "projectIds": user_project_ids(user)}


@app.get("/api/summary")
def summary(user: Dict[str, Any] = Depends(current_user)):
    f, params = build_project_filter(user)
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(f"""
              SELECT COUNT(*) AS total,
                     COUNT(*) FILTER (WHERE last_heartbeat_at IS NOT NULL AND last_heartbeat_at > NOW() - INTERVAL '{OFFLINE_SECONDS} seconds') AS online,
                     COUNT(*) FILTER (WHERE status='fire') AS fire,
                     COUNT(*) FILTER (WHERE status='fault') AS fault,
                     COUNT(*) FILTER (WHERE last_heartbeat_at IS NULL OR last_heartbeat_at <= NOW() - INTERVAL '{OFFLINE_SECONDS} seconds') AS offline
              FROM devices WHERE 1=1 {f};
            """, params)
            return cur.fetchone()


@app.get("/api/projects/status")
def project_status(user: Dict[str, Any] = Depends(current_user)):
    f, params = build_project_filter(user)
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(f"""
              SELECT project_id AS "projectId", gateway_id AS "gatewayId",
                     COALESCE(project_name, project_id) AS "projectName",
                     COALESCE(gateway_name, gateway_id) AS "gatewayName",
                     panel_model AS "panelModel", region, address, status,
                     active_alarm_count AS "activeAlarmCount", active_fault_count AS "activeFaultCount",
                     last_heartbeat_at AS "lastHeartbeatAt", last_status_at AS "lastStatusAt",
                     last_event_at AS "lastEventAt", updated_at AS "updatedAt", last_payload AS "lastPayload",
                     CASE WHEN last_heartbeat_at IS NOT NULL AND last_heartbeat_at > NOW() - INTERVAL '{OFFLINE_SECONDS} seconds' THEN true ELSE false END AS "online"
              FROM devices WHERE 1=1 {f}
              ORDER BY CASE status WHEN 'fire' THEN 1 WHEN 'fault' THEN 2 WHEN 'normal' THEN 3 ELSE 4 END, updated_at DESC;
            """, params)
            return list(cur.fetchall())


@app.get("/api/events")
def events(limit: int = Query(100, ge=1, le=1000), unacked_only: bool = False, user: Dict[str, Any] = Depends(current_user)):
    f, params = build_project_filter(user)
    extra = " AND ack_status='unacked' " if unacked_only else ""
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(f"""
              SELECT id, project_id AS "projectId", gateway_id AS "gatewayId",
                     COALESCE(project_name, project_id) AS "projectName", panel_model AS "panelModel",
                     event_code AS "eventCode", event_name AS "eventName", level, status,
                     loop_no AS "loop", address_no AS "address", building, floor, zone,
                     device_name AS "deviceName", device_type AS "deviceType", location, point_mapped AS "pointMapped",
                     event_time AS "eventTime", received_at AS "receivedAt",
                     ack_status AS "ackStatus", ack_user AS "ackUser", ack_time AS "ackTime",
                     process_status AS "processStatus", process_user AS "processUser", process_note AS "processNote", process_time AS "processTime",
                     payload
              FROM events WHERE 1=1 {f} {extra}
              ORDER BY received_at DESC LIMIT %s;
            """, params + [limit])
            return list(cur.fetchall())


@app.post("/api/events/{event_id}/ack")
def ack_event(event_id: int, data: AckEventIn = AckEventIn(), user: Dict[str, Any] = Depends(current_user)):
    f, params = build_project_filter(user)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(f"""
              UPDATE events SET ack_status='acked', ack_user=%s, ack_time=NOW(),
                                process_status=CASE WHEN process_status='new' THEN 'acked' ELSE process_status END,
                                process_note=COALESCE(%s, process_note)
              WHERE id=%s {f};
            """, [user["username"], data.note, event_id] + params)
        conn.commit()
    audit("ack_event", user["username"], "event", str(event_id), {"note": data.note})
    return {"ok": True}


@app.post("/api/events/{event_id}/process")
def process_event(event_id: int, data: ProcessEventIn, user: Dict[str, Any] = Depends(current_user)):
    f, params = build_project_filter(user)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(f"""
              UPDATE events SET process_status=%s, process_user=%s, process_note=%s, process_time=NOW(),
                                closed_time=CASE WHEN %s IN ('resolved','closed') THEN NOW() ELSE closed_time END
              WHERE id=%s {f}
              RETURNING project_id, gateway_id;
            """, [data.status, user["username"], data.note, data.status, event_id] + params)
            row = cur.fetchone()
            if row and data.status in ("resolved", "closed"):
                update_counts(cur, row[0], row[1])
        conn.commit()
    audit("process_event", user["username"], "event", str(event_id), {"status": data.status, "note": data.note})
    return {"ok": True}


@app.post("/api/events/{event_id}/notify")
def manual_notify(event_id: int, data: ManualNotifyIn, user: Dict[str, Any] = Depends(current_user)):
    event = get_event_by_id(event_id)
    if not event:
        raise HTTPException(404, "事件不存在")
    allowed = user_project_ids(user)
    if allowed is not None and event["projectId"] not in allowed:
        raise HTTPException(403, "无权操作该事件")
    text = data.message or notification_text(event)
    users = project_users(event["projectId"])
    for u in users:
        for ch in data.channels:
            recipient = u.get("phone") if ch in ("sms", "phone") else (u.get("wechat") or u.get("phone"))
            if not recipient:
                continue
            res = call_webhook(ch, recipient, text, event)
            insert_notification(event_id, event, u, ch, recipient, text, "sent" if res.get("ok") else "failed", res.get("detail", ""))
    audit("manual_notify", user["username"], "event", str(event_id), {"channels": data.channels})
    return {"ok": True, "recipients": len(users)}


@app.get("/api/notifications")
def notification_logs(limit: int = Query(200, ge=1, le=1000), user: Dict[str, Any] = Depends(current_user)):
    f, params = build_project_filter(user)
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(f"""
              SELECT id, event_id AS "eventId", project_id AS "projectId", gateway_id AS "gatewayId",
                     username, channel, recipient, message, status, response, created_at AS "createdAt"
              FROM notification_logs WHERE 1=1 {f}
              ORDER BY created_at DESC LIMIT %s;
            """, params + [limit])
            return list(cur.fetchall())


@app.get("/api/audit-logs")
def audit_logs(limit: int = Query(200, ge=1, le=1000), user: Dict[str, Any] = Depends(admin_required)):
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
              SELECT id, action, actor, target_type AS "targetType", target_id AS "targetId",
                     detail, created_at AS "createdAt"
              FROM audit_logs ORDER BY created_at DESC LIMIT %s;
            """, (limit,))
            return list(cur.fetchall())


@app.get("/api/admin/users")
def list_users(user: Dict[str, Any] = Depends(admin_required)):
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
              SELECT u.id, u.username, u.display_name AS "displayName", u.role, u.is_active AS "isActive",
                     u.phone, u.email, u.wechat, u.notify_sms AS "notifySms", u.notify_wechat AS "notifyWechat", u.notify_phone AS "notifyPhone",
                     COALESCE(json_agg(up.project_id) FILTER (WHERE up.project_id IS NOT NULL), '[]') AS "projectIds"
              FROM users u LEFT JOIN user_projects up ON up.user_id=u.id
              GROUP BY u.id ORDER BY u.id;
            """)
            return list(cur.fetchall())


@app.post("/api/admin/users")
def create_user(data: UserCreateIn, user: Dict[str, Any] = Depends(admin_required)):
    if data.role not in ("user", "admin"):
        raise HTTPException(400, "role 只能是 user 或 admin")
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("""
              INSERT INTO users(username, password_hash, display_name, role, phone, email, wechat, notify_sms, notify_wechat, notify_phone)
              VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id;
            """, (data.username, hash_password(data.password), data.displayName, data.role, data.phone, data.email, data.wechat, data.notifySms, data.notifyWechat, data.notifyPhone))
            uid = cur.fetchone()[0]
            if data.role == "user":
                for pid in data.projectIds:
                    cur.execute("INSERT INTO user_projects(user_id, project_id) VALUES(%s,%s) ON CONFLICT DO NOTHING;", (uid, pid))
        conn.commit()
    audit("create_user", user["username"], "user", str(uid), data.dict(exclude={"password"}))
    return {"ok": True, "userId": uid}


@app.put("/api/admin/users/{user_id}")
def update_user(user_id: int, data: UserUpdateIn, user: Dict[str, Any] = Depends(admin_required)):
    fields, vals = [], []
    mapping = {
        "displayName": "display_name", "role": "role", "isActive": "is_active",
        "phone": "phone", "email": "email", "wechat": "wechat",
        "notifySms": "notify_sms", "notifyWechat": "notify_wechat", "notifyPhone": "notify_phone",
    }
    raw = data.dict(exclude_unset=True)
    for k, v in raw.items():
        fields.append(f"{mapping[k]}=%s")
        vals.append(v)
    if not fields:
        return {"ok": True}
    vals.append(user_id)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(f"UPDATE users SET {', '.join(fields)}, updated_at=NOW() WHERE id=%s;", vals)
        conn.commit()
    audit("update_user", user["username"], "user", str(user_id), raw)
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/disable")
def disable_user(user_id: int, user: Dict[str, Any] = Depends(admin_required)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE users SET is_active=false, updated_at=NOW() WHERE id=%s;", (user_id,))
        conn.commit()
    audit("disable_user", user["username"], "user", str(user_id), {})
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/enable")
def enable_user(user_id: int, user: Dict[str, Any] = Depends(admin_required)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE users SET is_active=true, updated_at=NOW() WHERE id=%s;", (user_id,))
        conn.commit()
    audit("enable_user", user["username"], "user", str(user_id), {})
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/reset-password")
def reset_password(user_id: int, data: ResetPasswordIn, user: Dict[str, Any] = Depends(admin_required)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE users SET password_hash=%s, updated_at=NOW() WHERE id=%s;", (hash_password(data.newPassword), user_id))
        conn.commit()
    audit("reset_password", user["username"], "user", str(user_id), {})
    return {"ok": True}


@app.put("/api/admin/users/{user_id}/projects")
def assign_projects(user_id: int, data: AssignProjectsIn, user: Dict[str, Any] = Depends(admin_required)):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM user_projects WHERE user_id=%s;", (user_id,))
            for pid in data.projectIds:
                cur.execute("INSERT INTO user_projects(user_id, project_id) VALUES(%s,%s) ON CONFLICT DO NOTHING;", (user_id, pid))
        conn.commit()
    audit("assign_projects", user["username"], "user", str(user_id), {"projectIds": data.projectIds})
    return {"ok": True}


@app.get("/api/admin/projects")
def admin_projects(user: Dict[str, Any] = Depends(admin_required)):
    with get_conn() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
              SELECT DISTINCT project_id AS "projectId", COALESCE(project_name, project_id) AS "projectName"
              FROM devices ORDER BY project_id;
            """)
            return list(cur.fetchall())


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    token = ws.query_params.get("token")
    if not token:
        await ws.close(code=4401)
        return
    try:
        payload = decode_token(token)
        user = get_user_by_id(int(payload["sub"]))
        if not user:
            await ws.close(code=4401)
            return
    except Exception:
        await ws.close(code=4401)
        return
    await ws.accept()
    project_ids = user_project_ids(user)
    item = {"ws": ws, "user": user, "projectIds": project_ids}
    websockets.append(item)
    try:
        await ws.send_json({"type": "connected", "role": user["role"], "projectIds": project_ids})
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        try:
            websockets.remove(item)
        except ValueError:
            pass
