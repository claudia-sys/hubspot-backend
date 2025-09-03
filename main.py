# main.py
import os
import time
import requests
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import RedirectResponse, HTMLResponse
from pydantic import BaseModel, Field
from dotenv import load_dotenv
from urllib.parse import urlencode

# --- Load .env ---
load_dotenv()
PRIVATE_TOKEN = os.getenv("HUBSPOT_PRIVATE_APP_TOKEN")
HUBSPOT_CLIENT_ID = os.getenv("HUBSPOT_CLIENT_ID")
HUBSPOT_CLIENT_SECRET = os.getenv("HUBSPOT_CLIENT_SECRET")
HUBSPOT_REDIRECT_URI = os.getenv("HUBSPOT_REDIRECT_URI", "http://localhost:8000/oauth/callback")

HUBSPOT_API = "https://api.hubapi.com"

# In-memory store for OAuth tokens (demo only; use DB in prod)
TENANT_TOKENS: dict[str, dict] = {}  # {"hub_id": {"access_token": "...", "refresh_token": "...", "expires_at": 0}}

app = FastAPI(
    title="HubSpot Integration (Private + Public OAuth)",
    version="0.2.0",
    docs_url="/docs",
    openapi_url="/openapi.json",
)

# ====== Smart Install (Full vs Minimal) ======
from urllib.parse import urlencode

OAUTH_AUTH_URL = "https://app.hubspot.com/oauth/authorize"

FULL_SCOPES = "crm.objects.contacts.read crm.objects.contacts.write crm.schemas.contacts.write"
MIN_SCOPES  = "crm.objects.contacts.read crm.objects.contacts.write"

def build_install_url(scopes: str) -> str:
    if not (HUBSPOT_CLIENT_ID and HUBSPOT_REDIRECT_URI):
        raise HTTPException(status_code=500, detail="Missing HUBSPOT_CLIENT_ID or HUBSPOT_REDIRECT_URI in .env")
    params = {"client_id": HUBSPOT_CLIENT_ID, "redirect_uri": HUBSPOT_REDIRECT_URI, "scope": scopes}
    return f"{OAUTH_AUTH_URL}?{urlencode(params)}"

@app.get("/oauth/install")
def oauth_install_landing():
    """Show two buttons: Full (with notes) and Minimal (contacts only)"""
    full_url = build_install_url(FULL_SCOPES)
    min_url  = build_install_url(MIN_SCOPES)
    return HTMLResponse(f"""
    <html><body style="font-family:system-ui;padding:32px">
      <h2>Connect HubSpot</h2>
      <p>Choose permission set:</p>
      <div style="display:flex;gap:16px;">
        <a href="{full_url}" style="padding:10px 16px;background:#2563eb;color:#fff;border-radius:8px;text-decoration:none">Full (contacts + notes)</a>
        <a href="{min_url}"  style="padding:10px 16px;background:#111827;color:#fff;border-radius:8px;text-decoration:none">Minimal (contacts only)</a>
      </div>
      <p style="margin-top:18px;color:#6b7280">
        If Full shows “scopes insufficient”, click Minimal to proceed. You can re-install later with more scopes.
      </p>
    </body></html>
    """)

@app.get("/oauth/install/full")
def oauth_install_full():
    return RedirectResponse(build_install_url(FULL_SCOPES))

@app.get("/oauth/install/min")
def oauth_install_min():
    return RedirectResponse(build_install_url(MIN_SCOPES))

@app.get("/oauth/install/debug-url")
def oauth_install_debug(scopes: str = FULL_SCOPES):
    # 直接把最终要跳转的 HubSpot 授权 URL 打印出来
    return {"auth_url": build_install_url(scopes)}

# ---------- Helpers ----------

def hs_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"}

def hs(method: str, path: str, token: str, *, params=None, json=None) -> requests.Response:
    url = path if path.startswith("http") else f"{HUBSPOT_API}{path}"
    return requests.request(method, url, headers=hs_headers(token), params=params, json=json, timeout=30)

# ---------- OAuth Handling ----------

OAUTH_AUTH_URL = "https://app.hubspot.com/oauth/authorize"
OAUTH_TOKEN_URL = "https://api.hubapi.com/oauth/v1/token"
OAUTH_TOKEN_INFO_URL = "https://api.hubapi.com/oauth/v1/access-tokens"

@app.get("/oauth/install")
def oauth_install(scopes: str = "crm.objects.contacts.read crm.objects.contacts.write crm.objects.notes.write crm.schemas.contacts.write"):
    if not (HUBSPOT_CLIENT_ID and HUBSPOT_REDIRECT_URI):
        raise HTTPException(status_code=500, detail="Missing HUBSPOT_CLIENT_ID or HUBSPOT_REDIRECT_URI in .env")
    params = {"client_id": HUBSPOT_CLIENT_ID, "redirect_uri": HUBSPOT_REDIRECT_URI, "scope": scopes}
    return RedirectResponse(f"{OAUTH_AUTH_URL}?{urlencode(params)}")

@app.get("/oauth/callback")
def oauth_callback(code: str | None = None, error: str | None = None):
    if error:
        return HTMLResponse(f"<h3>OAuth Error</h3><pre>{error}</pre>", status_code=400)
    if not code:
        return HTMLResponse("<h3>Missing code</h3>", status_code=400)

    data = {
        "grant_type": "authorization_code",
        "client_id": HUBSPOT_CLIENT_ID,
        "client_secret": HUBSPOT_CLIENT_SECRET,
        "redirect_uri": HUBSPOT_REDIRECT_URI,
        "code": code,
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    tok = requests.post(OAUTH_TOKEN_URL, data=data, headers=headers, timeout=30)
    if not tok.ok:
        return HTMLResponse(f"<h3>Token exchange failed</h3><pre>{tok.text}</pre>", status_code=tok.status_code)
    tj = tok.json()
    access_token, refresh_token, expires_in = tj.get("access_token"), tj.get("refresh_token"), tj.get("expires_in", 0)
    expires_at = time.time() + max(int(expires_in) - 60, 0)

    # Get hub_id
    info = requests.get(f"{OAUTH_TOKEN_INFO_URL}/{access_token}", timeout=30)
    hub_id = str(info.json().get("hub_id")) if info.ok else "unknown"

    TENANT_TOKENS[hub_id] = {"access_token": access_token, "refresh_token": refresh_token, "expires_at": expires_at}
    return HTMLResponse(f"""
    <h2>✅ Connected to HubSpot</h2>
    <p>Hub ID (tenant_id) = <b>{hub_id}</b></p>
    <p>Now call APIs with <code>?tenant_id={hub_id}</code>.</p>
    """, status_code=200)

def refresh_token_if_needed(tenant_id: str) -> Optional[str]:
    rec = TENANT_TOKENS.get(tenant_id)
    if not rec: return None
    if time.time() < rec.get("expires_at", 0) - 5:
        return rec["access_token"]

    rt = rec.get("refresh_token")
    if not rt: return rec.get("access_token")

    data = {
        "grant_type": "refresh_token",
        "client_id": HUBSPOT_CLIENT_ID,
        "client_secret": HUBSPOT_CLIENT_SECRET,
        "refresh_token": rt,
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    tok = requests.post(OAUTH_TOKEN_URL, data=data, headers=headers, timeout=30)
    if not tok.ok: return rec.get("access_token")

    tj = tok.json()
    rec["access_token"] = tj.get("access_token", rec["access_token"])
    rec["refresh_token"] = tj.get("refresh_token", rt)
    rec["expires_at"] = time.time() + max(int(tj.get("expires_in", 0)) - 60, 0)
    TENANT_TOKENS[tenant_id] = rec
    return rec["access_token"]

def get_token(tenant_id: str | None) -> Optional[str]:
    if PRIVATE_TOKEN and not tenant_id:
        return PRIVATE_TOKEN
    if tenant_id and tenant_id in TENANT_TOKENS:
        return refresh_token_if_needed(tenant_id)
    if PRIVATE_TOKEN: return PRIVATE_TOKEN
    return None

# ---------- Schemas ----------
class IngestCallAsNoteBody(BaseModel):
    contactId: str
    summary: str
    transcript: str
    recordingUrl: Optional[str] = None

class IngestCallBody(IngestCallAsNoteBody):
    pass

# ---------- Routes ----------
@app.get("/")
def root():
    return {"ok": True, "message": "HubSpot backend running."}

@app.get("/status")
def status():
    return {"tenants": list(TENANT_TOKENS.keys()), "uses_private_token": bool(PRIVATE_TOKEN)}
# === HubSpot OAuth callbacks (both paths) ===
import time, requests, os
from fastapi import HTTPException
from fastapi.responses import HTMLResponse

OAUTH_TOKEN_URL = "https://api.hubapi.com/oauth/v1/token"
OAUTH_TOKEN_INFO_URL = "https://api.hubapi.com/oauth/v1/access-tokens"

def _handle_oauth_callback(code: str | None, error: str | None):
    if error:
        return HTMLResponse(f"<h3>OAuth Error</h3><pre>{error}</pre>", status_code=400)
    if not code:
        raise HTTPException(status_code=400, detail="No code provided")

    # 1) 用 code 换 token
    data = {
        "grant_type": "authorization_code",
        "client_id": os.getenv("HUBSPOT_CLIENT_ID"),
        "client_secret": os.getenv("HUBSPOT_CLIENT_SECRET"),
        "redirect_uri": os.getenv("HUBSPOT_REDIRECT_URI"),
        "code": code,
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    tok = requests.post(OAUTH_TOKEN_URL, data=data, headers=headers, timeout=30)
    if not tok.ok:
        return HTMLResponse(f"<h3>Token exchange failed</h3><pre>{tok.text}</pre>", status_code=tok.status_code)
    tj = tok.json()
    access_token = tj.get("access_token")
    refresh_token = tj.get("refresh_token")
    expires_at = time.time() + max(int(tj.get("expires_in", 0)) - 60, 0)

    # 2) 查 hub_id（tenant_id）
    info = requests.get(f"{OAUTH_TOKEN_INFO_URL}/{access_token}", timeout=30)
    if not info.ok:
        return HTMLResponse(f"<h3>Get token info failed</h3><pre>{info.text}</pre>", status_code=info.status_code)
    hub_id = str(info.json().get("hub_id"))

    # 3) 存到内存（你已有全局 TENANT_TOKENS）
    TENANT_TOKENS[hub_id] = {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "expires_at": expires_at,
        "hub_id": hub_id,
    }

    return HTMLResponse(f"""
    <h2>✅ Connected to HubSpot</h2>
    <p>Hub ID (tenant_id) = <b>{hub_id}</b></p>
    <p>Now call APIs with <code>?tenant_id={hub_id}</code>.</p>
    <p><a href="/status">Check status</a></p>
    """, status_code=200)

@app.get("/debug/token")
def debug_token(tenant_id: str = Query(..., description="HubSpot hub_id")):
    """
    简单验证：拿当前 tenant 的 token 去拉 1 条联系人。
    成功 -> ok:true；失败 -> 返回具体错误，便于排查 scope/账号问题。
    """
    token = get_token(tenant_id)
    if not token:
        raise HTTPException(status_code=401, detail="No auth token available for this tenant")

    r = hs("GET", "/crm/v3/objects/contacts", token, params={"limit": 1})
    ok = 200 <= r.status_code < 300
    try:
        body = r.json()
    except Exception:
        body = {"raw": r.text}

    return {"ok": ok, "status": r.status_code, "body": body}

@app.get("/oauth/callback")
def oauth_callback(code: str | None = None, error: str | None = None):
    return _handle_oauth_callback(code, error)

@app.get("/auth/hubspot/callback")
def oauth_callback_alias(code: str | None = None, error: str | None = None):
    return _handle_oauth_callback(code, error)

@app.get("/me")
def whoami(tenant_id: str = Query(None)):
    token = get_token(tenant_id)
    if not token: return {"ok": False, "error": "No token"}
    r = hs("GET", "/crm/v3/owners", token, params={"limit": 1})
    return {"ok": r.ok, "status": r.status_code, "body": r.json()}

# ---------- Business: Ingest Call ----------
def build_note_body(summary: str, transcript: str, recording_url: str | None) -> str:
    lines = [f"**Call Summary**\n{summary}", "", f"**Transcript**\n{transcript}"]
    if recording_url: lines += ["", f"**Recording**: {recording_url}"]
    return "\n".join(lines)

NOTE_TO_CONTACT_ASSOC_TYPE_ID = 202

@app.post("/ingest/call-as-note")
def ingest_call_as_note(body: IngestCallAsNoteBody, tenant_id: str = Query(None)):
    token = get_token(tenant_id)
    if not token: raise HTTPException(status_code=401, detail="No auth token available")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    note = {
        "properties": {
            "hs_timestamp": now,
            "hs_note_body": build_note_body(body.summary, body.transcript, body.recordingUrl),

        },
        "associations": [
            {
                "to": {"id": body.contactId},
                "types": [{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": NOTE_TO_CONTACT_ASSOC_TYPE_ID}],
            }
        ]
    }
    resp = hs("POST", "/crm/v4/objects/notes", token, json=note)
    if not resp.ok:
        raise HTTPException(status_code=resp.status_code, detail=resp.text)
    return {"ok": True, "noteId": resp.json().get("id"), "contactId": body.contactId}

@app.post("/ingest/call")
def ingest_call(body: IngestCallBody, tenant_id: str = Query(None)):
    token = get_token(tenant_id)
    if not token: raise HTTPException(status_code=401, detail="No auth token available")
    note_res = ingest_call_as_note(body, tenant_id)

    update_payload = {
        "properties": {
            "last_call_summary": body.summary,
            "last_call_transcript": body.transcript,
            "last_call_recording_url": body.recordingUrl or "",
        }
    }
    r = hs("PATCH", f"/crm/v3/objects/contacts/{body.contactId}", token, json=update_payload)
    return {"ok": True, "note": note_res, "contact_update": {"ok": r.ok, "status": r.status_code}}

from fastapi import Request

@app.post("/admin/bootstrap-contact-properties")
def admin_bootstrap_contact_properties(tenant_id: str = Query(None, description="HubSpot hub_id (tenant_id)")):
    token = get_token(tenant_id)
    if not token:
        raise HTTPException(status_code=401, detail="No auth token available")

    props = [
        {
            "name": "last_call_summary",
            "label": "Last Call Summary",
            "groupName": "contactinformation",
            "type": "string",
            "fieldType": "textarea",
            "formField": False,
            "description": "AI summary of the most recent call.",
        },
        {
            "name": "last_call_transcript",
            "label": "Last Call Transcript",
            "groupName": "contactinformation",
            "type": "string",
            "fieldType": "textarea",
            "formField": False,
            "description": "Full transcript text of the most recent call.",
        },
        {
            "name": "last_call_recording_url",
            "label": "Last Call Recording URL",
            "groupName": "contactinformation",
            "type": "string",
            "fieldType": "text",
            "formField": False,
            "description": "Recording URL of the most recent call.",
        },
    ]

    created, conflicts = [], []
    for p in props:
        r = hs("POST", "/crm/v3/properties/contacts", token, json=p)
        if r.status_code == 201:
            created.append(p["name"])
        elif r.status_code == 409:
            conflicts.append(p["name"])
        else:
            try:
                detail = r.json()
            except Exception:
                detail = r.text
            raise HTTPException(status_code=r.status_code, detail={"creating": p["name"], "resp": detail})

    return {"ok": True, "created": created, "already_exists": conflicts}

@app.get("/oauth/callback")
def oauth_callback(code: str = None, error: str = None):
    if error:
        return {"ok": False, "error": error}

    if not code:
        raise HTTPException(status_code=400, detail="No code provided")

    # 交换 code 换 access_token
    token_url = "https://api.hubapi.com/oauth/v1/token"
    data = {
        "grant_type": "authorization_code",
        "client_id": os.getenv("HUBSPOT_CLIENT_ID"),
        "client_secret": os.getenv("HUBSPOT_CLIENT_SECRET"),
        "redirect_uri": os.getenv("HUBSPOT_REDIRECT_URI"),
        "code": code,
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded"}

    r = requests.post(token_url, data=data, headers=headers)
    if not (200 <= r.status_code < 300):
        return {"ok": False, "status": r.status_code, "detail": r.text}

    tokens = r.json()
    access_token = tokens.get("access_token")

    # 获取 Hub ID
    me = requests.get(
        "https://api.hubapi.com/integrations/v1/me",
        headers={"Authorization": f"Bearer {access_token}"}
    )
    hub_info = me.json()
    hub_id = hub_info.get("hubId")

    # 存到内存
    TENANT_TOKENS[str(hub_id)] = {
        "access_token": access_token,
        "expires_at": time.time() + tokens.get("expires_in", 0),
        "refresh_token": tokens.get("refresh_token"),
    }

    return {"ok": True, "hub_id": hub_id, "tokens": tokens}

