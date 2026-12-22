"""threatintel-console: the analyst's web dashboard (http://127.0.0.1:3720).

Runs on the analyst PC and talks to the host agent ONLY through the admin
channel (ADMIN_ADDR, admin token, TLS with the pinned agent certificate).
The local model decides (AI mode only). The dashboard shows alerts,
incidents, actions waiting for the AI (Cancel), what the AI executed
(Rollback), live SSH and port-scan activity and the audit trail, and
generates incident reports.

The AI bubble (bottom right) is a chat with the local model: the dashboard runs the
tool loop on this PC (console/chat.py) against llama-server and the MCP server. The
blocklist panel lists the active IP blocks and DNS sinkholes; manual entries go
through the MCP server, so the agent validates them like any other request.

Browser safety: bound to 127.0.0.1 only; every API call must carry a per-start
random token (custom header, so other web pages cannot forge requests) and a
local Host header (no DNS rebinding); all data is inserted as text, never HTML.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import ipaddress
import json
import logging
import secrets
import sqlite3
import time
from pathlib import Path

import httpx

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.routing import Route

from ..responder.config import ResponderConfig
from ..responder.protocol import ProtocolError, request
from . import chat as chat_mod
from . import intel
from .page import PAGE

logger = logging.getLogger("threatintel.console")

LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


class AdminClient:
    def __init__(self, config: ResponderConfig, actor: str):
        self.config = config
        self.actor = actor

    def _token(self) -> str:
        try:
            return self.config.admin_token_file.read_text(encoding="utf-8").strip()
        except OSError as e:
            raise ProtocolError(f"cannot read the admin token {self.config.admin_token_file}: {e}") from e

    async def call(self, op: str, **params):
        params.setdefault("actor", self.actor)
        resp = await request(self.config.admin_addr, op, params, self._token(), timeout=40)
        if not resp.get("ok"):
            raise ProtocolError(resp.get("error") or "agent error")
        return resp["data"]


def _default_mcp():
    from fastmcp import Client

    s = chat_mod.settings()
    return Client(s["mcp_url"], auth=s["token"])


def _ip(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def create_app(client: AdminClient, session_token: str | None = None, mcp_factory=None,
               chat_transport=None) -> Starlette:
    """``mcp_factory`` returns an MCP client (async context manager) for the AI chat and manual blocks;
    ``chat_transport`` replaces the HTTP transport to llama-server (tests)."""
    token = session_token or secrets.token_urlsafe(24)
    mcp_factory = mcp_factory or _default_mcp

    def guard(req: Request) -> JSONResponse | None:
        host = (req.headers.get("host") or "").rsplit(":", 1)[0]
        if host not in LOCAL_HOSTS:
            return JSONResponse({"error": "bad host"}, status_code=403)
        if not secrets.compare_digest(req.headers.get("x-dashboard-token", ""), token):
            return JSONResponse({"error": "missing or bad dashboard token (reload the page)"}, status_code=403)
        return None

    async def run(req: Request, op: str, **params):
        bad = guard(req)
        if bad:
            return bad
        try:
            return JSONResponse(await client.call(op, **params))
        except ProtocolError as e:
            return JSONResponse({"error": str(e)}, status_code=502)

    async def page(req: Request):
        host = (req.headers.get("host") or "").rsplit(":", 1)[0]
        if host not in LOCAL_HOSTS:
            return PlainTextResponse("forbidden", status_code=403)
        return HTMLResponse(PAGE.replace("__TOKEN__", token), headers={
            "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                                       "img-src data:; connect-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})

    async def body(req: Request) -> dict:
        try:
            data = await req.json()
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    async def overview(req):
        return await run(req, "overview")

    async def alert(req):
        return await run(req, "list_alerts", alert_id=int(req.path_params["id"]))

    async def ssh(req):
        return await run(req, "ssh_activity", minutes=int(req.query_params.get("minutes", 15)))

    async def audit(req):
        return await run(req, "audit", limit=int(req.query_params.get("limit", 100)))

    async def report(req):
        inc = req.query_params.get("incident_id") or None
        return await run(req, "report", incident_id=int(inc) if inc else None,
                         hours=int(req.query_params.get("hours", 24)))

    async def act(req):
        verb, action_id = req.path_params["verb"], int(req.path_params["id"])
        b = await body(req)
        if verb == "reject":
            return await run(req, "reject", id=action_id, reason=str(b.get("reason") or "rejected on dashboard"))
        if verb == "rollback":
            return await run(req, "rollback", id=action_id, reason=str(b.get("reason") or "rolled back on dashboard"))
        if verb == "approve":   # the human approval channel: outside the agent's AI, through the admin API
            return await run(req, "approve", id=action_id)
        return JSONResponse({"error": "unknown verb"}, status_code=404)

    async def actions(req):
        return await run(req, "list_actions", status=str(req.query_params.get("status") or ""),
                         limit=max(1, min(int(req.query_params.get("limit", 200)), 500)))

    # --- status of the moving parts (header) ------------------------------------------------
    async def health(req):
        bad = guard(req)
        if bad:
            return bad
        s = chat_mod.settings()
        out = {"mcp": False, "llm": False, "llm_model": None, "agent": False,
               "target": str(getattr(getattr(client, "config", None), "admin_addr", "")).split("//")[-1].rsplit(":", 1)[0]}
        async with httpx.AsyncClient(timeout=2.5) as http:
            try:
                await http.get(s["mcp_url"])
                out["mcp"] = True
            except httpx.HTTPError:
                pass
            try:
                r = await http.get(f"{s['llm_url'].rstrip('/')}/v1/models")
                out["llm"] = r.status_code == 200
                models = (r.json().get("data") or []) if out["llm"] else []
                out["llm_model"] = Path(models[0].get("id", "")).stem if models else None
            except (httpx.HTTPError, ValueError):
                pass
        try:
            await client.call("ping")
            out["agent"] = True
        except ProtocolError:
            pass
        return JSONResponse(out)

    # --- threat intel (read-only SQLite cache on this PC) -------------------------------------
    async def local(req, fn, *args):
        bad = guard(req)
        if bad:
            return bad
        try:
            return JSONResponse(await asyncio.to_thread(fn, *args))
        except (OSError, sqlite3.Error) as e:
            return JSONResponse({"error": str(e)}, status_code=503)

    async def intel_feeds(req):
        return await local(req, intel.feeds)

    async def intel_search(req):
        q = (req.query_params.get("q") or "").strip()
        if not q:
            return JSONResponse({"error": "enter an IP, domain, hash, URL or CVE"}, status_code=400)
        return await local(req, intel.search, q)

    async def intel_recent(req):
        return await local(req, intel.recent, int(req.query_params.get("hours", 24)))

    async def intel_kev(req):
        return await local(req, intel.kev)

    async def hibp(req):
        bad = guard(req)
        if bad:
            return bad
        try:
            return PlainTextResponse(await intel.hibp_range(req.path_params["prefix"]))
        except ValueError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        except httpx.HTTPError as e:
            return JSONResponse({"error": f"HIBP unreachable: {e}"}, status_code=503)

    # --- SSH failures over time: cumulative windows from the agent, differenced into hours ----
    ssh_cache: dict = {"at": 0.0, "data": None}

    async def ssh_series(req):
        bad = guard(req)
        if bad:
            return bad
        if ssh_cache["data"] and time.monotonic() - ssh_cache["at"] < 60:
            return JSONResponse(ssh_cache["data"])
        windows = [60 * h for h in range(1, 13)] + [1440]
        try:
            results = await asyncio.gather(*(client.call("ssh_activity", minutes=m) for m in windows))
        except ProtocolError as e:
            return JSONResponse({"error": str(e)}, status_code=502)
        totals = [sum(d.get("failures", 0) for d in (r.get("details") or [])) for r in results]
        hourly = [totals[0]] + [max(0, totals[i] - totals[i - 1]) for i in range(1, 12)]
        day = results[-1]
        data = {"hours_ago": list(range(12)), "failures": hourly,            # index 0 = the last hour
                "failures_24h": totals[-1],
                "sources_24h": sum(1 for d in (day.get("details") or []) if d.get("failures")),
                "brute_force_ips": day.get("brute_force_ips") or []}
        ssh_cache.update(at=time.monotonic(), data=data)
        return JSONResponse(data)

    # --- host detection through the MCP server (read-only tools on the agent channel) ---------
    async def mcp_tool(req, name: str, args: dict):
        bad = guard(req)
        if bad:
            return bad
        try:
            async with mcp_factory() as mcp:
                result = await mcp.call_tool(name, args)
            return JSONResponse(json.loads(result.content[0].text if result.content else "{}"))
        except Exception as e:
            return JSONResponse({"error": f"MCP server unreachable or tool failed: {str(e)[:200]}"}, status_code=503)

    async def host_connections(req):
        return await mcp_tool(req, "scan_network_connections", {})

    async def host_scan(req):
        return await mcp_tool(req, "scan_host", {"minutes": 60})

    async def ai_chat(req):
        bad = guard(req)
        if bad:
            return bad
        b = await body(req)
        s = chat_mod.settings()
        try:
            async with mcp_factory() as mcp:
                out = await chat_mod.chat(b.get("messages"), mcp=mcp, llm_url=s["llm_url"], ctx=s["ctx"],
                                          transport=chat_transport)
            return JSONResponse(out)
        except chat_mod.ChatError as e:
            return JSONResponse({"error": str(e)}, status_code=503)
        except Exception as e:   # MCP server down or unreachable
            logger.warning("chat failed: %s", e)
            return JSONResponse({"error": f"MCP server unreachable at {s['mcp_url']} (start-console.ps1 starts it): "
                                          f"{str(e)[:160]}"}, status_code=503)

    async def block(req):
        """Manual blocklist entry: an IPv4 address (firewall) or a domain (DNS sinkhole), through the MCP
        server so the agent validates it (allowlist, format) exactly like any other request."""
        bad = guard(req)
        if bad:
            return bad
        b = await body(req)
        target = str(b.get("target") or "").strip()
        reason = "[analyst via dashboard] " + (str(b.get("reason") or "").strip()[:300] or "manual blocklist entry")
        if not target or len(target) > 253 or any(c.isspace() for c in target):
            return JSONResponse({"error": "enter one IPv4 address or one domain"}, status_code=400)
        if _ip(target):
            try:
                hours = max(0.1, min(float(b.get("hours") or 24), 24 * 30))
            except (TypeError, ValueError):
                hours = 24.0
            tool, args = "block_ip", {"ip": target, "reason": reason, "ttl_hours": hours}
        else:
            tool, args = "sinkhole_domain", {"domain": target.lower().rstrip("."), "reason": reason}
        try:
            async with mcp_factory() as mcp:
                result = await mcp.call_tool(tool, args)
            text = result.content[0].text if result.content else "{}"
            data = json.loads(text)
        except Exception as e:
            return JSONResponse({"error": f"could not reach the MCP server: {str(e)[:200]}"}, status_code=503)
        if isinstance(data, dict) and data.get("error"):
            return JSONResponse({"error": data["error"]}, status_code=400)
        return JSONResponse(data)

    return Starlette(routes=[
        Route("/", page),
        Route("/api/overview", overview),
        Route("/api/alerts/{id:int}", alert),
        Route("/api/ssh", ssh),
        Route("/api/audit", audit),
        Route("/api/report", report),
        Route("/api/actions/{id:int}/{verb}", act, methods=["POST"]),
        Route("/api/chat", ai_chat, methods=["POST"]),
        Route("/api/block", block, methods=["POST"]),
        Route("/api/actions", actions),
        Route("/api/health", health),
        Route("/api/intel/feeds", intel_feeds),
        Route("/api/intel/search", intel_search),
        Route("/api/intel/recent", intel_recent),
        Route("/api/intel/kev", intel_kev),
        Route("/api/hibp/{prefix}", hibp),
        Route("/api/ssh_series", ssh_series),
        Route("/api/host/connections", host_connections),
        Route("/api/host/scan", host_scan, methods=["POST"]),
    ])


def main() -> None:
    p = argparse.ArgumentParser(description="mcp-threatintel analyst dashboard (local only)")
    p.add_argument("--port", type=int, default=3720)
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s  %(name)s  %(message)s")
    config = ResponderConfig.from_env()
    import uvicorn

    app = create_app(AdminClient(config, f"dashboard:{getpass.getuser()}"))
    print(f"Dashboard: http://127.0.0.1:{args.port}   (agent admin channel: {config.admin_addr})")
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
