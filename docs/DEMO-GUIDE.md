# mcp-threatintel — self-serve demo & test guide

A complete walkthrough you can run **by yourself** to test the app and record a demo that
**shows everything**: the nine dashboard tabs, threat-intel look-ups, live detection, the AI
investigation (chat bubble), human approval, blocking, rollback, the audit trail and the report.

- **Victim (protected server):** Ubuntu VM `192.168.15.129` — runs the agent only.
- **Attacker:** Kali VM `192.168.15.132` (user `kali`, password `kali`) — you type the attack commands.
- **Analyst PC (this machine):** dashboard `http://127.0.0.1:3720`, MCP server `:3707`, local model (Qwen in LM Studio) `http://127.0.0.1:8081`.

The dashboard is the dark **SOC Console** with nine tabs across the top and an AI **chat bubble**
at the bottom-right. Header shows the live status: a **DRY-RUN / LIVE** badge, three green dots
(MCP · host agent · model), `Feeds synced …`, and `Target: 192.168.15.129`.

---

## 0. The nine tabs (what each one shows)

| Tab | What you show |
|---|---|
| **Overview** | KPI cards (IOCs in cache, host matches 24 h, pending approvals, actions applied), the **SSH-failed-logins chart**, pending approvals, the **Alerts** list (each alert shows the **attack source**), port scans, top malicious sources. |
| **Threat Intel** | **Feed health**, **IOC look-up** (IP / domain / hash / CVE), **recent threats**, **latest CISA KEV**, **password-breach check** (HIBP, k-anonymity). |
| **Host Detection** | **Run global scan** of the server, connections matching an IOC, SSH / auth log, DNS. |
| **Approvals** | The **approvals queue**: each pending action as a card with its target, reason, the validation result and the **exact nftables rule**, and **Approve / Reject** buttons. |
| **Actions** | **All actions** (proposed vs executed), the **Blocklist / firewall blocks** with **Rollback / Unblock**, DNS sinkholes, quarantined files, locked accounts, and a manual **Block** box (IPv4 or domain + reason). |
| **Audit log** | The append-only trail, a search box, and **Export CSV / Export JSON**. |
| **Agent activity** | The AI's **investigations** and the **chat transcript**. |
| **Reports** | **Incident report**: a timeline + IOCs + every action + the AI analysis. **Generate**, **Download .md**, **Print** (→ save as PDF). |
| **Settings** | Response mode, **governance** (allow-list, protected accounts/processes), detection components, feed health. |
| **Chat bubble** (bottom-right) | Ask the local model to investigate: *"Investigate alert N"*, *"Look up 192.168.15.132"*. It uses the MCP tools and can only **recommend** — it never approves its own action. |

---

## 1. Pick the story you record

- **Demo A — autonomous (hands-off).** Rules + AI **auto-run reversible** responses (block the
  attacker) the moment they are confident. You show: *detect → automatic reversible block → cut off →
  rollback → report.* No approval click. **Default mode.**
- **Demo B — analyst in control (approval).** Auto-execution off, so every block **waits** in the
  **Approvals** tab until **you click Approve**. You show the human-in-the-loop gate, plus the rule that
  **irreversible actions (`kill_process`) always wait for a human**. The stronger story.

Set the mode on the **VM** (SSH in, sudo):
```bash
ssh ahmed@192.168.15.129
```
Demo A:
```bash
sudo sed -i 's/^RULES_EXECUTE=.*/RULES_EXECUTE=true/'  /etc/threatintel/responder.env
sudo systemctl restart threatintel-responder
```
Demo B:
```bash
sudo sed -i 's/^RULES_EXECUTE=.*/RULES_EXECUTE=false/' /etc/threatintel/responder.env
sudo systemctl restart threatintel-responder
```
Keep **LIVE** mode (`RESPONDER_DRY_RUN=false` in the same file) so the block really cuts Kali off.
Check: `systemctl is-active threatintel-responder` → `active`.

---

## 2. Start everything (on the analyst PC)

1. **The local model** (Qwen) runs in LM Studio on port **8081**; the `-LMStudio` option below starts it.
   The chat bubble and the AI responder need it.
2. **Start the console stack** (MCP server + feed poller + dashboard + AI responder):
   ```powershell
   cd C:\Users\ahmed\Downloads\mcp\mcp-threatintel
   powershell -ExecutionPolicy Bypass -File scripts\windows\start-console.ps1 -LMStudio
   ```
   For **Demo B**, add `-NoAI` so the AI never acts on its own and everything waits for you:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\windows\start-console.ps1 -LMStudio -NoAI
   ```
   The dashboard opens at <http://127.0.0.1:3720>. The chat bubble still works with `-NoAI` (it only
   stops the AI from *acting*, not from *answering*).

   > If the header shows **agent unreachable** / a red dot, the VM IP changed or the agent is down — see §7.

---

## 3. Pre-record checklist (clean slate)

- Open <http://127.0.0.1:3720>, **maximize** it. Header: **LIVE**, three green dots, `Feeds synced …`,
  `Target: 192.168.15.129`.
- **Approvals** tab → **Reject** any leftover pending actions so the queue starts empty.
- **Actions** tab → if Kali `192.168.15.132` is still blocked from a past test, click **Unblock**.
- Start your recorder (ShareX → *Capture → Screen recording*, region = the browser, MP4). Test the hotkey.

---

## 4. The recording — beat by beat

Start on the **Overview** tab. Narrate: *"This is the mcp-threatintel SOC console watching an Ubuntu
server. Detection runs on the server; every response is validated, reversible and audited."*

### Beat 1 — Brute force (on Kali)
```bash
ssh kali@192.168.15.132          # password: kali
seq 1 25 | sed 's/^/wrongpass/' > /tmp/wl.txt
hydra -l ahmed -P /tmp/wl.txt -t 4 -f ssh://192.168.15.129
```
On **Overview**: the **SSH-failed-logins chart spikes** (labelled with Kali's IP); an **SSH brute force**
alert appears in the Alerts list with **source `192.168.15.132`**; an **incident** opens.

### Beat 2 — Port scan (on Kali)
```bash
nmap -sT -p 1-300 --max-retries 1 192.168.15.129
```
On the dashboard: a **Port scan** alert is added. Open **Host Detection → Run global scan** — Kali is
flagged and the look-up shows it **matches a known IOC** ("Scenario D — attacker Kali VM"). A
**`block_ip 192.168.15.132`** is now proposed:
- **Demo A:** auto-executed → see it on **Actions / Blocklist**.
- **Demo B:** sits **pending** in the **Approvals** tab (the tab shows a count).

### Beat 2.5 (optional, recommended) — make an IRREVERSIBLE action show as *pending* in Mode A
The brute force + scan only propose `block_ip` (reversible), which auto-runs in Mode A. To show the
rule *"irreversible waits for a human"* even in autonomous mode, trigger a **process** detection: a
process on the victim connected to the attacker (a known IOC). The agent then also proposes a
`kill_process`. **In Mode A do this *after* the rollback (Beat 6)** -- once Kali is blocked the victim can't reach it, so the connection won't form. (In Mode B the block is still pending, so timing doesn't matter.)

On the **Kali VM** (start a listener):
```bash
nc -lvnp 4444
```
On the **Ubuntu VM** (open a connection to Kali and hold it ~3 min):
```bash
bash -c 'exec 3<>/dev/tcp/192.168.15.132/4444; sleep 180'
# if nc is installed on the victim you can instead run:  nc 192.168.15.132 4444
```
Within ~30 s the agent detects a process talking to the known-malicious IP `192.168.15.132` and
proposes **two actions on one alert**:
- `block_ip 192.168.15.132` — **reversible** → auto-executes in Mode A;
- `kill_process <that PID>` — **irreversible** → **stays pending in the Approvals tab**, labelled
  *waiting for a human*.

Open **Approvals**: the kill is pending. Approve it deliberately, or leave it — that's the guarantee:
the AI can contain by **blocking**, but it can never **kill a process** on its own. Stop with Ctrl-C on
both ends (or it ends after 180 s).

### Beat 3 — Ask the AI (chat bubble)
Open the **chat bubble** (bottom-right) and type `Investigate the port scan from 192.168.15.132`
(or `Investigate alert N`). Qwen reads the evidence, confirms the IOC match and the brute force, and
**recommends blocking** — verdict *true positive, high confidence*. *(It only recommends; you approve.)*
The exchange is also saved under **Agent activity**.

### Beat 4 — Approve the block
- **Demo A:** already executed — show the **Actions** tab: `block_ip 192.168.15.132` executed, with a
  **Rollback** button.
- **Demo B:** go to **Approvals**. The card shows the target, the reason, **validation passed** and the
  exact rule (`nft add element inet threatintel blocklist { 192.168.15.132 }`). Click **Approve** → it
  moves to **Actions / Blocklist** as *executed*.

### Beat 5 — Show the attacker is cut off (on Kali)
```bash
ping -c 3 192.168.15.129     # blocked = 0 received / 100% loss;  reachable = replies
ping -c 3 192.168.15.129
```
→ `BLOCKED`, 100% packet loss. Open the **Audit log** tab: `proposed (auto-detect) → approved by
analyst → executed by host-agent`, with timestamps. Click **Export CSV** / **Export JSON** to show it's exportable.

### Beat 6 — Rollback (one click)
**Actions** (or the Blocklist panel) → **Unblock / Rollback** on the `192.168.15.132` rule → confirm.
On Kali:
```bash
ping -c 3 192.168.15.129     # blocked = 0 received / 100% loss;  reachable = replies
```
→ `REACHABLE` again. The audit log records the rollback.

### Beat 7 — Report
**Reports** tab → **Generate** → the incident report fills in (timeline, IOCs, actions, AI analysis) →
**Print** (save as PDF) or **Download .md**. Stop recording.

*(~3–5 minutes.)*

---

## 5. Full feature checklist — show everything

- [ ] **Overview** — KPI cards, SSH-failure chart, Alerts with **attack source**, port scans, top sources.
- [ ] **Threat Intel** — look up an IP/domain/hash/CVE (e.g. `9.9.9.9`, `CVE-2024-3400`); feed health;
      recent threats; **CISA KEV**; **password-breach check** (try a throwaway string).
- [ ] **Host Detection** — **Run global scan**; show connections / SSH-auth / DNS findings.
- [ ] **Approvals** — a pending card with validation + exact rule; **Approve** and **Reject**.
- [ ] **Actions** — all actions, the **Blocklist** with Rollback/Unblock, and the **manual Block** box
      (block an IP or domain by hand, with a reason).
- [ ] **Audit log** — search; **Export CSV / JSON**.
- [ ] **Agent activity** — the AI's investigations and the chat transcript.
- [ ] **Reports** — Generate, Download .md, Print → PDF.
- [ ] **Settings** — response mode, governance (allow-list, protected sets), components, feeds.
- [ ] **Chat bubble** — investigate an alert; look up an IOC.
- [ ] **Incidents** — one incident groups the brute-force + scan; watch **open → handled**, and **reopen**
      if you re-run the attack.
- [ ] **Safety** — see §6.

---

## 6. Showing the safety guarantees (strong for a defense)

- **Irreversible is human-only.** A `kill_process` action is never auto-run — it stays in **Approvals**
  until a human approves it. Reversible blocks auto-run (Demo A) or wait for your click (Demo B); a kill
  always waits. (The decision chip and **Settings → Response mode** state this.)
- **Allow-list wins.** Use the manual **Block** box on a protected address (the gateway, a DNS server,
  the analyst PC) → it is **refused** at validation, visible in the action's result and the audit log.
- **Protected accounts & processes.** `root`/system users can't be locked; `sshd`/PID 1 can't be killed —
  such attempts are auto-rejected and recorded.

Approvals also work from a CLI outside the browser (admin channel), if you prefer:
`\.venv\Scripts\threatintel-approve.exe list | approve <id> | reject <id> | rollback <id> | report`.

---

## 7. Teardown & troubleshooting

**Put the VM back** (if you used Demo B):
```bash
ssh ahmed@192.168.15.129
sudo sed -i 's/^RULES_EXECUTE=.*/RULES_EXECUTE=true/' /etc/threatintel/responder.env
sudo systemctl restart threatintel-responder
```
Unblock Kali (Actions → Unblock, or the block expires on its own). Close the console windows to stop the
PC stack.

**Troubleshooting**
- *Header red dot / "agent unreachable"* — the VM IP may have changed (`ip a` on the VM); confirm
  `threatintel-responder` is `active`; the `console\` bundle (`agent.crt`, `agent.token`, `admin.token`,
  `console.env`) must match the current server.
- *KPIs empty / "feeds not synced"* — run the poller once: `start-console.ps1 -PollerOnly`, wait ~30 s.
- *Block doesn't cut Kali off* — the header shows **DRY-RUN**; set `RESPONDER_DRY_RUN=false` on the VM and restart the agent.
- *Chat bubble / AI analysis silent* — the model isn't running on `:8081` (start with `-LMStudio`). (This is separate from `-NoAI`, which only stops the AI from acting.)

---

## 8. The exact attack commands (copy/paste on Kali)

```bash
# 1. SSH brute force (25 wrong passwords)
seq 1 25 | sed 's/^/wrongpass/' > /tmp/wl.txt
hydra -l ahmed -P /tmp/wl.txt -t 4 -f ssh://192.168.15.129

# 2. Port scan (reconnaissance)
nmap -sT -p 1-300 --max-retries 1 192.168.15.129

# 3. Reach test (run before AND after the block, and after rollback)
ping -c 3 192.168.15.129     # blocked = 0 received / 100% loss;  reachable = replies
ping -c 3 192.168.15.129
```
