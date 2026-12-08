"""
SVG diagrams for the practitioner's guide.

Each function returns an SVG string. Build_guide.py replaces {{diagram:name}} in the
Markdown with <figure>SVG + caption</figure>. Keep text short: every label must fit its box
at the font sizes below (checked visually by rendering the PDF to PNG).
"""
from html import escape

NAVY, BLUE, TEAL, ORANGE, RED, GREY, LIGHT = "#1F3A5F", "#2E6DB4", "#1A8C7A", "#D9822B", "#C0392B", "#5B6573", "#EEF2F7"
FILL = {"navy": "#E4EBF4", "blue": "#E3EEFA", "teal": "#E0F3EF", "orange": "#FCEFE1", "red": "#FBE6E4", "grey": "#F1F3F5"}
STROKE = {"navy": NAVY, "blue": BLUE, "teal": TEAL, "orange": ORANGE, "red": RED, "grey": GREY}
FONT = "font-family:Inter,'Segoe UI',Arial,sans-serif"


def svg(w, h, body):
    marker = (f'<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
              f'<path d="M0,0 L10,5 L0,10 z" fill="{GREY}"/></marker>'
              f'<marker id="ahr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
              f'<path d="M0,0 L10,5 L0,10 z" fill="{RED}"/></marker></defs>')
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" style="{FONT}" role="img">{marker}{body}</svg>'


def box(x, y, w, h, title, lines=(), color="blue", title_size=12.5, line_size=10.5, rx=6, bold=True):
    """Rounded box, title centred near the top, optional smaller lines below."""
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{FILL[color]}" stroke="{STROKE[color]}" stroke-width="1.4"/>']
    total = 1 + len(lines)
    block = title_size + 3 + len(lines) * (line_size + 3)
    ty = y + (h - block) / 2 + title_size
    weight = "600" if bold else "400"
    out.append(f'<text x="{x + w / 2}" y="{ty:.1f}" text-anchor="middle" font-size="{title_size}" font-weight="{weight}" fill="{STROKE[color]}">{escape(title)}</text>')
    ly = ty + 4
    for ln in lines:
        ly += line_size + 3
        out.append(f'<text x="{x + w / 2}" y="{ly:.1f}" text-anchor="middle" font-size="{line_size}" fill="#333">{escape(ln)}</text>')
    return "".join(out)


def region(x, y, w, h, label, color="grey"):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="none" stroke="{STROKE[color]}" stroke-width="1.3" stroke-dasharray="6 4"/>'
            f'<text x="{x + 12}" y="{y + 18}" font-size="12" font-weight="700" fill="{STROKE[color]}">{escape(label)}</text>')


def arrow(x1, y1, x2, y2, label=None, color=GREY, dashed=False, lx=None, ly=None, size=10, both=False, anchor="middle"):
    m = "ahr" if color == RED else "ah"
    dash = ' stroke-dasharray="5 4"' if dashed else ""
    start = f' marker-start="url(#{m})"' if both else ""
    out = f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="1.5"{dash} marker-end="url(#{m})"{start}/>'
    if label:
        lx = (x1 + x2) / 2 if lx is None else lx
        ly = (y1 + y2) / 2 - 5 if ly is None else ly
        out += f'<text x="{lx}" y="{ly}" text-anchor="{anchor}" font-size="{size}" fill="{color}">{escape(label)}</text>'
    return out


def text(x, y, s, size=11, color="#333", anchor="middle", weight="400"):
    return f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" font-weight="{weight}" fill="{color}">{escape(s)}</text>'


# --------------------------------------------------------------------------------------------
def poly(points, color=GREY, dashed=False):
    """Orthogonal connector through the given points, arrowhead at the last point."""
    m = "ahr" if color == RED else "ah"
    dash = ' stroke-dasharray="5 4"' if dashed else ""
    pts = " ".join(f"{x},{y}" for x, y in points)
    return f'<polyline points="{pts}" fill="none" stroke="{color}" stroke-width="1.5"{dash} marker-end="url(#{m})"/>'


def landscape():
    b = []
    b.append(region(40, 10, 640, 250, "Microsoft cloud", "blue"))
    b.append(box(60, 40, 190, 80, "Microsoft Entra ID", ["users, groups, apps, roles", "sign-in + audit + risk"], "navy"))
    b.append(box(265, 40, 190, 80, "Azure (ARM)", ["subscriptions, VMs, AKS,", "storage, Key Vault"], "blue"))
    b.append(box(470, 40, 190, 80, "Microsoft 365", ["Exchange Online, SharePoint,", "OneDrive, Teams"], "teal"))
    b.append(box(60, 160, 190, 80, "Defender XDR", ["MDE, MDI, MDO, MDA", "advanced hunting (30 d)"], "orange"))
    b.append(box(265, 160, 190, 80, "Log Analytics workspace", ["+ Microsoft Sentinel", "+ Sentinel data lake"], "navy"))
    b.append(box(470, 160, 190, 80, "Defender for Cloud", ["CSPM + workload plans", "(Servers, Storage, KV...)"], "orange"))
    # cloud-internal log flows
    b.append(arrow(200, 120, 300, 160))
    b.append(arrow(360, 120, 360, 160))
    b.append(arrow(520, 120, 420, 160))
    b.append(arrow(250, 200, 265, 200, both=True))
    b.append(arrow(470, 200, 455, 200))
    b.append(region(40, 300, 640, 140, "On-premises", "grey"))
    b.append(box(55, 330, 115, 95, "Active Directory", ["DCs, Kerberos,", "NTLM, LDAP"], "navy", title_size=11))
    b.append(box(180, 330, 115, 95, "AD FS + WAP", ["token-signing key", "(Tier 0)"], "red", title_size=11))
    b.append(box(305, 330, 115, 95, "Entra Connect", ["sync + PHS", "(Tier 0)"], "red", title_size=11))
    b.append(box(430, 330, 115, 95, "Exchange Server", ["hybrid, OWA/ECP", "internet-facing"], "teal", title_size=11))
    b.append(box(555, 330, 110, 95, "Servers &", ["workstations", "MDE / AMA"], "grey", title_size=11))
    # cross-boundary flows routed through the gap and the outer lanes, never through boxes
    b.append(poly([(237, 330), (237, 284), (20, 284), (20, 70), (60, 70)], RED))                 # AD FS tokens -> Entra
    b.append(poly([(362, 330), (362, 276), (28, 276), (28, 95), (60, 95)], BLUE))                # Entra Connect -> Entra
    b.append(poly([(487, 330), (487, 284), (700, 284), (700, 80), (660, 80)], TEAL))             # Exchange <-> M365
    b.append(poly([(610, 330), (610, 270), (390, 270), (390, 240)], ORANGE, dashed=True))       # telemetry -> workspace
    # legend
    lg = [(RED, False, "federated tokens (AD FS → Entra)"), (BLUE, False, "sync: users + password hashes"),
          (TEAL, False, "hybrid mail flow"), (ORANGE, True, "telemetry (MDE, MDI, AMA)")]
    for (c, d, t), x in zip(lg, (20, 238, 430, 556)):
        dash = ' stroke-dasharray="5 4"' if d else ""
        b.append(f'<line x1="{x}" y1="462" x2="{x + 26}" y2="462" stroke="{c}" stroke-width="2"{dash}/>')
        b.append(text(x + 32, 466, t, 10, "#333", anchor="start"))
    return svg(720, 475, "".join(b))


def tier0():
    b = []
    b.append(text(360, 20, "Anything that can control Tier 0 is Tier 0", 12, ORANGE, weight="700"))
    b.append('<ellipse cx="360" cy="214" rx="300" ry="188" fill="#FBF3EC" stroke="#D9822B" stroke-width="1.3"/>')
    b.append('<circle cx="360" cy="190" r="128" fill="#FBE6E4" stroke="#C0392B" stroke-width="1.5"/>')
    b.append(text(360, 112, "Control plane (Tier 0)", 13, RED, weight="700"))
    for i, s_ in enumerate(["Domain controllers", "AD FS farm + DKM key", "Entra Connect servers", "AD CS (auth CAs)",
                            "Global Admin, Privileged Role", "Admin, Hybrid Identity Admin"]):
        b.append(text(360, 140 + i * 19, s_, 11, "#222"))
    for i, s_ in enumerate(["hypervisors / Azure subscription hosting DCs", "backup systems with DC images",
                            "PAWs and admin jump hosts", "Arc / Intune admins over these servers"]):
        b.append(text(360, 336 + i * 15, s_, 10.5, "#5a3a10"))
    b.append(box(565, 40, 145, 60, "Management plane", ["servers, apps, Azure RBAC"], "blue", title_size=11.5, line_size=10))
    b.append(box(10, 40, 145, 60, "Data / user plane", ["workstations, users, data"], "grey", title_size=11.5, line_size=10))
    return svg(720, 405, "".join(b))


def authflows():
    b = []
    cols = [(15, "Password hash sync", "teal"), (255, "Pass-through auth", "blue"), (495, "Federation (AD FS)", "red")]
    for x, title, c in cols:
        b.append(region(x, 10, 225, 250, title, c))
    # PHS
    b.append(box(35, 45, 185, 45, "User → Entra ID", ["password checked in cloud"], "navy", title_size=11.5))
    b.append(box(35, 175, 185, 55, "Entra Connect", ["syncs hash of AD hash"], "teal", title_size=11.5))
    b.append(arrow(127, 175, 127, 92, "hash (one-way)", color=TEAL, lx=133, ly=140, anchor="start"))
    # PTA
    b.append(box(275, 45, 185, 45, "User → Entra ID", ["queues the validation"], "navy", title_size=11.5))
    b.append(box(275, 175, 185, 55, "PTA agent → AD", ["validates password on-prem"], "blue", title_size=11.5))
    b.append(arrow(367, 92, 367, 175, "encrypted request", color=BLUE, lx=373, ly=140, anchor="start"))
    # Fed
    b.append(box(515, 45, 185, 45, "User → Entra ID", ["redirected to AD FS"], "navy", title_size=11.5))
    b.append(box(515, 175, 185, 55, "AD FS (+ WAP)", ["authenticates, signs token"], "red", title_size=11.5))
    b.append(arrow(580, 92, 580, 175, color=RED))
    b.append(arrow(640, 175, 640, 92, "signed SAML", color=RED, lx=646, ly=140, anchor="start"))
    b.append(text(127, 278, "Risk: Entra Connect = DCSync rights", 10.5, TEAL))
    b.append(text(367, 278, "Risk: tampered agent accepts any pwd", 10.5, BLUE))
    b.append(text(607, 278, "Risk: stolen key = forge any user", 10.5, RED))
    return svg(730, 290, "".join(b))


def goldensaml():
    b = []
    b.append(box(20, 30, 160, 70, "1. Admin on AD FS", ["or read DKM key", "+ config DB"], "red"))
    b.append(box(210, 30, 160, 70, "2. Decrypt", ["token-signing", "private key"], "red"))
    b.append(box(400, 30, 160, 70, "3. Forge SAML", ["any user, any claims", "incl. 'MFA done'"], "red"))
    b.append(box(590, 30, 120, 70, "4. Entra ID", ["accepts token"], "navy"))
    b.append(arrow(180, 65, 210, 65, color=RED))
    b.append(arrow(370, 65, 400, 65, color=RED))
    b.append(arrow(560, 65, 590, 65, color=RED))
    b.append(text(360, 135, "What you can see", 12.5, NAVY, weight="700"))
    b.append(box(20, 150, 220, 80, "MDI on AD FS / DCs", ["'Suspected AD FS DKM key read'", "'Possible Golden SAML attack'"], "orange", line_size=10))
    b.append(box(250, 150, 220, 80, "Absence pattern", ["Entra federated sign-in with", "no AD FS 1200/1202 event"], "orange", line_size=10))
    b.append(box(480, 150, 230, 80, "Config drift", ["extra signing cert; Entra cert ≠", "AD FS cert; new DKM readers"], "orange", line_size=10))
    return svg(730, 245, "".join(b))


def hierarchy():
    b = []
    b.append(box(260, 10, 200, 44, "Entra tenant", ["identity boundary"], "navy", title_size=12))
    b.append(box(260, 80, 200, 44, "Root management group", [], "blue", title_size=12))
    b.append(box(110, 150, 180, 44, "MG: Production", [], "blue", title_size=11.5))
    b.append(box(430, 150, 180, 44, "MG: Sandbox / Lab", [], "blue", title_size=11.5))
    b.append(box(40, 220, 150, 50, "Subscription", ["Activity log (90 d)"], "teal", title_size=11.5))
    b.append(box(210, 220, 150, 50, "Subscription", ["Activity log (90 d)"], "teal", title_size=11.5))
    b.append(box(445, 220, 150, 50, "Subscription", ["lab"], "teal", title_size=11.5))
    b.append(box(40, 295, 150, 44, "Resource group", [], "grey", title_size=11))
    b.append(box(40, 360, 150, 50, "Resources", ["resource logs = opt-in"], "orange", title_size=11))
    for (x1, y1, x2, y2) in [(360, 54, 360, 80), (330, 124, 200, 150), (390, 124, 520, 150), (180, 194, 115, 220), (220, 194, 285, 220),
                             (520, 194, 520, 220), (115, 270, 115, 295), (115, 339, 115, 360)]:
        b.append(arrow(x1, y1, x2, y2))
    b.append(text(420, 320, "Azure RBAC and Azure Policy inherit downward.", 11, NAVY, anchor="start"))
    b.append(text(420, 338, "Every write goes through ARM and the Activity log.", 11, NAVY, anchor="start"))
    b.append(text(420, 356, "Data-plane reads need a diagnostic setting.", 11, RED, anchor="start"))
    return svg(720, 420, "".join(b))


def stack():
    b = []
    srcs = [("Endpoints", "MDE sensor", "orange"), ("AD / AD FS", "MDI sensor", "orange"), ("Email / Teams", "MDO", "orange"),
            ("SaaS / M365", "MDA", "orange"), ("Entra ID", "ID Protection", "navy"), ("Azure", "Defender for Cloud", "blue")]
    for i, (t, s, c) in enumerate(srcs):
        b.append(box(10 + i * 118, 10, 110, 50, t, [s], c, title_size=11, line_size=9.5))
    b.append(box(10, 100, 460, 60, "Microsoft Defender XDR", ["incidents · advanced hunting (Timestamp, 30 days) · attack disruption"], "orange", line_size=10))
    b.append(box(490, 100, 220, 60, "Purview Audit", ["M365 unified audit log, 180 d+"], "teal", line_size=10))
    b.append(box(10, 200, 700, 70, "Microsoft Sentinel on a Log Analytics workspace", ["connectors · analytics rules · hunting · UEBA · watchlists · playbooks · data lake (TimeGenerated, your retention)"], "navy", line_size=10))
    b.append(box(10, 300, 700, 44, "Microsoft Defender portal  (security.microsoft.com)  -  one UI for XDR + Sentinel; Azure portal for Sentinel ends March 31, 2027", [], "grey", title_size=10.5, bold=False))
    for i in range(4):
        b.append(arrow(65 + i * 118, 60, 65 + i * 118 + (240 - (65 + i * 118)) * 0.15, 100))
    # Entra ID logs and Azure logs go straight to the workspace through lanes beside the boxes.
    b.append(poly([(537, 60), (537, 80), (480, 80), (480, 200)]))
    b.append(poly([(655, 60), (655, 80), (720, 80), (720, 200)]))
    b.append(arrow(240, 160, 240, 200, "alerts + optional raw tables", lx=250, ly=185, anchor="start"))
    b.append(text(488, 190, "diag. settings", 9.5, GREY, anchor="start"))
    b.append(arrow(600, 160, 600, 200, "OfficeActivity (subset)", lx=610, ly=185, anchor="start"))
    return svg(735, 352, "".join(b))


def pipeline():
    b = []
    b.append(box(10, 15, 200, 70, "Diagnostic settings", ["Entra ID (tenant)", "Activity log, resource logs"], "blue"))
    b.append(box(10, 110, 200, 70, "Azure Monitor Agent", ["+ data collection rules", "VMs, Arc servers"], "teal"))
    b.append(box(10, 205, 200, 70, "Connectors", ["M365, Defender XDR,", "Defender for Cloud, SaaS"], "orange"))
    b.append(box(290, 90, 170, 110, "Log Analytics", ["workspace", "(Sentinel enabled)"], "navy", title_size=13))
    for y in (50, 145, 240):
        b.append(arrow(210, y, 290, 145))
    b.append(box(540, 15, 170, 60, "Analytics tier", ["interactive KQL, rules"], "navy", title_size=11.5))
    b.append(box(540, 115, 170, 60, "Data lake tier", ["cheap, long retention"], "blue", title_size=11.5))
    b.append(box(540, 215, 170, 60, "Hunting / API", ["Invoke-AzOperational-", "InsightsQuery, Graph"], "grey", title_size=11.5, line_size=10))
    b.append(arrow(460, 120, 540, 45))
    b.append(arrow(460, 145, 540, 145))
    b.append(arrow(460, 170, 540, 245))
    b.append(text(360, 300, "No setting = no data. Nothing is backfilled.", 12, RED, weight="600"))
    return svg(720, 310, "".join(b))


def permissions():
    b = []
    b.append(box(10, 10, 225, 120, "Azure RBAC", ["scope: MG / sub / RG / resource", "Sentinel Reader/Responder/Contrib.", "Log Analytics Reader, Reader", "VM Contributor (Run Command)"], "blue", line_size=10))
    b.append(box(248, 10, 225, 120, "Microsoft Entra roles", ["scope: tenant / admin unit", "Security Reader / Operator", "Reports Reader, Global Reader", "+ Graph scopes for API use"], "navy", line_size=10))
    b.append(box(486, 10, 225, 120, "Defender unified RBAC", ["scope: data source + device group", "Security data basics (read)", "Alerts / Response (manage)", "Live response basic / advanced"], "orange", line_size=10))
    b.append(box(10, 165, 225, 60, "Log Analytics workspace", ["Sentinel tables, AzureActivity"], "grey", title_size=11.5, line_size=10))
    b.append(box(248, 165, 225, 60, "Entra logs via Graph", ["sign-ins, audit, risk"], "grey", title_size=11.5, line_size=10))
    b.append(box(486, 165, 225, 60, "Advanced hunting", ["device actions, live response"], "grey", title_size=11.5, line_size=10))
    for x in (122, 360, 598):
        b.append(arrow(x, 130, x, 165))
    b.append(text(360, 252, "Missing one system shows up as empty results, not as an error.", 11.5, RED, weight="600"))
    return svg(720, 262, "".join(b))


def loop():
    b = []
    steps = [("1. Hypothesis", "navy"), ("2. Data check", "blue"), ("3. Query", "teal"), ("4. Analyse", "teal"), ("5. Pivot", "blue"), ("6. Conclude", "orange")]
    import math
    cx, cy, r = 360, 160, 120
    pts = []
    for i, (s, c) in enumerate(steps):
        a = -math.pi / 2 + i * 2 * math.pi / len(steps)
        x, y = cx + r * 1.55 * math.cos(a), cy + r * math.sin(a)
        pts.append((x, y))
        b.append(box(x - 70, y - 20, 140, 40, s, [], c, title_size=12))
    for i in range(len(pts)):
        (x1, y1), (x2, y2) = pts[i], pts[(i + 1) % len(pts)]
        dx, dy = x2 - x1, y2 - y1
        L = math.hypot(dx, dy)
        sx, sy = x1 + dx / L * 75, y1 + dy / L * 26
        ex, ey = x2 - dx / L * 75, y2 - dy / L * 26
        b.append(arrow(round(sx), round(sy), round(ex), round(ey)))
    b.append(text(cx, cy - 4, "Every finding: benign,", 11, GREY))
    b.append(text(cx, cy + 12, "incident, or new detection", 11, GREY))
    return svg(720, 320, "".join(b))


def lab():
    b = []
    b.append(region(10, 10, 700, 330, "rg-huntlab  ·  VNet 10.50.0.0/16  ·  no public IPs on VMs", "blue"))
    b.append(region(30, 40, 420, 140, "snet-servers 10.50.1.0/24 (NSG: RDP from Bastion only)", "grey"))
    b.append(box(45, 75, 125, 90, "dc01", ["10.50.1.4", "AD DS + DNS"], "navy", title_size=12))
    b.append(box(185, 75, 125, 90, "adfs01", ["10.50.1.5", "AD FS, gMSA"], "red", title_size=12))
    b.append(box(325, 75, 115, 90, "srv01", ["10.50.1.6", "member / Connect"], "grey", title_size=12))
    b.append(region(470, 40, 225, 140, "snet-clients 10.50.2.0/24", "grey"))
    b.append(box(510, 75, 145, 90, "ws01", ["10.50.2.4", "Windows 11 Ent."], "teal", title_size=12))
    b.append(box(30, 205, 200, 60, "Azure Bastion", ["AzureBastionSubnet /26"], "blue", title_size=12))
    b.append(box(260, 205, 200, 60, "Key Vault (RBAC)", ["lab-admin-password"], "orange", title_size=12))
    b.append(box(490, 205, 205, 60, "Log Analytics + Sentinel", ["DCR: SecurityEvent, Event"], "navy", title_size=11.5))
    b.append(arrow(130, 205, 130, 167, "RDP/SSH via browser", lx=140, ly=190, anchor="start"))
    b.append(arrow(590, 167, 590, 205, "AMA", lx=598, ly=190, anchor="start"))
    b.append(text(360, 295, "Every VM: Trusted launch · system-assigned identity · AMA + DCR · managed boot diagnostics", 10.5, NAVY))
    b.append(text(360, 313, "auto-shutdown · tags Owner / Purpose=threat-hunting-lab / ExpiresOn · audit policy via Run Command", 10.5, NAVY))
    return svg(720, 350, "".join(b))


DIAGRAMS = {
    "landscape": (landscape, "Figure 1. The four layers of a hybrid Microsoft estate and how logs flow to the hunting platforms."),
    "tier0": (tier0, "Figure 2. Control plane (Tier 0) in a hybrid estate. AD FS and Entra Connect sit next to the domain controllers."),
    "authflows": (authflows, "Figure 3. The three hybrid sign-in methods and the attacker opportunity in each."),
    "goldensaml": (goldensaml, "Figure 4. Golden SAML: how the attack works and the three places it shows up."),
    "hierarchy": (hierarchy, "Figure 5. Azure resource hierarchy. Control flows down; logging is automatic only for the management plane."),
    "stack": (stack, "Figure 6. How the Microsoft security products feed each other."),
    "pipeline": (pipeline, "Figure 7. The three ways data reaches the Sentinel workspace."),
    "permissions": (permissions, "Figure 8. The three permission systems a hunter needs."),
    "loop": (loop, "Figure 9. The hunting loop."),
    "lab": (lab, "Figure 10. The lab built by New-HuntLabEnvironment.ps1."),
}
