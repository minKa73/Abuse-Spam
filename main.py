import json
import os
import re
import smtplib
import ssl
import time
import imaplib
import ipaddress
import urllib.request
from collections import defaultdict
from datetime import datetime
from email import message_from_bytes, policy
from email.message import EmailMessage
from email.utils import parseaddr
from pathlib import Path
import threading

from kivy.app import App
from kivy.clock import Clock
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.checkbox import CheckBox
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.scrollview import ScrollView
from kivy.uix.textinput import TextInput

SKIP = {
    "gmail.com", "googlemail.com", "gmx.de", "gmx.net", "web.de",
    "t-online.de", "outlook.com", "hotmail.com", "live.de",
    "yahoo.com", "yahoo.de", "icloud.com", "aol.com",
}
IP_R = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F.:]+)\]|\b((?:\d{1,3}\.){3}\d{1,3})\b", re.I)
EM_R = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
LS_R = re.compile(r'^\(([^)]*)\)\s+(?:"[^"]*"|NIL)\s+(?:"((?:\\.|[^"\\])*)"|(\S+))$')

PROVS = (
    ("gmx", "GMX"),
    ("web.de", "WEB.DE"),
    ("gmail", "Gmail"),
    ("googlemail", "Gmail"),
    ("t-online", "T-Online"),
    ("outlook", "Outlook"),
    ("office365", "Outlook"),
)

DEFAULT_CFG = {
    "email": "",
    "spamcop": "",
    "imap_host": "",
    "imap_port": 993,
    "smtp_host": "",
    "smtp_port": 465,
    "password": "",
    "export_only": False,
    "send_hoster": True,
    "auto_delete": True,
    "delete_matching_leftovers": True,
    "block_domain": True,
    "require_ham_check": True,
    "max_hoster_out": 30,
    "max_sc_out": 10,
    "max_sc_mails": 40,
    "max_per_report": 20,
    "send_delay": 4,
    "frequent_min": 2,
}


def get_app_dir() -> Path:
    try:
        from android.storage import app_storage_path
        p = Path(app_storage_path())
        p.mkdir(parents=True, exist_ok=True)
        return p
    except Exception:
        p = Path(__file__).resolve().parent / "spam_shield_data"
        p.mkdir(parents=True, exist_ok=True)
        return p


DATA_DIR = get_app_dir()
CONFIG_FILE = DATA_DIR / "config.json"
BLOCKLIST_FILE = DATA_DIR / "spam_blocklist.json"
FILTER_EXPORT_FILE = DATA_DIR / "gmx_filter_export.txt"


def atomic_write(path: Path, text: str):
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        tmp.write_text(text, encoding="utf-8", newline="\n")
        tmp.replace(path)
    except OSError:
        tmp.unlink(missing_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def q_imap(folder: str) -> str:
    return '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'


def ok_domain(d: str) -> bool:
    return d not in SKIP and d != "unbekannt"


def prov_name(cfg: dict) -> str:
    host = (cfg.get("imap_host") or "").lower()
    return next((name for key, name in PROVS if key in host), "Mail")


def get_dom(addr: str) -> str:
    parts = addr.split("@")[-1].strip().rstrip(".").lower().split(".") if "@" in addr else []
    if not parts:
        return "unbekannt"
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else parts[0]


def get_ip(msg):
    for h in reversed(msg.get_all("Received") or []):
        for m in IP_R.finditer(str(h)):
            try:
                raw_ip = re.sub(r"^IPv6:", "", m.group(1) or m.group(2), flags=re.I)
                ip = ipaddress.ip_address(raw_ip)
                ip = getattr(ip, "ipv4_mapped", None) or ip
                if ip.is_global and not ip.is_multicast:
                    return str(ip)
            except ValueError:
                pass
    return None


def extract_abuse_emails(obj, is_abuse=False) -> set:
    out = set()
    if isinstance(obj, dict):
        roles = [str(r).lower() for r in obj.get("roles", [])]
        is_abuse = is_abuse or ("abuse" in roles)
        if is_abuse:
            vcard = obj.get("vcardArray") or [None, []]
            entries = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 else []
            for prop in entries:
                if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() == "email":
                    em = re.sub(r"^mailto:", "", str(prop[3]).strip(), flags=re.I).lower()
                    if EM_R.fullmatch(em):
                        out.add(em)
        for ent in obj.get("entities", []):
            out.update(extract_abuse_emails(ent, is_abuse))
    return out


def rdap_lookup(url: str, cache: dict) -> list:
    if url in cache:
        return cache[url]
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/rdap+json", "User-Agent": "SpamShield/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        emails = extract_abuse_emails(data)
        if not emails:
            emails = {e.lower() for e in EM_R.findall(json.dumps(data)) if "abuse" in e.lower()}
        cache[url] = sorted(emails)
    except Exception:
        cache[url] = []
    time.sleep(0.25)
    return cache[url]


def find_spam_folder(imap_conn):
    typ, rows = imap_conn.list()
    folders = []
    for row in (rows or [] if typ == "OK" else []):
        if not isinstance(row, bytes):
            continue
        m = LS_R.match(row.decode("utf-8", "replace").strip())
        if not m:
            continue
        flags = m.group(1).lower()
        name = re.sub(r'\\(["\\])', r'\1', m.group(2) if m.group(2) is not None else m.group(3))
        if "\\junk" in flags:
            return name
        folders.append(name)
    return next(
        (n for n in folders if any(k in n.lower() for k in ("spamverdacht", "spam", "junk")) and "kein" not in n.lower()),
        folders[0] if folders else None,
    )


def export_filter_file(bl: dict, freq_min: int, prov: str):
    last = bl.get("last") or {}
    fd = sorted(((k, v) for k, v in bl["dom_cnt"].items() if v >= freq_min), key=lambda x: -x[1])
    fa = sorted(((k, v) for k, v in bl["addr_cnt"].items() if v >= freq_min), key=lambda x: -x[1])
    lines = [
        f"{prov}-FILTER-EXPORT | Stand: {datetime.now():%d.%m.%Y %H:%M}",
        f"Gesamt: {len(bl['addresses'])} Adressen, {len(bl['domains'])} Domains",
        "",
        f"--- 1) ZULETZT NEU ({last.get('date', '-')}) ---",
        "[Domains]",
        *(last.get("domains") or ["(keine)"]),
        "",
        "[Adressen]",
        *(last.get("addresses") or ["(keine)"]),
        "",
        f"--- 2) HÄUFIG (ab {freq_min}x) ---",
        "[Domains]",
        *([f"{k} ({v}x)" for k, v in fd] or ["(keine)"]),
        "",
        "[Adressen]",
        *([f"{k} ({v}x)" for k, v in fa] or ["(keine)"]),
    ]
    atomic_write(FILTER_EXPORT_FILE, "\n".join(lines) + "\n")


def run_spam_routine(cfg: dict, log_cb, confirm_cb):
    em = (cfg.get("email") or "").strip()
    pw = cfg.get("password") or ""
    sc = (cfg.get("spamcop") or "").strip()
    imap_host = (cfg.get("imap_host") or "").strip()
    smtp_host = (cfg.get("smtp_host") or "").strip()
    imap_port = int(cfg.get("imap_port") or 993)
    smtp_port = int(cfg.get("smtp_port") or 465)

    if not em or not pw or not imap_host or not smtp_host:
        log_cb("FEHLER: Konto, Passwort, IMAP- oder SMTP-Server fehlt.")
        return

    prov = prov_name(cfg)
    try:
        raw_bl = json.loads(BLOCKLIST_FILE.read_text(encoding="utf-8")) if BLOCKLIST_FILE.exists() else {}
    except Exception as ex:
        log_cb(f"FEHLER: Blockliste unlesbar: {ex}")
        return

    bl = {
        "addresses": list(raw_bl.get("addresses", [])),
        "domains": list(raw_bl.get("domains", [])),
        "addr_cnt": dict(raw_bl.get("address_counts", raw_bl.get("addr_cnt", {}))),
        "dom_cnt": dict(raw_bl.get("domain_counts", raw_bl.get("dom_cnt", {}))),
        "last": dict(raw_bl.get("last_reported", raw_bl.get("last", {}))),
    }
    ba, bd = set(bl["addresses"]), set(bl["domains"])
    block_dom = bool(cfg.get("block_domain", True))
    bok = lambda d: block_dom and ok_domain(d)
    inc = lambda dct, k: dct.__setitem__(k, dct.get(k, 0) + 1)

    ssl_ctx = ssl.create_default_context()
    log_cb("Verbinde mit IMAP...")
    try:
        with imaplib.IMAP4_SSL(imap_host, imap_port, ssl_context=ssl_ctx) as im:
            im.login(em, pw)
            fld = find_spam_folder(im)
            if not fld:
                log_cb("FEHLER: Kein Spam-Ordner gefunden.")
                return
            if im.select(q_imap(fld), readonly=True)[0] != "OK":
                log_cb(f"FEHLER: Ordner '{fld}' gesperrt.")
                return
            typ, data = im.uid("search", None, "ALL")
            if typ != "OK":
                log_cb(f"FEHLER: IMAP SEARCH fehlgeschlagen: {typ}")
                return
            uids = (data[0] or b"").split()
            if not uids:
                log_cb("Spam-Ordner ist leer.")
                return
            mails = []
            for u in uids:
                t, resp = im.uid("fetch", u, "(BODY.PEEK[])")
                if t == "OK":
                    raw = next((p[1] for p in (resp or []) if isinstance(p, tuple) and isinstance(p[1], bytes)), b"")
                    if raw:
                        mails.append((u, raw))
    except Exception as ex:
        log_cb(f"IMAP-FEHLER: {ex}")
        return

    log_cb(f"{len(mails)} Spam-Mails geladen. Analysiere Absender...")
    blk, meta, new_m = set(), {}, []
    for u, raw in mails:
        msg = message_from_bytes(raw, policy=policy.compat32)
        addr = parseaddr(str(msg.get("From", "")))[1].strip().lower()
        dom = get_dom(addr)
        meta[u] = (addr, dom)
        if addr in ba or (bok(dom) and dom in bd):
            blk.add(u)
        else:
            new_m.append((u, raw, dom, get_ip(msg)))

    freq_min = max(1, int(cfg.get("frequent_min", 2)))
    if cfg.get("export_only", False):
        for addr, dom in meta.values():
            if addr:
                inc(bl["addr_cnt"], addr)
            if bok(dom):
                inc(bl["dom_cnt"], dom)
        export_filter_file(bl, freq_min, prov)
        log_cb(f"Export-Only fertig: {len(meta)} Mails gezählt.")
        return

    cache = {}
    hb = defaultdict(list)
    sci = []
    send_hoster = bool(cfg.get("send_hoster", True))
    max_sc_mails = max(0, int(cfg.get("max_sc_mails", 40)))

    for u, raw, dom, ip in new_m:
        rc = ()
        if send_hoster:
            ips = rdap_lookup(f"https://rdap.org/ip/{ip}", cache) if ip else []
            dms = rdap_lookup(f"https://rdap.org/domain/{dom}", cache) if ok_domain(dom) else []
            rc = tuple(sorted(set(ips + dms)))
        if rc:
            hb[rc].append((u, raw, dom))
        if sc and len(sci) < max_sc_mails:
            sci.append((u, raw, dom))

    jobs, plan = [], defaultdict(int)
    mpr = max(1, int(cfg.get("max_per_report", 20)))
    max_hoster_out = max(0, int(cfg.get("max_hoster_out", 30)))
    max_sc_out = max(0, int(cfg.get("max_sc_out", 10)))
    hc = scc = 0

    for kind, src, lim, subj, body in (
        ("Hoster", hb.items(), max_hoster_out, "Abuse/Spam", "Attached .eml"),
        ("SpamCop", [([sc], sci)] if sc and sci else [], max_sc_out, "SpamCop Batch", "Forwarded .eml"),
    ):
        cnt = 0
        for rc, items in src:
            for i in range(0, len(items), mpr):
                if cnt >= lim:
                    break
                ch = items[i:i + mpr]
                doms = sorted({x[2] for x in ch if x[2] != "unbekannt"})[:3]
                title = f"{subj} ({len(ch)} Mails)" + (f", {', '.join(doms)}" if kind == "Hoster" and doms else "")
                jobs.append((kind, list(rc), title, body, ch))
                for u, _, _ in ch:
                    plan[u] += 1
                cnt += 1
            if cnt >= lim:
                break
        if kind == "Hoster":
            hc = cnt
        else:
            scc = cnt

    if not blk and not jobs:
        log_cb("Nichts zu melden oder zu löschen.")
        return

    auto_delete = bool(cfg.get("auto_delete", True))
    del_leftovers = bool(cfg.get("delete_matching_leftovers", True))

    def leftovers(ref):
        if not (auto_delete and del_leftovers and ref):
            return set()
        ra = {meta[x][0] for x in ref if meta[x][0]}
        rd = {meta[x][1] for x in ref if bok(meta[x][1])}
        return {
            u for u, (addr, dom) in meta.items()
            if u not in blk and u not in ref and ((addr and addr in ra) or (dom and dom in rd))
        }

    del_plan = len(blk | set(plan) | leftovers(set(plan))) if auto_delete else len(blk)
    summary = (
        f"Blocklist: {len(blk)} | Hoster: {hc}/{max_hoster_out} | "
        f"SpamCop: {scc}/{max_sc_out} | Löschen: {del_plan}"
    )
    if not confirm_cb(summary):
        log_cb("Vorgang abgebrochen.")
        return

    ok_cnt = defaultdict(int)
    sok = serr = 0
    send_delay = max(0, int(cfg.get("send_delay", 4)))

    if jobs:
        log_cb(f"Sende {len(jobs)} Meldungen über SMTP...")
        try:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, context=ssl_ctx) as srv:
                srv.login(em, pw)
                for idx, (kind, rc, subj, body, ch) in enumerate(jobs, 1):
                    msg = EmailMessage()
                    msg["From"], msg["To"], msg["Subject"] = em, ", ".join(rc), subj
                    msg.set_content(body)
                    for u, raw, _ in ch:
                        msg.add_attachment(raw, maintype="application", subtype="octet-stream", filename=f"spam_{u.decode()}.eml")
                    try:
                        srv.send_message(msg)
                        sok += 1
                        log_cb(f"[{idx}/{len(jobs)}] OK ({kind}, {len(ch)})")
                        for u, _, _ in ch:
                            ok_cnt[u] += 1
                    except Exception as ex:
                        serr += 1
                        log_cb(f"[{idx}/{len(jobs)}] FEHLER: {ex}")
                        if isinstance(ex, smtplib.SMTPServerDisconnected) or any(
                            w in str(ex).lower() for w in ("limit", "quota", "exceed", "too many", "421", "452")
                        ):
                            break
                    if idx < len(jobs):
                        time.sleep(send_delay)
        except Exception as ex:
            serr += 1
            log_cb(f"SMTP-FEHLER: {ex}")

    rep = {u for u, expected in plan.items() if ok_cnt[u] == expected}
    ext = leftovers(rep)
    to_delete = sorted(blk | (rep if auto_delete else set()) | ext, key=int)
    del_uids = []

    if to_delete:
        log_cb(f"Lösche {len(to_delete)} Mails per IMAP...")
        try:
            with imaplib.IMAP4_SSL(imap_host, imap_port, ssl_context=ssl_ctx) as im:
                im.login(em, pw)
                if im.select(q_imap(fld), readonly=False)[0] == "OK":
                    for i in range(0, len(to_delete), 50):
                        chunk = to_delete[i:i + 50]
                        if im.uid("STORE", b",".join(chunk).decode(), "+FLAGS.SILENT", r"(\Deleted)")[0] == "OK":
                            del_uids.extend(chunk)
                    if del_uids and im.expunge()[0] != "OK":
                        del_uids.clear()
                        log_cb("FEHLER: IMAP EXPUNGE fehlgeschlagen.")
                else:
                    log_cb(f"FEHLER: Ordner '{fld}' schreibgeschützt.")
        except Exception as ex:
            log_cb(f"LÖSCH-FEHLER: {ex}")

    na, nd = set(), set()
    for u in rep:
        addr, dom = meta[u]
        if addr and addr not in ba:
            na.add(addr)
            bl["addresses"].append(addr)
            ba.add(addr)
        if bok(dom) and dom not in bd:
            nd.add(dom)
            bl["domains"].append(dom)
            bd.add(dom)
    for u in del_uids:
        addr, dom = meta[u]
        if addr:
            inc(bl["addr_cnt"], addr)
        if bok(dom):
            inc(bl["dom_cnt"], dom)
    if na or nd:
        bl["last"] = {
            "date": datetime.now().strftime("%d.%m.%Y %H:%M"),
            "addresses": sorted(na),
            "domains": sorted(nd),
        }

    atomic_write(
        BLOCKLIST_FILE,
        json.dumps(
            {
                "addresses": sorted(set(bl["addresses"])),
                "domains": sorted(set(bl["domains"])),
                "address_counts": dict(sorted(bl["addr_cnt"].items())),
                "domain_counts": dict(sorted(bl["dom_cnt"].items())),
                "last_reported": bl["last"],
            },
            indent=2,
            ensure_ascii=False,
        ),
    )
    export_filter_file(bl, freq_min, prov)
    log_cb(
        f"FERTIG: Meldungen {sok} OK / {serr} FEHLER | "
        f"Gelöscht {len(del_uids)} (Rest: {len(ext & set(del_uids))}) | "
        f"Neu +{len(na)} Addr / +{len(nd)} Dom"
    )


class SpamApp(App):
    def build(self):
        self.title = "Spam Shield"
        self.cfg = self.load_cfg()
        self.root_box = BoxLayout(orientation="vertical", padding=14, spacing=10)
        if not self.cfg.get("email") or not self.cfg.get("password"):
            self.show_wizard()
        else:
            self.show_main_view()
        return self.root_box

    def load_cfg(self) -> dict:
        cfg = dict(DEFAULT_CFG)
        if CONFIG_FILE.exists():
            try:
                saved = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
                if isinstance(saved, dict):
                    cfg.update({k: saved[k] for k in DEFAULT_CFG if k in saved and type(saved[k]) is type(DEFAULT_CFG[k])})
            except Exception:
                pass
        return cfg

    def save_cfg(self):
        atomic_write(CONFIG_FILE, json.dumps(self.cfg, indent=2, ensure_ascii=False))

    def show_wizard(self):
        self.root_box.clear_widgets()
        self.root_box.add_widget(Label(text="Spam Shield – Ersteinrichtung", size_hint_y=None, height=40))

        self.in_email = TextInput(text=self.cfg["email"], hint_text="E-Mail-Adresse", multiline=False)
        self.in_pw = TextInput(text=self.cfg["password"], hint_text="App-Passwort", password=True, multiline=False)
        self.in_imap = TextInput(text=self.cfg["imap_host"], hint_text="IMAP-Server (z. B. imap.gmx.net)", multiline=False)
        self.in_imap_port = TextInput(text=str(self.cfg["imap_port"]), hint_text="IMAP-Port (993)", multiline=False)
        self.in_smtp = TextInput(text=self.cfg["smtp_host"], hint_text="SMTP-Server (z. B. mail.gmx.net)", multiline=False)
        self.in_smtp_port = TextInput(text=str(self.cfg["smtp_port"]), hint_text="SMTP-Port (465)", multiline=False)
        self.in_sc = TextInput(text=self.cfg["spamcop"], hint_text="SpamCop-Adresse (optional)", multiline=False)

        for w in (self.in_email, self.in_pw, self.in_imap, self.in_imap_port, self.in_smtp, self.in_smtp_port, self.in_sc):
            self.root_box.add_widget(w)

        btn_save = Button(text="Speichern & Starten", size_hint_y=None, height=52)
        btn_save.bind(on_press=self.on_wizard_save)
        self.root_box.add_widget(btn_save)

    def on_wizard_save(self, _btn):
        self.cfg["email"] = self.in_email.text.strip()
        self.cfg["password"] = self.in_pw.text
        self.cfg["imap_host"] = self.in_imap.text.strip()
        self.cfg["imap_port"] = int(self.in_imap_port.text.strip() or 993)
        self.cfg["smtp_host"] = self.in_smtp.text.strip()
        self.cfg["smtp_port"] = int(self.in_smtp_port.text.strip() or 465)
        self.cfg["spamcop"] = self.in_sc.text.strip()
        self.save_cfg()
        self.show_main_view()

    def show_main_view(self):
        self.root_box.clear_widgets()
        self.lbl_info = Label(
            text=f"Konto: {self.cfg.get('email', '-')} ({prov_name(self.cfg)})",
            size_hint_y=None,
            height=36,
        )
        self.root_box.add_widget(self.lbl_info)

        self.btn_run = Button(text="Jetzt prüfen, melden & löschen", size_hint_y=None, height=56)
        self.btn_run.bind(on_press=self.on_run_clicked)
        self.root_box.add_widget(self.btn_run)

        row_opts = BoxLayout(size_hint_y=None, height=46, spacing=8)
        btn_opts = Button(text="Optionen")
        btn_opts.bind(on_press=lambda *_: self.show_options_popup())
        btn_wiz = Button(text="Konto ändern")
        btn_wiz.bind(on_press=lambda *_: self.show_wizard())
        row_opts.add_widget(btn_opts)
        row_opts.add_widget(btn_wiz)
        self.root_box.add_widget(row_opts)

        self.log_box = TextInput(text="Bereit.\n", readonly=True, font_size="13sp")
        self.root_box.add_widget(self.log_box)

    def append_log(self, msg: str):
        Clock.schedule_once(lambda *_: setattr(self.log_box, "text", self.log_box.text + msg + "\n"))

    def show_options_popup(self):
        box = BoxLayout(orientation="vertical", padding=10, spacing=8)
        checks = {}
        for key, label in (
            ("send_hoster", "Hoster melden"),
            ("auto_delete", "Auto-Löschen"),
            ("delete_matching_leftovers", "Rest-Mails löschen"),
            ("block_domain", "Domain-Block"),
            ("export_only", "Nur Export"),
        ):
            r = BoxLayout(size_hint_y=None, height=38)
            cb = CheckBox(active=bool(self.cfg.get(key, True)))
            checks[key] = cb
            r.add_widget(cb)
            r.add_widget(Label(text=label))
            box.add_widget(r)

        btn_ok = Button(text="Übernehmen", size_hint_y=None, height=46)
        pop = Popup(title="Optionen", content=box, size_hint=(0.9, 0.75))

        def _save(*_):
            for k, cb in checks.items():
                self.cfg[k] = cb.active
            self.save_cfg()
            pop.dismiss()

        btn_ok.bind(on_press=_save)
        box.add_widget(btn_ok)
        pop.open()

    def ask_confirmation_blocking(self, summary: str) -> bool:
        ev = threading.Event()
        result = {"ok": False}

        def _open(*_):
            content = BoxLayout(orientation="vertical", padding=12, spacing=10)
            content.add_widget(Label(text=summary))
            btns = BoxLayout(size_hint_y=None, height=48, spacing=10)
            b_yes = Button(text="JA, senden & löschen")
            b_no = Button(text="Abbrechen")
            pop = Popup(title="Bestätigung", content=content, size_hint=(0.9, 0.45), auto_dismiss=False)

            def _yes(*_):
                result["ok"] = True
                ev.set()
                pop.dismiss()

            def _no(*_):
                result["ok"] = False
                ev.set()
                pop.dismiss()

            b_yes.bind(on_press=_yes)
            b_no.bind(on_press=_no)
            btns.add_widget(b_no)
            btns.add_widget(b_yes)
            content.add_widget(btns)
            pop.open()

        Clock.schedule_once(_open)
        ev.wait()
        return result["ok"]

    def on_run_clicked(self, _btn):
        self.btn_run.disabled = True
        self.log_box.text = ""
        cfg_copy = dict(self.cfg)

        def _worker():
            try:
                run_spam_routine(cfg_copy, self.append_log, self.ask_confirmation_blocking)
            finally:
                Clock.schedule_once(lambda *_: setattr(self.btn_run, "disabled", False))

        threading.Thread(target=_worker, daemon=True).start()


if __name__ == "__main__":
    SpamApp().run()
