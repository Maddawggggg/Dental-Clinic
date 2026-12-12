#!/usr/bin/env python3
"""Dental clinic web system: Python standard library + SQLite, no installs needed.
Run: python3 server.py   (then open http://localhost:8000)"""
import sqlite3, json, os, sys, re, secrets, hashlib, hmac, time, uuid, socket, smtplib, threading
from email.message import EmailMessage
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get('DATA_DIR', BASE); os.makedirs(DATA, exist_ok=True)
DB = os.path.join(DATA, 'clinic.db')
PROXY = os.environ.get('TRUST_PROXY') == '1'  # set to 1 when behind a host/proxy that terminates HTTPS
FAILS = {}
ROLES = {'admin', 'receptionist', 'dentist'}
ALL = ROLES
READ = {'expenses': {'admin'}, 'requests': {'admin', 'receptionist'}, 'plans': {'admin', 'receptionist'}}  # every other collection: any signed-in role
WRITE = {'patients': ALL, 'appts': ALL, 'pay': {'admin', 'receptionist'}, 'staff': {'admin'}, 'expenses': {'admin'}, 'requests': {'admin', 'receptionist'}, 'plans': {'admin', 'receptionist'}}

# ---- email notifications (optional): set SMTP_HOST, SMTP_USER, SMTP_PASS, NOTIFY_EMAIL in the host's settings ----
MAIL_LAST = {}
def mail_on(): return bool(os.environ.get('SMTP_HOST') and os.environ.get('NOTIFY_EMAIL'))
def _clean(t): return re.sub(r'[\r\n]+', ' ', str(t))[:150]
def _smtp_send(to_list, subject, body):
    host, port = os.environ['SMTP_HOST'], int(os.environ.get('SMTP_PORT', '587'))
    user, pw = os.environ.get('SMTP_USER', ''), os.environ.get('SMTP_PASS', '')
    msg = EmailMessage(); msg['Subject'] = _clean(subject); msg['From'] = os.environ.get('SMTP_FROM') or user; msg['To'] = ', '.join(to_list); msg.set_content(body)
    s = smtplib.SMTP_SSL(host, port, timeout=15) if port == 465 else smtplib.SMTP(host, port, timeout=15)
    try:
        s.ehlo()
        if port != 465 and s.has_extn('starttls'): s.starttls(); s.ehlo()
        if user: s.login(user, pw)
        s.send_message(msg)
    finally:
        try: s.quit()
        except Exception: pass
def notify(to_list, subject, body, key=None, gap=0):
    """Send in the background; never raises. key+gap throttles repeats (seconds)."""
    to_list = [t for t in to_list if t and re.fullmatch(r'[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+', t)]
    if not os.environ.get('SMTP_HOST') or not to_list: return
    if key:
        if time.time() - MAIL_LAST.get(key, 0) < gap: return
        MAIL_LAST[key] = time.time()
    def run():
        try: _smtp_send(to_list, subject, body)
        except Exception as e: print('email failed:', type(e).__name__, str(e)[:120])
    threading.Thread(target=run, daemon=True).start()
def staff_emails(): return [x.strip() for x in os.environ.get('NOTIFY_EMAIL', '').split(',') if x.strip()]

class ApiErr(Exception):
    def __init__(s, code, msg): s.code, s.msg = code, msg

def conn():
    c = sqlite3.connect(DB, timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute('pragma journal_mode=wal')
    return c

def hp(pw, salt=None):
    salt = salt or secrets.token_hex(8)
    return salt + '$' + hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 200000).hex()

def chk(pw, stored):
    return hmac.compare_digest(hp(pw, stored.split('$')[0]), stored)

def init():
    c = conn()
    c.executescript('''create table if not exists users(id text primary key, username text unique, name text, role text, pw text);
    create table if not exists sessions(token text primary key, uid text, created real);
    create table if not exists settings(k text primary key, v text);
    create table if not exists docs(col text, id text, data text, primary key(col,id));''')
    try: c.execute('alter table users add column pid text')
    except sqlite3.OperationalError: pass
    for col in ('unlocked', 'unlocked_r'):
        try: c.execute(f'alter table sessions add column {col} real default 0')
        except sqlite3.OperationalError: pass
    if not c.execute('select 1 from users').fetchone():
        pw = os.environ.get('CLINIC_ADMIN_PW') or secrets.token_urlsafe(8)
        c.execute('insert into users(id,username,name,role,pw) values(?,?,?,?,?)', ('admin0000001', 'admin', 'Clinic Admin', 'admin', hp(pw)))
        c.execute('insert into docs values(?,?,?)', ('staff', 'admin0000001', json.dumps({'name': 'Clinic Admin', 'role': 'admin'})))
        print(f'\n*** First run: sign in with username "admin" and password "{pw}" (change it under Staff) ***\n')
    if os.environ.get('RESET_ACCESS_CODE') == '1':  # recovery switch: clears the Reports/Admin access code so a new one can be created
        c.execute("delete from settings where k in ('admincode','reportscode')"); c.execute('update sessions set unlocked=0, unlocked_r=0')
        print('*** Access code was reset. Remove the RESET_ACCESS_CODE setting after you create a new code. ***')
    return c

def overlap(c, aid, n):
    for k in ('dentistId', 'date', 'start', 'dur'):
        if not n.get(k): raise ValueError('missing ' + k)
    if n.get('status') == 'cancelled': return
    h, m = n['start'].split(':'); s = int(h) * 60 + int(m); e = s + int(n['dur'])
    for r in c.execute("select id,data from docs where col='appts'"):
        a = json.loads(r['data'])
        if r['id'] == aid or a.get('status') == 'cancelled' or a.get('dentistId') != n['dentistId'] or a.get('date') != n['date']: continue
        h2, m2 = a['start'].split(':'); s2 = int(h2) * 60 + int(m2)
        if s2 < e and s < s2 + int(a['dur']):
            raise ApiErr(409, 'Double booking: this dentist already has an appointment overlapping that time.')

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def ip(self):
        return (self.headers.get('X-Forwarded-For', '').split(',')[0].strip() if PROXY else '') or self.client_address[0]
    def https(self):
        return PROXY and self.headers.get('X-Forwarded-Proto') == 'https'
    def out(self, code, obj=None, ctype='application/json', cookie=None, raw=None, extra=None):
        b = raw if raw is not None else json.dumps(obj).encode()
        self.send_response(code); self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(b)))
        self.send_header('Cache-Control', 'no-store'); self.send_header('X-Content-Type-Options', 'nosniff')
        if self.https(): self.send_header('Strict-Transport-Security', 'max-age=31536000')
        for k, v in (extra or {}).items(): self.send_header(k, v)
        if cookie: self.send_header('Set-Cookie', cookie + ('; Secure' if self.https() else ''))
        self.end_headers(); self.wfile.write(b)
    def body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n > 200000 or self.headers.get('Content-Type', '').split(';')[0] != 'application/json': raise ValueError
        d = json.loads(self.rfile.read(n) or b'{}')
        if not isinstance(d, dict): raise ValueError
        return d
    def user(self, c):
        m = SimpleCookie(self.headers.get('Cookie', '')).get('sid')
        if not m: return None
        return c.execute('select u.*, s.token as tok, s.unlocked as unl, s.unlocked_r as unlr from sessions s join users u on u.id=s.uid where s.token=? and s.created>?', (m.value, time.time() - 14 * 86400)).fetchone()
    def go(self, m):
        try: self.route(m)
        except ApiErr as e: self.out(e.code, {'error': e.msg})
        except (ValueError, KeyError, TypeError): self.out(400, {'error': 'Invalid data'})
    def do_GET(s): s.go('GET')
    def do_POST(s): s.go('POST')
    def do_PUT(s): s.go('PUT')
    def do_PATCH(s): s.go('PATCH')
    def do_DELETE(s): s.go('DELETE')
    def route(self, m):
        p = self.path.split('?')[0]
        if m == 'GET' and p in ('/', '/index.html'):
            return self.out(200, ctype='text/html; charset=utf-8', raw=open(os.path.join(BASE, 'index.html'), 'rb').read())
        if p == '/healthz': return self.out(200, {'ok': 1})
        c = conn()
        if p == '/api/login' and m == 'POST':
            k = self.ip(); n, t0 = FAILS.get(k, (0, time.time()))
            if time.time() - t0 > 600: n, t0 = 0, time.time()
            if n >= 8: raise ApiErr(429, 'Too many attempts. Try again in a few minutes.')
            b = self.body(); r = c.execute('select * from users where username=?', (str(b.get('username', '')).strip().lower(),)).fetchone()
            if not r or not chk(str(b.get('password', '')), r['pw']): FAILS[k] = (n + 1, t0); time.sleep(1); raise ApiErr(403, 'Wrong username or password')
            want = b.get('as')
            if want == 'patient' and r['role'] != 'patient': raise ApiErr(403, 'This is a staff account. Choose "Staff" above.')
            if want == 'staff' and r['role'] == 'patient': raise ApiErr(403, 'This is a patient account. Choose "Patient" above.')
            FAILS.pop(k, None); t = secrets.token_urlsafe(32); c.execute('insert into sessions(token,uid,created) values(?,?,?)', (t, r['id'], time.time()))
            return self.out(200, {'ok': 1}, cookie=f'sid={t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=1209600')
        u = self.user(c)
        if not u: raise ApiErr(401, 'Sign in required')
        role = u['role']
        def msg_rows(pid=None):
            rows = []
            for x in c.execute("select id,data from docs where col='messages'"):
                d = json.loads(x['data'])
                if pid is None or d.get('patientId') == pid: d['id'] = x['id']; rows.append(d)
            rows.sort(key=lambda d: d.get('ts', 0)); return rows
        def msg_save(d):
            i = d.pop('id'); c.execute("insert or replace into docs values('messages',?,?)", (i, json.dumps(d))); d['id'] = i
        def site_url():
            return os.environ.get('SITE_URL') or (('https://' if PROXY else 'http://') + (self.headers.get('Host') or 'localhost'))
        def tell_patient(ptid, subject, body, key=None, gap=0):
            if os.environ.get('PATIENT_EMAILS', '1') == '0': return
            r = c.execute("select data from docs where col='patients' and id=?", (ptid,)).fetchone()
            if r: notify([json.loads(r[0]).get('email', '').strip()], subject, body + '\n\nPetten Dental Clinic\n' + site_url(), key, gap)
        def clean_text(b):
            t = str(b.get('text', '')).strip()
            if not t or len(t) > 1000: raise ApiErr(400, 'Write a message of 1 to 1000 characters')
            return t
        if role == 'patient' and not (p in ('/api/me', '/api/logout', '/api/password') or p.startswith('/api/patient/')):
            raise ApiErr(403, 'Not allowed')
        if p.startswith('/api/patient/'):
            if role != 'patient' or not u['pid']: raise ApiErr(403, 'Patients only')
            pid = u['pid']
            def own_patient():
                r = c.execute("select data from docs where col='patients' and id=?", (pid,)).fetchone()
                return json.loads(r[0]) if r else {}
            if p == '/api/patient/data' and m == 'GET':
                pr = own_patient()
                paid = {x['id']: json.loads(x['data']).get('paid', 0) for x in c.execute("select id,data from docs where col='pay'")}
                appts, reqs = [], []
                for x in c.execute("select id,data from docs where col='appts'"):
                    a = json.loads(x['data'])
                    if a.get('patientId') == pid:
                        appts.append({'id': x['id'], 'date': a.get('date'), 'start': a.get('start'), 'dur': a.get('dur'), 'proc': a.get('proc'), 'status': a.get('status'),
                                      'dentist': a.get('dentistName', ''), 'price': a.get('price', 0), 'paid': paid.get(x['id'], 0)})
                for x in c.execute("select id,data from docs where col='requests'"):
                    a = json.loads(x['data'])
                    if a.get('patientId') == pid:
                        reqs.append({'id': x['id'], 'date': a.get('date'), 'start': a.get('start'), 'proc': a.get('proc'), 'note': a.get('note', ''), 'status': a.get('status'), 'created': a.get('created', '')})
                plans = []
                for x in c.execute("select id,data from docs where col='plans'"):
                    a = json.loads(x['data'])
                    if a.get('patientId') == pid:
                        plans.append({'id': x['id'], 'title': a.get('title', ''), 'total': a.get('total', 0), 'created': a.get('created', ''),
                                      'entries': [{'date': e.get('date', ''), 'amount': e.get('amount', 0), 'method': e.get('method', ''), 'note': e.get('note', '')} for e in a.get('entries', [])]})
                return self.out(200, {'profile': {k: pr.get(k, '') for k in ('name', 'phone', 'email', 'address')}, 'appts': appts, 'requests': reqs, 'plans': plans,
                                      'unread': sum(1 for d in msg_rows(pid) if d['from'] == 'staff' and not d.get('readByPatient'))})
            if p == '/api/patient/profile' and m == 'POST':
                b = self.body(); pr = own_patient()
                if not pr: raise ApiErr(404, 'Record not found')
                for k in ('phone', 'email', 'address'):
                    pr[k] = str(b.get(k, ''))[:120].strip()
                c.execute("insert or replace into docs values('patients',?,?)", (pid, json.dumps(pr))); return self.out(200, {'ok': 1})
            if p == '/api/patient/request' and m == 'POST':
                b = self.body(); pr = own_patient()
                d, st = str(b.get('date', '')), str(b.get('start', ''))
                if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', d) or not re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', st): raise ApiErr(400, 'Choose a valid date and time')
                if d < time.strftime('%Y-%m-%d', time.gmtime(time.time() - 86400)): raise ApiErr(400, 'Choose a future date')
                proc = str(b.get('proc', '')).strip()[:60]
                if not proc: raise ApiErr(400, 'Choose a procedure')
                pend = sum(1 for x in c.execute("select data from docs where col='requests'") if json.loads(x[0]).get('patientId') == pid and json.loads(x[0]).get('status') == 'pending')
                if pend >= 5: raise ApiErr(400, 'You already have 5 pending requests. Please wait for the clinic to respond.')
                rid = uuid.uuid4().hex[:12]
                c.execute("insert into docs values('requests',?,?)", (rid, json.dumps({'patientId': pid, 'patientName': pr.get('name', u['name']), 'date': d, 'start': st, 'proc': proc,
                          'note': str(b.get('note', ''))[:300].strip(), 'status': 'pending', 'created': time.strftime('%Y-%m-%d %H:%M', time.gmtime())})))
                notify(staff_emails(), 'New appointment request: ' + _clean(pr.get('name', u['name'])), 'Patient: %s\nPreferred: %s at %s\nProcedure: %s\n\nOpen the portal to book or decline it:\n%s' % (_clean(pr.get('name', u['name'])), d, st, proc, site_url()))
                return self.out(200, {'ok': 1})
            if p == '/api/patient/messages' and m == 'GET':
                return self.out(200, [{'id': d['id'], 'from': d['from'], 'staff': d.get('staffName', ''), 'text': d['text'], 'ts': d['ts'], 'read': bool(d.get('readByPatient'))} for d in msg_rows(pid)])
            if p == '/api/patient/messages/read' and m == 'POST':
                for d in msg_rows(pid):
                    if d['from'] == 'staff' and not d.get('readByPatient'): d['readByPatient'] = True; msg_save(d)
                return self.out(200, {'ok': 1})
            if p == '/api/patient/message' and m == 'POST':
                t = clean_text(self.body()); now = time.time()
                if sum(1 for d in msg_rows(pid) if d['from'] == 'patient' and now - d.get('ts', 0) < 600) >= 10: raise ApiErr(429, 'You are sending messages too quickly. Please wait a few minutes.')
                nm = own_patient().get('name', u['name'])
                notify(staff_emails(), 'New message from ' + _clean(nm), 'You have a new message from %s in the clinic portal.\nOpen the Messages tab to read and reply:\n%s' % (_clean(nm), site_url()), 'pm' + pid, 300)
                msg_save({'id': uuid.uuid4().hex[:12], 'patientId': pid, 'patientName': nm, 'from': 'patient', 'text': t, 'ts': now, 'readByStaff': False, 'readByPatient': True})
                return self.out(200, {'ok': 1})
            raise ApiErr(404, 'Not found')
        if p.startswith('/api/messages'):
            if role not in ('admin', 'receptionist'): raise ApiErr(403, 'Not allowed')
            if p == '/api/messages/summary' and m == 'GET':
                th = {}
                for d in msg_rows():
                    t = th.setdefault(d['patientId'], {'patientId': d['patientId'], 'name': d.get('patientName', ''), 'last': '', 'ts': 0, 'unread': 0})
                    t['last'] = d['text'][:80]; t['ts'] = d['ts']; t['lastFrom'] = d['from']
                    if d['from'] == 'patient' and not d.get('readByStaff'): t['unread'] += 1
                lst = sorted(th.values(), key=lambda t: -t['ts'])
                return self.out(200, {'threads': lst, 'unread': sum(t['unread'] for t in lst)})
            if m != 'POST': raise ApiErr(404, 'Not found')
            b = self.body(); ptid = str(b.get('patientId', ''))
            prow = c.execute("select data from docs where col='patients' and id=?", (ptid,)).fetchone()
            if not prow: raise ApiErr(404, 'Patient not found')
            if p == '/api/messages/thread':
                return self.out(200, [{'id': d['id'], 'from': d['from'], 'staff': d.get('staffName', ''), 'text': d['text'], 'ts': d['ts'], 'read': bool(d.get('readByStaff'))} for d in msg_rows(ptid)])
            if p == '/api/messages/read':
                for d in msg_rows(ptid):
                    if d['from'] == 'patient' and not d.get('readByStaff'): d['readByStaff'] = True; msg_save(d)
                return self.out(200, {'ok': 1})
            if p == '/api/messages/send':
                t = clean_text(b)
                tell_patient(ptid, 'New message from Petten Dental Clinic', 'You have a new message from the clinic. Sign in to your patient account to read it.', 'sm' + ptid, 600)
                msg_save({'id': uuid.uuid4().hex[:12], 'patientId': ptid, 'patientName': json.loads(prow[0]).get('name', ''), 'from': 'staff', 'staffName': u['name'], 'text': t, 'ts': time.time(), 'readByStaff': True, 'readByPatient': False})
                return self.out(200, {'ok': 1})
            raise ApiErr(404, 'Not found')
        if p.startswith('/api/patientlogin') or p == '/api/patientlogins':
            if role not in ('admin', 'receptionist'): raise ApiErr(403, 'Not allowed')
            if p == '/api/patientlogins' and m == 'GET':
                return self.out(200, {r['pid']: r['username'] for r in c.execute("select pid,username from users where role='patient'")})
            if m != 'POST': raise ApiErr(404, 'Not found')
            b = self.body(); ptid = str(b.get('patientId', ''))
            if not c.execute("select 1 from docs where col='patients' and id=?", (ptid,)).fetchone(): raise ApiErr(404, 'Patient not found')
            ex = c.execute("select id from users where role='patient' and pid=?", (ptid,)).fetchone()
            if p == '/api/patientlogin':
                un, pw = str(b.get('username', '')).strip().lower(), str(b.get('password', ''))
                if ex: raise ApiErr(400, 'This patient already has a login')
                if not re.fullmatch(r'[a-z0-9._-]{3,30}', un) or len(pw) < 8: raise ApiErr(400, 'Username needs 3+ letters or digits, and the password at least 8 characters')
                nm = json.loads(c.execute("select data from docs where col='patients' and id=?", (ptid,)).fetchone()[0]).get('name', '')
                try: c.execute('insert into users(id,username,name,role,pw,pid) values(?,?,?,?,?,?)', (uuid.uuid4().hex[:12], un, nm, 'patient', hp(pw), ptid))
                except sqlite3.IntegrityError: raise ApiErr(400, 'Username already taken')
                return self.out(200, {'ok': 1})
            if not ex: raise ApiErr(404, 'This patient has no login')
            if p == '/api/patientlogin/reset':
                pw = str(b.get('password', ''))
                if len(pw) < 8: raise ApiErr(400, 'The password must be at least 8 characters')
                c.execute('update users set pw=? where id=?', (hp(pw), ex['id'])); c.execute('delete from sessions where uid=?', (ex['id'],)); return self.out(200, {'ok': 1})
            if p == '/api/patientlogin/remove':
                c.execute('delete from users where id=?', (ex['id'],)); c.execute('delete from sessions where uid=?', (ex['id'],)); return self.out(200, {'ok': 1})
            raise ApiErr(404, 'Not found')
        if p == '/api/logout' and m == 'POST':
            c.execute('delete from sessions where uid=?', (u['id'],)); return self.out(200, {'ok': 1}, cookie='sid=; Max-Age=0; Path=/')
        if p == '/api/password' and m == 'POST':
            b = self.body()
            if not chk(str(b['old']), u['pw']): raise ApiErr(403, 'Current password is wrong')
            if len(str(b['new'])) < 8: raise ApiErr(400, 'New password must be at least 8 characters')
            c.execute('update users set pw=? where id=?', (hp(str(b['new'])), u['id'])); return self.out(200, {'ok': 1})
        if p == '/api/email/test' and m == 'POST':
            if role != 'admin': raise ApiErr(403, 'Admins only')
            if not mail_on(): raise ApiErr(400, 'Email is not set up yet. Add SMTP_HOST, SMTP_USER, SMTP_PASS and NOTIFY_EMAIL in your host settings.')
            try: _smtp_send(staff_emails(), 'Petten Dental Clinic: test email', 'This is a test. Email notifications are working.')
            except Exception as e: raise ApiErr(400, 'Sending failed: %s %s' % (type(e).__name__, str(e)[:120]))
            return self.out(200, {'ok': 1})
        if p == '/api/backup' and m == 'GET':
            if role != 'admin': raise ApiErr(403, 'Admins only')
            import tempfile
            with tempfile.TemporaryDirectory() as d:
                f = os.path.join(d, 'b.db'); dst = sqlite3.connect(f); c.backup(dst); dst.close(); raw = open(f, 'rb').read()
            return self.out(200, ctype='application/octet-stream', raw=raw, extra={'Content-Disposition': 'attachment; filename="clinic-backup-%s.db"' % time.strftime('%Y%m%d')})
        def unlocked(): return (u['unl'] or 0) > time.time()
        def need_unlock():
            if not unlocked(): raise ApiErr(403, 'Admin access code required')
            c.execute('update sessions set unlocked=? where token=?', (time.time() + 1800, u['tok']))
        if p == '/api/me':
            return self.out(200, {'id': u['id'], 'name': u['name'], 'role': role, 'unlocked': role == 'admin' and unlocked(),
                                  'codeSet': bool(c.execute("select 1 from settings where k='admincode'").fetchone()), 'mailOn': mail_on(),
                                  'repUnlocked': role == 'admin' and (u['unlr'] or 0) > time.time(),
                                  'repCodeSet': bool(c.execute("select 1 from settings where k='reportscode'").fetchone())})
        mt = re.fullmatch(r'/api/(admin|reports)code/(lock|unlock|set)', p)
        if mt and m == 'POST':
            if role != 'admin': raise ApiErr(403, 'Admins only')
            scope = mt.group(1); act = mt.group(2); sk = scope + 'code'; scol = 'unlocked' if scope == 'admin' else 'unlocked_r'
            row = c.execute('select v from settings where k=?', (sk,)).fetchone()
            if act == 'lock':
                c.execute(f'update sessions set {scol}=0 where token=?', (u['tok'],)); return self.out(200, {'ok': 1})
            b = self.body(); k = 'ac' + scope + u['id']; n, t0 = FAILS.get(k, (0, time.time()))
            if time.time() - t0 > 600: n, t0 = 0, time.time()
            if n >= 8: raise ApiErr(429, 'Too many attempts. Try again in a few minutes.')
            if act == 'unlock':
                if not row: raise ApiErr(400, 'No access code has been created yet')
                if not chk(str(b.get('code', '')), row[0]): FAILS[k] = (n + 1, t0); time.sleep(1); raise ApiErr(403, 'Wrong access code')
            else:
                if len(str(b.get('code', ''))) < 6: raise ApiErr(400, 'The access code must be at least 6 characters')
                if row and not chk(str(b.get('current', '')), row[0]): FAILS[k] = (n + 1, t0); time.sleep(1); raise ApiErr(403, 'Current access code is wrong')
                c.execute('insert or replace into settings values(?, ?)', (sk, hp(str(b['code']))))
            FAILS.pop(k, None); c.execute(f'update sessions set {scol}=? where token=?', (time.time() + 1800, u['tok']))
            return self.out(200, {'ok': 1})
        if p == '/api/users' and m == 'POST':
            if role != 'admin': raise ApiErr(403, 'Admins only')
            need_unlock()
            b = self.body(); un = str(b['username']).strip().lower(); nm = str(b['name']).strip()[:80]
            if not re.fullmatch(r'[a-z0-9._-]{3,30}', un) or len(str(b['password'])) < 6 or b['role'] not in ROLES or not nm:
                raise ApiErr(400, 'Check name, username (3+ letters/digits), password (6+) and role')
            uid = uuid.uuid4().hex[:12]
            try: c.execute('insert into users(id,username,name,role,pw) values(?,?,?,?,?)', (uid, un, nm, b['role'], hp(str(b['password']))))
            except sqlite3.IntegrityError: raise ApiErr(400, 'Username already taken')
            c.execute('insert into docs values(?,?,?)', ('staff', uid, json.dumps({'name': nm, 'role': b['role']})))
            return self.out(200, {'id': uid})
        mt = re.fullmatch(r'/api/col/(\w+)', p)
        if mt and m == 'GET':
            col = mt.group(1)
            if col not in WRITE or role not in READ.get(col, ALL): raise ApiErr(403, 'Not allowed')
            return self.out(200, [{'id': r['id'], 'data': json.loads(r['data'])} for r in c.execute('select id,data from docs where col=?', (col,))])
        mt = re.fullmatch(r'/api/doc/(\w+)/([\w-]{1,40})', p)
        if mt and m in ('PUT', 'PATCH', 'DELETE'):
            col, did = mt.groups()
            if col not in WRITE or role not in WRITE[col] or (col == 'appts' and role == 'dentist' and m == 'DELETE'): raise ApiErr(403, 'Not allowed')
            if col == 'staff': need_unlock()
            b = self.body() if m != 'DELETE' else {}
            c.execute('BEGIN IMMEDIATE')
            try:
                row = c.execute('select data from docs where col=? and id=?', (col, did)).fetchone(); old = json.loads(row[0]) if row else None
                if m == 'DELETE':
                    if col == 'staff':
                        if did == u['id']: raise ApiErr(400, 'You cannot remove yourself')
                        c.execute('delete from users where id=?', (did,)); c.execute('delete from sessions where uid=?', (did,))
                    if col == 'appts': c.execute("delete from docs where col='pay' and id=?", (did,))
                    if col == 'patients':
                        for x in c.execute("select id,data from docs where col='plans'").fetchall():
                            if json.loads(x['data']).get('patientId') == did: c.execute("delete from docs where col='plans' and id=?", (x['id'],))
                    c.execute('delete from docs where col=? and id=?', (col, did))
                else:
                    new = b if m == 'PUT' else {**(old or {}), **b}
                    if col == 'appts':
                        if role == 'dentist':
                            if not old or old.get('dentistId') != u['id']: raise ApiErr(403, 'Not your appointment')
                            new = {**old, 'status': b.get('status', old['status']), 'notes': b.get('notes', old.get('notes', ''))}
                        overlap(c, did, new)
                    if col == 'plans':
                        try:
                            new['total'] = round(float(new.get('total', 0)), 2)
                            ents = new.get('entries', [])
                            if not isinstance(ents, list) or len(ents) > 500: raise ValueError
                            for e in ents: e['amount'] = round(float(e.get('amount', 0)), 2)
                        except (ValueError, TypeError, AttributeError): raise ApiErr(400, 'Invalid plan')
                        if new['total'] <= 0 or any(e['amount'] <= 0 for e in ents): raise ApiErr(400, 'Amounts must be more than zero')
                        if round(sum(e['amount'] for e in ents), 2) > new['total']: raise ApiErr(400, 'Payments are more than the total')
                    if col == 'staff':
                        if new.get('role') not in ROLES: raise ApiErr(400, 'Invalid role')
                        if did == u['id'] and new['role'] != 'admin': raise ApiErr(400, 'You cannot change your own role')
                        c.execute('update users set role=?, name=? where id=?', (new['role'], new.get('name', ''), did))
                    c.execute('insert or replace into docs values(?,?,?)', (col, did, json.dumps(new)))
                c.execute('COMMIT')
                if col == 'requests' and m != 'DELETE' and old and new.get('status') != old.get('status') and new.get('status') in ('booked', 'declined'):
                    if new['status'] == 'booked': tell_patient(new.get('patientId'), 'Your appointment request was approved', 'Good news: your appointment request for %s at %s was booked. Sign in to see the details.' % (new.get('date'), new.get('start')))
                    else: tell_patient(new.get('patientId'), 'About your appointment request', 'We could not book your appointment request for %s at %s. Please send us a message or request another time.' % (new.get('date'), new.get('start')))
            except BaseException:
                c.execute('ROLLBACK'); raise
            return self.out(200, {'ok': 1})
        raise ApiErr(404, 'Not found')

if __name__ == '__main__':
    c = init()
    if len(sys.argv) == 3 and sys.argv[1] == 'setpw':
        import getpass
        pw = getpass.getpass('New password: '); c.execute('update users set pw=? where username=?', (hp(pw), sys.argv[2].lower())); print('Updated.'); sys.exit()
    host, port = os.environ.get('HOST', '0.0.0.0'), int(os.environ.get('PORT', 8000))
    try: s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('10.255.255.255', 1)); ip = s.getsockname()[0]
    except Exception: ip = 'this-computer-ip'
    print(f'Clinic system running.\n  On this computer: http://localhost:{port}\n  From other devices on the clinic Wi-Fi: http://{ip}:{port}')
    ThreadingHTTPServer((host, port), H).serve_forever()
