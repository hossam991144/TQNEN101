#!/usr/bin/env python3
"""python app.py adduser NAME | python app.py"""
import sys,os,json,hashlib,secrets,time,html,getpass,mimetypes
from pathlib import Path
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from urllib.parse import urlparse,parse_qs,quote,unquote

BASE=Path(__file__).resolve().parent
DATA=BASE/'requests'; USERS=BASE/'users.json'; LOG=BASE/'audit.log'
SESSIONS={}; FAILS={}; IMG={'.jpg','.jpeg','.png'}
esc=lambda s:html.escape(str(s))
def users(): return json.loads(USERS.read_text('utf-8')) if USERS.exists() else {}
def pw(p,salt): return hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(salt),300000).hex()
def log(u,a):
    with LOG.open('a',encoding='utf-8') as f: f.write(f"{time.strftime('%F %T')}\t{u}\t{a!r}\n")
def kind(p):
    e=p.suffix.lower(); n=p.stem.lower()
    if e in('.kml','.dwg'): return e[1:]
    if e=='.pdf' or 'mahdar' in n or 'محضر' in n: return 'mahdar'
    if e in IMG: return 'id'
NAMES={'kml':'ملف KML','dwg':'رسم DWG','id':'صورة البطاقة','mahdar':'محضر الإرشاد'}
def files(d): return [p for p in sorted(d.iterdir()) if p.is_file() and not p.is_symlink() and kind(p)]

CSS='''body{font-family:Tahoma,Arial;margin:0;background:#eef2f7;color:#10233d;line-height:1.8}
header{background:#0b2a4d;color:#fff;padding:12px 20px;border-bottom:4px solid #c9a14e}header a{color:#fff;margin-inline-start:18px}
main{max-width:900px;margin:20px auto;padding:0 14px}section{background:#fff;border-radius:10px;padding:14px;margin-bottom:14px}
input,button{font:inherit;padding:9px;margin:4px;border-radius:8px;border:1px solid #aab8cc}button{background:#e8c26a}
img,iframe,svg{max-width:100%}iframe{width:100%;height:500px;border:0}.map{height:450px;direction:ltr}table{width:100%}td,th{border-bottom:1px solid #ddd;text-align:right;padding:5px}'''
MAP='''<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.css">
<script src="https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.js"></script>
<script>
(async()=>{for(const el of document.querySelectorAll('.map')){
const info=el.nextElementSibling;
if(!window.L){info.textContent='تعذر تحميل الخريطة، تأكد من اتصال الإنترنت.';continue}
const x=new DOMParser().parseFromString(await(await fetch(el.dataset.src)).text(),'text/xml');
const group=L.featureGroup();let first;
for(const c of x.getElementsByTagNameNS('*','coordinates')){
const pts=c.textContent.trim().split(/\\s+/).map(t=>t.split(',')).filter(p=>p.length>1).map(p=>[+p[1],+p[0]]).filter(p=>p.every(isFinite));
if(!pts.length)continue;first=first||pts[0];
const tag=c.parentNode.localName,style={color:'#ffd400',weight:3,fillOpacity:.15};
(tag==='Point'?L.circleMarker(pts[0],style):tag==='LinearRing'?L.polygon(pts,style):L.polyline(pts,style)).addTo(group)}
if(!first){info.textContent='لا توجد إحداثيات صالحة في الملف.';continue}
const tiles=(u,a,n)=>L.tileLayer(u,{attribution:a,maxZoom:21,maxNativeZoom:n});
const sat=tiles('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}','Tiles &copy; Esri, Maxar, Earthstar Geographics',18);
const street=tiles('https://tile.openstreetmap.org/{z}/{x}/{y}.png','&copy; OpenStreetMap contributors',19);
const map=L.map(el,{layers:[sat]});
L.control.layers({'قمر صناعي':sat,'خريطة شوارع':street}).addTo(map);
L.control.scale({imperial:false}).addTo(map);
group.addTo(map);map.fitBounds(group.getBounds(),{maxZoom:18,padding:[30,30]});
info.textContent='أول نقطة (خط العرض، خط الطول): '+first[0]+', '+first[1]}})();
</script>'''

class H(BaseHTTPRequestHandler):
    def send(s,body,code=200,ctype='text/html; charset=utf-8',extra={}):
        b=body.encode() if isinstance(body,str) else body
        s.send_response(code)
        for k,v in {'Content-Type':ctype,'Content-Length':len(b),'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',**extra}.items(): s.send_header(k,str(v))
        s.end_headers(); s.wfile.write(b)
    def page(s,content,user=None,code=200,extra={}):
        nav=f'<a href="/">بحث</a><a href="/report">تقرير الناقص</a><a href="/logout">خروج ({esc(user)})</a>' if user else ''
        s.send(f'<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>طلبات التقنين</title><style>{CSS}</style><header><b>طلبات التقنين</b>{nav}</header><main>{content}</main>',code,extra=extra)
    def go(s,to,cookie=None):
        s.send_response(303); s.send_header('Location',to)
        if cookie: s.send_header('Set-Cookie',cookie+'; HttpOnly; SameSite=Strict; Path=/')
        s.end_headers()
    def token(s):
        return dict(c.strip().split('=',1) for c in s.headers.get('Cookie','').split(';') if '=' in c).get('sid')
    def user(s):
        v=SESSIONS.get(s.token())
        if v and time.time()-v[1]<1800: v[1]=time.time(); return v[0]
    def login(s,msg='',code=200):
        s.page(f'<section><h2>دخول الموظفين</h2><p>{msg}</p><form method="post" action="/login"><input name="u" placeholder="اسم المستخدم" required><input name="p" type="password" placeholder="كلمة السر" required><button>دخول</button></form></section>',code=code)
    def do_POST(s):
        if s.path!='/login': return s.send('',404)
        n=int(s.headers.get('Content-Length') or 0)
        if not 0<n<2000: return s.login('بيانات غير صحيحة',400)
        f=parse_qs(s.rfile.read(n).decode('utf-8','ignore')); u=f.get('u',[''])[0]; p=f.get('p',[''])[0]
        c,t=FAILS.get(u,(0,0))
        if c>=5 and time.time()-t<900: return s.login('محاولات كثيرة، انتظر 15 دقيقة',429)
        r=users().get(u)
        if r and secrets.compare_digest(pw(p,r[0]),r[1]):
            FAILS.pop(u,None); sid=secrets.token_urlsafe(32); SESSIONS[sid]=[u,time.time()]; log(u,'login'); return s.go('/','sid='+sid)
        FAILS[u]=(c+1,time.time()); log(u,'login-failed'); s.login('اسم المستخدم أو كلمة السر غير صحيحة',401)
    def folder(s,no):
        if no and no not in('.','..') and '/' not in no and '\\' not in no:
            d=DATA/no
            if d.is_dir() and not d.is_symlink(): return d
    def do_GET(s):
        url=urlparse(s.path); u=s.user()
        if url.path=='/logout': SESSIONS.pop(s.token(),None); return s.go('/')
        if not u: return s.login()
        form='<section><form action="/"><input name="no" placeholder="رقم الطلب" required><button>بحث</button></form></section>'
        if url.path=='/':
            no=parse_qs(url.query).get('no',[''])[0].strip()
            if not no: return s.page(form,u)
            d=s.folder(no); log(u,'search '+no)
            if not d: return s.page(form+'<section>لا يوجد طلب بهذا الرقم.</section>',u)
            out=form+f'<h2>طلب رقم {esc(no)}</h2>'; have=set()
            for p in files(d):
                k=kind(p); have.add(k); src=f'/file/{quote(no)}/{quote(p.name)}'
                view=''
                if k=='kml': view=f'<div class="map" data-src="{src}"></div><p></p>'
                elif p.suffix.lower() in IMG: view=f'<img src="{src}" alt="{NAMES[k]}">'
                elif p.suffix.lower()=='.pdf': view=f'<iframe src="{src}"></iframe>'
                out+=f'<section><h3>{NAMES[k]}</h3>{view}<p><a href="{src}" download>تحميل {esc(p.name)}</a></p></section>'
            miss=[v for k,v in NAMES.items() if k not in have]
            if miss: out+=f'<section>ملفات ناقصة: {"، ".join(miss)}</section>'
            return s.page(out+MAP,u)
        if url.path=='/report':
            rows=''; total=0
            for d in sorted(DATA.iterdir()):
                if not s.folder(d.name): continue
                total+=1; have={kind(p) for p in files(d)}; miss=[v for k,v in NAMES.items() if k not in have]
                if miss: rows+=f'<tr><td><a href="/?no={quote(d.name)}">{esc(d.name)}</a></td><td>{"، ".join(miss)}</td></tr>'
            return s.page(f'<section><p>إجمالي الطلبات: {total}</p><table><tr><th>الطلب</th><th>الناقص</th></tr>{rows}</table></section>',u)
        parts=[unquote(x) for x in url.path.split('/')]
        if len(parts)==4 and parts[1]=='file':
            d=s.folder(parts[2])
            p=next((p for p in files(d) if p.name==parts[3]),None) if d else None
            if p:
                log(u,f'file {parts[2]}/{p.name}')
                t={'.kml':'text/plain; charset=utf-8','.dwg':'application/octet-stream'}.get(p.suffix.lower()) or mimetypes.guess_type(p.name)[0]
                return s.send(p.read_bytes(),ctype=t)
        s.send('غير موجود',404,'text/plain; charset=utf-8')

if __name__=='__main__':
    DATA.mkdir(exist_ok=True)
    if sys.argv[1:2]==['adduser'] and len(sys.argv)==3:
        p=getpass.getpass('Password (8+): ')
        if len(p)<8: sys.exit('Password too short')
        salt=secrets.token_hex(16); d=users(); d[sys.argv[2]]=[salt,pw(p,salt)]
        USERS.write_text(json.dumps(d),'utf-8'); print('OK')
    else:
        print('http://127.0.0.1:8000'); ThreadingHTTPServer(('127.0.0.1',8000),H).serve_forever()
