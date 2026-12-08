"""Muhafiz signed update channel (plan C5). Runs on GitHub Actions twice a day in the PUBLIC repo Muhafiz-updates.

Builds v1/ for the phone and signs it:
  v1/phishing_recent.txt  sites reported in the last KEEP_DAYS days (adds to the blocklist built into the app)
  v1/bank_catalog.json    copied from base/bank_catalog.json (the file cell B3 makes; you commit it there)
  v1/malware_c2_domains.txt   control servers of ANDROID malware (ThreatFox, last 90 days): "domain,family"   } need the
  v1/malware_apk_sha256.txt   SHA-256 of reported Android malware APKs (MalwareBazaar, last 365 days): "hash,family" } ABUSECH_KEY secret
  v1/malware_c2_ips.txt   control servers of Android malware reached by IPv4/IPv6 address (ThreatFox ip:port, last 30 days): "ip,family"
  v1/stalkerware.txt     known stalkerware / monitoring apps and their servers (Echap, CC BY 4.0): "kind:key,name"
  v1/manifest.json        sequence number, time, and SHA-256 + size of each file
  v1/manifest.sig         ECDSA P-256 / SHA-256 signature of manifest.json (key: secret UPDATE_SIGNING_KEY)
Nothing is re-signed when no file changed, so the phone only downloads real changes.
"""
import base64, datetime as dt, hashlib, ipaddress, json, os, re
import requests, tldextract, yaml
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

KEEP_DAYS, MAX_SITES = 30, 300_000          # MAX_SITES must not exceed UpdateRules.MAX_SITES in the app
OUT, STATE = 'v1', 'state/first_seen.json'
NOW = dt.datetime.now(dt.timezone.utc)
TODAY = NOW.date().isoformat()
UA = {'User-Agent': 'Muhafiz-FYP-updates (student project)'}
SITE = re.compile(r'^[a-z0-9-]+(\.[a-z0-9-]+)+$')   # the same rule the phone applies (UpdateRules.blocklistOk)
ext = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)   # abc.pages.dev stays abc.pages.dev
os.makedirs(OUT, exist_ok=True); os.makedirs('state', exist_ok=True)


def site_of(url):
    """The site to block: the registrable name, with hosting platforms kept per customer (abc.pages.dev, not pages.dev)."""
    host = url.strip().split('://', 1)[-1].split('/', 1)[0].split('?', 1)[0].split('#', 1)[0]
    host = host.rsplit('@', 1)[-1].split(':', 1)[0].lower().rstrip('.')
    try:
        ipaddress.ip_address(host); return None                     # numbers only: nothing to block by name
    except ValueError:
        pass
    r = ext(host)
    site = r.top_domain_under_public_suffix if hasattr(r, 'top_domain_under_public_suffix') else r.registered_domain
    return site if site and SITE.match(site) and len(site) <= 253 else None


def fetch(name, url, headers=None):
    try:
        r = requests.get(url, headers={**UA, **(headers or {})}, timeout=60); r.raise_for_status()
        urls = [u.strip() for u in r.text.splitlines() if u.strip() and not u.startswith('#')]
        print(f'{name}: {len(urls)} URLs'); return urls
    except Exception as e:                                          # one source down must not stop the others
        code = getattr(getattr(e, 'response', None), 'status_code', '')
        print(f'{name}: not available ({type(e).__name__} {code})'.rstrip()); return []


# OpenPhish was the first source here, but its Terms of Use (openphish.com/terms.html, checked 8 Dec 2026) forbid making
# its data available to third parties without written consent, so it is NOT published to phones. It is still used for
# testing in Colab (academic research, cited as www.openphish.com). phishunt.io publishes every feed under CC0 1.0.
urls = fetch('phishunt.io (CC0, last 24 h)', 'https://phishunt.io/feed.txt')
if os.environ.get('ABUSECH_KEY'):                                   # URLhaus: malware download links added in the last 30 days
    urls += fetch('URLhaus recent', 'https://urlhaus.abuse.ch/downloads/text_recent/', {'Auth-Key': os.environ['ABUSECH_KEY']})

seen = json.load(open(STATE)) if os.path.exists(STATE) else {}
for s in filter(None, map(site_of, urls)):
    seen.setdefault(s, TODAY)
cut = (NOW.date() - dt.timedelta(days=KEEP_DAYS)).isoformat()
seen = {s: d for s, d in seen.items() if d >= cut}
keep = sorted(seen, key=lambda s: (seen[s], s), reverse=True)[:MAX_SITES]
json.dump(dict(sorted(seen.items())), open(STATE, 'w'), indent=0)

files = {
    'phishing_recent.txt': ('# Muhafiz: sites reported in the last %d days. Sources: phishunt.io (CC0 1.0)%s.\n'
                            % (KEEP_DAYS, ', URLhaus recent (abuse.ch, not-for-profit use under its Terms of Use)' if os.environ.get('ABUSECH_KEY') else '')
                            + '\n'.join(sorted(keep)) + '\n').encode(),
}
if os.path.exists('base/bank_catalog.json'):                     # optional: without it the phones keep their built-in catalogue
    catalog = open('base/bank_catalog.json', 'rb').read()
    assert json.loads(catalog)['banks'], 'base/bank_catalog.json has no banks'
    files['bank_catalog.json'] = catalog
else:
    print('base/bank_catalog.json not in the repo: only the site list is published')

# ---------------- known Android malware (abuse.ch, needs ABUSECH_KEY) ----------------
FAMILY = re.compile(r'[^A-Za-z0-9 ._()-]')
# A control-server entry that IS one of these shared platforms would block everyone's apps: only exact customer hosts count.
PLATFORM_ROOTS = {'github.com', 'githubusercontent.com', 'google.com', 'googleapis.com', 'firebaseio.com', 'firebaseapp.com', 'web.app',
                  'appspot.com', 'cloudfront.net', 'amazonaws.com', 'azurewebsites.net', 'discord.com', 'discordapp.com', 'telegram.org',
                  't.me', 'duckdns.org', 'ngrok.io', 'ngrok-free.app', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app', 'herokuapp.com'}
# EXACTLY the phone's rule (UpdateRules.publicIp): one address the phone refuses would make it refuse the whole file.
NOT_PUBLIC4 = [ipaddress.ip_network(n) for n in ('0.0.0.0/8', '10.0.0.0/8', '127.0.0.0/8', '224.0.0.0/3', '100.64.0.0/10', '169.254.0.0/16',
               '172.16.0.0/12', '192.168.0.0/16', '192.0.0.0/24', '192.0.2.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24')]
NOT_PUBLIC6 = [ipaddress.ip_network(n) for n in ('2001:db8::/32', '2001::/32', '2002::/16')]
def public_ip(text):
    try: a = ipaddress.ip_address(text)
    except ValueError: return None
    if a.version == 4: return str(a) if not any(a in n for n in NOT_PUBLIC4) else None
    return str(a) if a in ipaddress.ip_network('2000::/3') and not any(a in n for n in NOT_PUBLIC6) else None

def keep_list(state_file, fresh, days, limit, header):
    """Merge today's (key, family) pairs into a dated state file and return 'key,family' lines from the last [days]."""
    st = json.load(open(state_file)) if os.path.exists(state_file) else {}
    for k, fam in fresh: st.setdefault(k, [TODAY, FAMILY.sub('', fam or '')[:60]])
    cut = (NOW.date() - dt.timedelta(days=days)).isoformat()
    st = {k: v for k, v in st.items() if v[0] >= cut}
    json.dump(dict(sorted(st.items())), open(state_file, 'w'), indent=0)
    keep = sorted(st, key=lambda k: st[k][0], reverse=True)[:limit]
    return (f'# Muhafiz: {header}\n' + ''.join(f'{k},{st[k][1]}\n' for k in sorted(keep))).encode()

def abusech(name, url, **kw):
    try:
        r = requests.post(url, headers={**UA, 'Auth-Key': os.environ['ABUSECH_KEY']}, timeout=120, **kw); r.raise_for_status()
        j = r.json()
        if j.get('query_status') not in ('ok', None): print(f'{name}: {j.get("query_status")}'); return []
        print(f'{name}: {len(j.get("data") or [])} records'); return j.get('data') or []
    except Exception as e:
        print(f'{name}: not available ({type(e).__name__})'); return []

if os.environ.get('ABUSECH_KEY'):
    c2, c2ip = [], []
    for i in abusech('ThreatFox (7 days)', 'https://threatfox-api.abuse.ch/api/v1/', json={'query': 'get_iocs', 'days': 7}):
        if not str(i.get('malware', '')).startswith('apk.') or i.get('threat_type') != 'botnet_cc' or int(i.get('confidence_level') or 0) < 75:
            continue                                                   # Android malware control servers only, confident ones
        ioc = str(i.get('ioc', '')).lower()
        if i.get('ioc_type') == 'ip:port':                             # reached by address: the phone routes it into its VPN
            a = public_ip(ioc.rsplit(':', 1)[0].strip('[]'))
            if a: c2ip.append((a, i.get('malware_printable') or i['malware']))
            continue
        host = ioc.split('://', 1)[-1].split('/', 1)[0].split(':', 1)[0] if i.get('ioc_type') == 'url' else ioc if i.get('ioc_type') == 'domain' else ''
        if host and SITE.match(host) and host not in PLATFORM_ROOTS: c2.append((host, i.get('malware_printable') or i['malware']))
    files['malware_c2_domains.txt'] = keep_list('state/c2_first_seen.json', c2, 90, 100_000,
                                                  'control servers of Android malware, last 90 days. Source: ThreatFox (abuse.ch)')
    # Addresses are kept only 30 days (servers move and addresses are reused); at most 5,000, each is one VPN route on the phone.
    files['malware_c2_ips.txt'] = keep_list('state/c2ip_first_seen.json', c2ip, 30, 5_000,
                                              'control-server addresses of Android malware, last 30 days. Source: ThreatFox (abuse.ch)')
    apks = [(str(d['sha256_hash']).lower(), d.get('signature')) for d in
            abusech('MalwareBazaar APKs', 'https://mb-api.abuse.ch/api/v1/', data={'query': 'get_file_type', 'file_type': 'apk', 'limit': 1000})
            if d.get('signature') and re.fullmatch(r'[0-9a-fA-F]{64}', str(d.get('sha256_hash', '')))]   # only samples named as a family
    files['malware_apk_sha256.txt'] = keep_list('state/apk_first_seen.json', apks, 365, 200_000,
                                                  'SHA-256 of reported Android malware APKs, last 365 days. Source: MalwareBazaar (abuse.ch)')

def stalkerware(ioc, watch):
    """Echap stalkerware indicators (CC BY 4.0, github.com/AssoEchap/stalkerware-indicators) as "kind:key,name" lines:
    pkg = package name, cert = SHA-1 of the signing certificate, c2 = server name (vendor websites left out, so a browser
    opening one is not called infected), watch = monitoring / parental-control app (shown, not scored)."""
    nm = lambda e: re.sub(r'[^A-Za-z0-9 ._()-]', '', e['name'])[:60]
    web = {w.lower() for e in ioc for w in e.get('websites') or []}
    rows = {f'pkg:{p},{nm(e)}' for e in ioc for p in e.get('packages') or []}
    rows |= {f'cert:{c.upper()},{nm(e)}' for e in ioc for c in e.get('certificates') or [] if re.fullmatch(r'[0-9A-Fa-f]{40}', c)}
    rows |= {f'c2:{d},{nm(e)}' for e in ioc for d in map(str.lower, (e.get('c2') or {}).get('domains') or [])
             if d not in web and d not in PLATFORM_ROOTS and SITE.match(d) and ext(d).top_domain_under_public_suffix}
    rows |= {f'watch:{p},{nm(e)}' for e in watch for p in e.get('packages') or []}
    return ('# Stalkerware indicators by Echap, CC BY 4.0. kind:key,name\n' + '\n'.join(sorted(rows)) + '\n').encode()

try:
    raw = 'https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/'
    files['stalkerware.txt'] = stalkerware(*(yaml.safe_load(requests.get(raw + f, headers=UA, timeout=60).text) for f in ('ioc.yaml', 'watchware.yaml')))
except Exception as e:                                              # source down: publish the last good copy again
    print(f'stalkerware: not available ({type(e).__name__})')
    if os.path.exists(f'{OUT}/stalkerware.txt'): files['stalkerware.txt'] = open(f'{OUT}/stalkerware.txt', 'rb').read()

entries = {n: {'sha256': hashlib.sha256(b).hexdigest(), 'size': len(b)} for n, b in files.items()}
old = json.load(open(f'{OUT}/manifest.json')) if os.path.exists(f'{OUT}/manifest.json') else {}
if old.get('files') == entries:
    print(f'no change ({len(keep)} recent sites): nothing signed'); raise SystemExit(0)

for n, b in files.items():
    open(f'{OUT}/{n}', 'wb').write(b)
manifest = json.dumps({'format': 1, 'sequence': int(NOW.timestamp()), 'published': NOW.strftime('%Y-%m-%dT%H:%M:%SZ'),
                       'files': entries}, indent=1, sort_keys=True).encode()
def signing_key(text):
    """The PEM from make_update_key.py. Pasting into a GitHub secret often loses the line breaks: the body is rebuilt."""
    m = re.search(r'-----BEGIN ([A-Z ]+)-----(.*?)-----END \1-----', text, re.S)
    assert m, 'UPDATE_SIGNING_KEY must be the whole muhafiz_update_key.pem, with its BEGIN and END lines'
    body = re.sub(r'\s+', '', m.group(2))
    pem = f'-----BEGIN {m.group(1)}-----\n' + '\n'.join(body[i:i + 64] for i in range(0, len(body), 64)) + f'\n-----END {m.group(1)}-----\n'
    return serialization.load_pem_private_key(pem.encode(), password=None)
key = signing_key(os.environ['UPDATE_SIGNING_KEY'])
assert isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name == 'secp256r1', 'UPDATE_SIGNING_KEY must be a P-256 key'
open(f'{OUT}/manifest.json', 'wb').write(manifest)
open(f'{OUT}/manifest.sig', 'w').write(base64.b64encode(key.sign(manifest, ec.ECDSA(hashes.SHA256()))).decode() + '\n')
print(f'signed: {len(keep)} recent sites, files {sorted(files)}, sequence {int(NOW.timestamp())}')
