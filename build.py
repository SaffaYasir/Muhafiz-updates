"""Muhafiz signed update channel (plan C5). Runs on GitHub Actions twice a day in the PUBLIC repo Muhafiz-updates.

Builds v1/ for the phone and signs it:
  v1/phishing_recent.txt  sites reported in the last KEEP_DAYS days (adds to the blocklist built into the app)
  v1/bank_catalog.json    copied from base/bank_catalog.json (the file cell B3 makes; you commit it there)
  v1/manifest.json        sequence number, time, and SHA-256 + size of each file
  v1/manifest.sig         ECDSA P-256 / SHA-256 signature of manifest.json (key: secret UPDATE_SIGNING_KEY)
Nothing is re-signed when no file changed, so the phone only downloads real changes.
"""
import base64, datetime as dt, hashlib, ipaddress, json, os, re
import requests, tldextract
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


urls = fetch('OpenPhish community feed', 'https://openphish.com/feed.txt')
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
    'phishing_recent.txt': ('# Muhafiz: sites reported in the last %d days. Sources: OpenPhish community feed (openphish.com)%s.\n'
                            % (KEEP_DAYS, ', URLhaus recent (abuse.ch)' if os.environ.get('ABUSECH_KEY') else '')
                            + '\n'.join(sorted(keep)) + '\n').encode(),
}
if os.path.exists('base/bank_catalog.json'):                     # optional: without it the phones keep their built-in catalogue
    catalog = open('base/bank_catalog.json', 'rb').read()
    assert json.loads(catalog)['banks'], 'base/bank_catalog.json has no banks'
    files['bank_catalog.json'] = catalog
else:
    print('base/bank_catalog.json not in the repo: only the site list is published')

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
