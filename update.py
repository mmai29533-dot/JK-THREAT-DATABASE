import argparse,csv,hashlib,json,re,datetime,pathlib
P=pathlib.Path(__file__).resolve().parent
URL='https://raw.githubusercontent.com/mmai29533-dot/JK-THREAT-DATABASE/main/hashes.txt'
def valid(h): return re.fullmatch(r'[0-9a-f]{64}',h) is not None
def build(src):
    bad=0; groups={}; counts={}
    with open(src,encoding='utf-8-sig',newline='') as f:
        for r in csv.DictReader(f):
            label=r['Label'].strip(); h=r['Sha256'].strip().lower(); counts[label]=counts.get(label,0)+1
            if label not in ('0','1'): raise ValueError('Unknown label')
            if not valid(h): bad+=1; continue
            if h in groups and groups[h]!=label: raise ValueError('Conflicting labels')
            groups[h]=label
    hashes=sorted(h for h,l in groups.items() if l=='1')
    if not hashes: raise ValueError('Empty database')
    data=('\n'.join(hashes)+'\n').encode(); digest=hashlib.sha256(data).hexdigest()
    old=json.loads((P/'manifest.json').read_text()) if (P/'manifest.json').exists() else {}
    if old.get('sha256')!=digest:
        manifest=dict(version=old.get('version',0)+1,sha256=digest,count=len(hashes),bytes=len(data),url=URL,updated_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),source='https://data.mendeley.com/datasets/x7sb4g2kkv/2',license='CC BY 4.0')
        (P/'hashes.txt').write_bytes(data); (P/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print('Rows:',counts,'invalid:',bad,'malware hashes:',len(hashes))
def verify():
    m=json.loads((P/'manifest.json').read_text()); data=(P/'hashes.txt').read_bytes(); hs=data.decode('ascii').splitlines()
    assert hs and all(map(valid,hs)) and hs==sorted(set(hs))
    assert data==('\n'.join(hs)+'\n').encode()
    assert m['count']==len(hs) and m['bytes']==len(data) and m['sha256']==hashlib.sha256(data).hexdigest()
    print('PASS:',len(hs),m['sha256'])
if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--csv'); a=p.parse_args()
    if a.csv: build(a.csv)
    verify()
