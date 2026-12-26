"""Offline, aggregate catalog statistics. Do not associate source rows with devices."""
import sys,json,hashlib,re,csv,statistics
from pathlib import Path
import pandas as pd
from collections import defaultdict,Counter
root=Path(__file__).resolve().parents[1]
out=root/'data/current/catalogs'
out.mkdir(parents=True,exist_ok=True)
vendors=re.compile(r'hikvision|dahua|tp[ -]?link|axis|uniview|bosch|hanwha|d[ -]?link|mobotix',re.I)
camera=re.compile(r'camera|cctv|ipcam|network camera|surveillance camera|onvif|webcam',re.I)
camera_expanded=re.compile(r'\b(?:cameras?|cctv|ipcam|onvif|webcams?|video surveillance|network video recorder|video doorbell|video intercom)\b',re.I)
def match(txt):return bool(camera_expanded.search(txt))
def dataset(code):
    meta=Counter()
    scores=defaultdict(list)
    selected=set()
    def add(identifier,values,pick):
        meta['rows']+=1
        if pick:meta['keyword_rows']+=1
        key=str(identifier or '').strip().upper()
        if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',key):
            meta['no_id']+=1
            return
        available=scores[key]
        if pick:selected.add(key)
        for entry in values:
            try:
                value=float(entry['baseScore'])
                version=str(entry['version'])
                if 0<=value<=10 and version in ('3.0','3.1'):available.append((version,value))
            except (TypeError,KeyError,ValueError):pass
    if code=='DS01':
        for row in pd.read_csv(root/'results/study_v3/DS01.csv',dtype=str,keep_default_na=False).to_dict('records'):
            add(row['cve_id'],[dict(baseScore=row['cvss_score'],version=row['cvss_version'])],True)
    elif code=='DS02':
        directory=Path.home()/'Downloads/CSAF-develop/CSAF-develop/csaf_files'
        files=sorted(directory.rglob('*.json.sha512'))
        if not files:raise FileNotFoundError(directory)
        for check in files:
            f=check.with_suffix('')
            data=f.read_bytes()
            if hashlib.sha512(data).hexdigest()!=check.read_text('utf-8-sig').split()[0].lower():
                meta['hash_error']+=1
                continue
            p=json.loads(data)
            meta['documents']+=1
            text=json.dumps(p.get('product_tree',{}),ensure_ascii=False)+' '+p.get('document',{}).get('title','')
            for rec in p.get('vulnerabilities',[]):
                vals=[s.get('cvss_v3',{}) for s in rec.get('scores',[])]
                add(rec.get('cve'),vals,match(text+' '+json.dumps(rec.get('notes',[]),ensure_ascii=False)))
    else:
        folder=root/'data/raw/variot'
        state=json.loads((folder/'checkpoint.json').read_text('utf-8-sig'))
        meta.update(pages=state['page'],reported=state['count'],incomplete=bool(state.get('next')))
        for i in range(1,state['page']+1):
            page=json.loads((folder/f'page_{i:06d}.json').read_bytes())
            for rec in page['results']:
                vals=[s for item in (rec.get('cvss') or {}).get('data',[]) for s in (item.get('cvssV3') or [])]
                add(rec.get('cve'),vals,match(json.dumps(rec,ensure_ascii=False,separators=(',',':'))))
        # Legacy JSONL uses the previous vendor-restricted filter; raw pages are authoritative.
    if code!='DS01':meta['filter_version']='camera_scope_v2'
    return scores,selected,dict(meta)
def stats(keys,scores,epss,kev):
    values=[max(scores[k])[1] for k in keys if scores[k]]
    probs=[epss[k] for k in keys if k in epss]
    return {'Số lỗi (CVE riêng biệt)':len(keys),'Có điểm CVSS 3.x':len(values),
        'CVSS trung bình':round(statistics.mean(values),2) if values else None,
        'CVSS từ 9 đến 10':sum(x>=9 for x in values) if values else None,
        'CVSS từ 7 đến dưới 9':sum(7<=x<9 for x in values) if values else None,
        'Có điểm EPSS':len(probs),'EPSS trung bình (%)':round(100*statistics.mean(probs),3) if probs else None,
        'Có trong KEV':len(keys & kev) if keys else None}
def main():
    epss=pd.read_csv(root/'data/raw/epss/epss_scores-current.csv.gz',comment='#',usecols=['cve','epss']).set_index('cve').epss.to_dict()
    kev={v['cveID'] for v in json.loads((root/'data/raw/kev/known_exploited_vulnerabilities.json').read_bytes())['vulnerabilities']}
    for code in sys.argv[1:] or ['DS01','DS02','DS03']:
        scores,chosen,meta=dataset(code)
        obj=dict(code=code,meta=meta,all=stats(set(scores),scores,epss,kev),filtered=stats(chosen,scores,epss,kev))
        p=out/(code+'.json')
        p.with_suffix('.tmp').write_text(json.dumps(obj,ensure_ascii=False,indent=2),'utf8')
        p.with_suffix('.tmp').replace(p)
        print(code,meta,len(scores),len(chosen),flush=True)
if __name__=='__main__':main()
