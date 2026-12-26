from catalog_metrics import dataset,out
import json,hashlib

def build():
    result={}
    for code in ('DS01','DS03','DS02'):
        scores,_,meta=dataset(code)
        raw=(out/(code+'.json')).read_bytes()
        summary=json.loads(raw)
        if summary['meta']!=meta or len(scores)!=summary['all']['Số lỗi (CVE riêng biệt)']:
            raise ValueError(code+' summary out of date')
        result[code]=dict(ids=sorted(scores),summary=hashlib.sha256(raw).hexdigest())
        print(code,len(scores),flush=True)
    path=out/'all_cve_ids.json'
    tmp=path.with_suffix('.tmp')
    tmp.write_text(json.dumps(result),'utf8')
    tmp.replace(path)

if __name__=='__main__':
    build()
