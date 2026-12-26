"""Read-only lookup of published product records for local simulator identities.
Matches are candidates, not proof of applicability. No device communication.
"""
import csv, json, re, hashlib
from pathlib import Path

# NVD configurations can exceed Python's default 128 KiB CSV field limit.
csv.field_size_limit(max(csv.field_size_limit(), 64 * 1024 * 1024))

ROOT = Path(__file__).resolve().parent

def norm(value):
    return re.sub(r'[^a-z0-9]+', '', str(value or '').casefold())

def product(value):
    value = re.sub(r'\\(.)', r'\1', str(value or ''))
    value = re.sub(r'(?i)[_ -]firmware$', '', value)
    return norm(value)

def version(value):
    # Preserve version boundaries and build identifiers.
    return re.sub(r'^v(?=\d)', '', str(value or '').strip().casefold())

def hit(vendor, model, firmware, source_vendor, source_model, source_version):
    if norm(vendor) != norm(source_vendor):
        return None
    # ONVIF may repeat the manufacturer before the model (e.g. AXIS M3045-V).
    def model_keys(value):
        raw = str(value or '').strip()
        keys = {product(raw)}
        first, sep, rest = raw.partition(' ')
        if sep and norm(first) == norm(vendor):
            keys.add(product(rest))
        return keys - {''}
    if not model_keys(model).intersection(model_keys(source_model)):
        return None
    return ('Khớp phiên bản công bố' if version(firmware) == version(source_version)
            and version(source_version) not in ('', '*', '-') else
            'Khớp model · cần xác minh firmware')

def row(cve, status, model, fw, evidence, location):
    return {'CVE': cve, 'Kết quả tra cứu': status, 'Model công bố': model,
            'Firmware công bố': fw, 'Điều kiện nguồn': evidence, 'Tệp nguồn': location}

def walk_matches(obj):
    if isinstance(obj, dict):
        if 'criteria' in obj and obj.get('vulnerable') is True:
            yield obj
        for val in obj.values():
            yield from walk_matches(val)
    elif isinstance(obj, list):
        for val in obj:
            yield from walk_matches(val)

def nvd(vendor, model, firmware):
    path = ROOT/'results/study_v3/DS01.csv'
    with path.open(encoding='utf-8-sig', newline='') as f:
        for rec in csv.DictReader(f):
            for m in walk_matches(json.loads(rec['configurations'] or '[]')):
                p = re.split(r'(?<!\\):', m['criteria'])
                if len(p) != 13:
                    continue
                status = hit(vendor, model, firmware, p[3], p[4], p[5])
                if status:
                    bounds = {k:v for k,v in m.items() if k.startswith('version')}
                    if bounds or p[6] not in ('*','-'):
                        status = 'Khớp model · cần xác minh điều kiện phiên bản'
                    limits = []
                    if p[5] not in ('*', '-'):
                        limits.append('Đúng phiên bản '+p[5])
                    for key, label in [('versionStartIncluding','Từ '),
                                       ('versionStartExcluding','Sau '),
                                       ('versionEndIncluding','Đến hết '),
                                       ('versionEndExcluding','Trước ')]:
                        if key in m:
                            limits.append(label+str(m[key]))
                    if p[6] not in ('*','-'):
                        limits.append('Bản cập nhật '+p[6])
                    item = row(rec['cve_id'], status, re.sub(r'(?i)_firmware$', '', p[4]).upper(),
                               ' và '.join(limits) or 'Không nêu phiên bản cụ thể',
                               json.dumps(m, ensure_ascii=False), str(path))
                    item.update({'CVSS': rec.get('cvss_score') or '—',
                                 'EPSS': rec.get('epss_score') or '—',
                                 'KEV': {'1':'Có','0':'Chưa ghi nhận'}.get(rec.get('kev_status'),'—'),
                                 'Nguồn': rec.get('evidence_url','')})
                    yield item

def branches(items, context=None):
    for branch in items:
        ctx = dict(context or {})
        category = branch.get('category')
        if category:
            ctx[category] = branch.get('name', '')
        if branch.get('product'):
            yield ctx, branch['product']
        yield from branches(branch.get('branches', []), ctx)

def csaf(vendor, model, firmware):
    directory = Path.home()/'Downloads/CSAF-develop/CSAF-develop/csaf_files'
    checks = sorted(directory.rglob('*.json.sha512'))
    if not checks:
        raise FileNotFoundError(directory)
    for check in checks:
        path = check.with_suffix('')
        data = path.read_bytes()
        if hashlib.sha512(data).hexdigest() != check.read_text('utf-8-sig').split()[0].lower():
            raise ValueError('SHA512 không khớp: '+str(path))
        doc = json.loads(data)
        products = {}
        for ctx, p in branches(doc.get('product_tree', {}).get('branches', [])):
            status = hit(vendor, model, firmware, ctx.get('vendor'),
                         ctx.get('product_name'), ctx.get('product_version'))
            if status and p.get('product_id'):
                products[p['product_id']] = (status, ctx)
        if not products:
            continue
        for rec in doc.get('vulnerabilities', []):
            for pid in rec.get('product_status', {}).get('known_affected', []):
                if pid in products and rec.get('cve'):
                    status, ctx = products[pid]
                    yield row(rec['cve'], status, ctx.get('product_name',''),
                              ctx.get('product_version',''), 'known_affected: '+pid, str(path))

def variot(vendor, model, firmware):
    folder = ROOT/'data/raw/variot'
    state = json.loads((folder/'checkpoint.json').read_text('utf-8-sig'))
    for i in range(1, int(state['page'])+1):
        path = folder/f'page_{i:06d}.json'
        for rec in json.loads(path.read_bytes())['results']:
            if not isinstance(rec.get('cve'), str):
                continue
            for p in (rec.get('affected_products') or {}).get('data', []):
                status = hit(vendor, model, firmware, p.get('vendor'), p.get('model'), p.get('version'))
                if status:
                    if p.get('scope') != 'eq':
                        status = 'Khớp model · cần xác minh điều kiện phiên bản'
                    yield row(rec['cve'], status, p.get('model'), p.get('version'),
                              json.dumps(p, ensure_ascii=False), str(path))

def lookup(vendor, model, firmware):
    if not all(norm(v) for v in (vendor, model, firmware)):
        raise ValueError('Thiếu hãng, model hoặc firmware')
    result = {}
    for code, reader in [('DS01', nvd), ('DS02', csaf), ('DS03', variot)]:
        try:
            rows = list(reader(vendor, model, firmware))
            unique = {tuple(r.items()):r for r in rows}
            result[code] = {'rows': list(unique.values()), 'error': ''}
        except (OSError, ValueError, KeyError, TypeError, csv.Error) as exc:
            result[code] = {'rows': [], 'error': str(exc)}
    return result

def sample_identities():
    """Published concrete versions only; examples are not live camera identities."""
    from scripts.catalog_metrics import match
    result={'DS02':[],'DS03':[]}
    seen=set()
    def add(code,vendor,model,fw,cve,scope):
        if not all(norm(x) for x in (vendor,model,fw)) or str(fw).strip() in ('*','-'):
            return
        key=(code,str(vendor),str(model),str(fw))
        if key in seen or len(result[code])>=5:return
        seen.add(key)
        result[code].append(dict(Hang=vendor,Model=model,Firmware=fw,CVE=cve,Dieu_kien=scope))
    directory=Path.home()/'Downloads/CSAF-develop/CSAF-develop/csaf_files'
    for check in sorted(directory.rglob('*.json.sha512')):
        data=check.with_suffix('').read_bytes()
        if hashlib.sha512(data).hexdigest()!=check.read_text('utf-8-sig').split()[0].lower():continue
        doc=json.loads(data)
        products={p.get('product_id'):ctx for ctx,p in branches(doc.get('product_tree',{}).get('branches',[])) if match(json.dumps(ctx,ensure_ascii=False)+' '+str(p.get('name','')))}
        for rec in doc.get('vulnerabilities',[]):
            for pid in rec.get('product_status',{}).get('known_affected',[]):
                if pid in products and rec.get('cve'):
                    ctx=products[pid]
                    add('DS02',ctx.get('vendor'),ctx.get('product_name'),ctx.get('product_version'),rec['cve'],'known_affected')
        if len(result['DS02'])>=5:break
    folder=ROOT/'data/raw/variot'
    state=json.loads((folder/'checkpoint.json').read_text('utf-8-sig'))
    for i in range(1,int(state['page'])+1):
        for rec in json.loads((folder/f'page_{i:06d}.json').read_bytes())['results']:
            for p in (rec.get('affected_products') or {}).get('data',[]):
                if rec.get('cve') and match(json.dumps(p,ensure_ascii=False)) and p.get('scope')=='eq':
                    add('DS03',p.get('vendor'),p.get('model'),p.get('version'),rec['cve'],'eq')
        if len(result['DS03'])>=5:break
    return result
