"""Join existing decisions to source provenance. No device communication."""
from pathlib import Path
import json,hashlib
import pandas as pd
root=Path(__file__).resolve().parent
folder=root/'data/current/catalogs'
register=root/'results/study_v3/camera_queue.csv'
def identity_text(value):
    text='' if pd.isna(value) else str(value).strip()
    return '' if text.casefold() in {'—','unknown','n/a','-','nan','none','null'} else text

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read_index(code):
    item=json.loads((folder/(code+'_review_index.json')).read_text('utf8'))
    if item['source']!=code or item['summary_sha']!=sha(folder/(code+'.json')) or item['queue_sha']!=sha(register):
        raise ValueError('Stale register')
    return item
def lookup(code,r,approved):
    empty=approved.iloc[:0]
    if not r.verified:return 'Chưa đối chiếu · Không xác nhận được định danh ONVIF.',empty
    try:
        index=read_index(code)
    except (ValueError,KeyError,OSError):
        return 'Chưa đối chiếu · Cần cập nhật chỉ mục nguồn.',empty
    q=pd.read_csv(register,keep_default_na=False,dtype=str)
    for key in ['camera_id','manufacturer','model','firmware']:
        value=identity_text(getattr(r,key)).casefold()
        if not value:return 'Thiếu thông tin định danh.',empty
        q=q[q[key].str.strip().str.casefold().eq(value)]
    if q.empty:return 'Chưa có hồ sơ đúng định danh và phiên bản vừa đọc.',empty
    valid=q[q.decision.isin(['APPLICABLE','NOT_APPLICABLE']) & q.reason.str.strip().ne('') & q.evidence_url.str.startswith('https://')]
    seen=valid[valid.cve_id.isin(index['covered'])]
    a=approved[approved.camera_id.eq(r.camera_id)&approved.cve_id.isin(seen.loc[seen.decision.eq('APPLICABLE'),'cve_id'])].copy()
    if not a.empty:return '',a
    if code=='DS01':
        pending=len(q)-len(seen)
        if seen.empty:return f'Chưa thể kết luận · {pending} hồ sơ chờ xác minh.',empty
        return f'Hiện chưa phát hiện trong {len(seen)} hồ sơ đã đối chiếu · {pending} hồ sơ chờ xác minh.',empty
    suffix=' · Nguồn tải một phần' if index['partial'] else ''
    if valid.empty:return 'Chưa có quyết định đủ căn cứ để kiểm tra chéo'+suffix,empty
    if seen.empty:return f'Không tìm thấy mã nào trong {len(valid)} mã đã duyệt khi đối chiếu với nguồn này'+suffix,empty
    return f'Hiện chưa phát hiện CVE áp dụng trong các mã đã duyệt · {len(seen)}/{len(valid)} mã có trong nguồn'+suffix,empty
