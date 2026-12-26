"""Read the six local simulator check results and previously reviewed evidence only."""
from pathlib import Path
import pandas as pd
from review_sources import identity_text
import sys,subprocess,json
from datetime import datetime
root=Path(__file__).resolve().parent
scans=root/'results/scans'
def run_local(video=False):
    py=Path.home()/'.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe' if video else root/'.venv/Scripts/python.exe'
    script=root/'scripts'/('rtsp_read.py' if video else 'onvif_read.py')
    proc=subprocess.run([str(py),'-B',str(script)],cwd=root,timeout=260 if video else 80,capture_output=True,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if proc.returncode:raise RuntimeError('Không hoàn tất phép đo. Kiểm tra ONVIFSim và môi trường Python.')
def latest(prefix,n):
    f=max(scans.glob(prefix+'_read_????????_??????.csv'))
    a=pd.read_csv(f)
    if len(a)!=n:raise ValueError('Tệp mới nhất chưa đủ dòng.')
    return a,datetime.strptime(f.stem.split('_read_')[1],'%Y%m%d_%H%M%S').strftime('%d/%m/%Y %H:%M:%S')
def results():
    cam=pd.read_json(scans/'camera_inventory.json')[['camera_id','manufacturer','model','firmware','onvif_port']]
    on,t=latest('onvif',6)
    rt,u=latest('rtsp',12)
    if set(rt.camera_id)!=set(cam.camera_id) or rt.duplicated(['camera_id','trial']).any() or set(rt.trial)!={1,2}:raise ValueError('Sai danh sách lượt đo.')
    rt['ok']=rt['pass'].eq(True)&rt.closed.eq(True)&rt.exit_code.astype(str).eq('0')&rt.frames.eq(75)
    checks=rt.groupby('camera_id').agg(rtsp=('ok','sum'),frames=('frames','sum'),ms=('first_ms','median'))
    d=cam.merge(on,on=['camera_id','onvif_port'],validate='1:1').join(checks,on='camera_id')
    if len(d)!=6:raise ValueError('Hồ sơ và định danh không khớp.')
    d['verified']=d.response.eq('OK')&d.identity_matches.eq(True)
    return d,t,u
def evidence(batch=None):
    d,t,u=results() if batch is None else batch
    v=root/'results/study_v3'
    q=pd.read_csv(v/'camera_queue.csv',dtype=str,keep_default_na=False)
    ds=pd.read_csv(v/'DS01.csv',usecols=['cve_id','cvss_score','epss_score','kev_status','evidence_url','description','cvss_version'])
    if q.duplicated(['camera_id','cve_id']).any() or not set(q.cve_id)<=set(ds.cve_id):raise ValueError('Sai khóa hồ sơ.')
    q=q.merge(d.loc[d.verified,['camera_id','manufacturer','model','firmware']],on=['camera_id','manufacturer','model','firmware'],validate='m:1')
    groups=q.groupby(['camera_id','decision']).size().unstack(fill_value=0)
    d=d.join(groups.reindex(columns=['APPLICABLE','UNKNOWN','NOT_APPLICABLE'],fill_value=0),on='camera_id')
    approved=q[q.decision.eq('APPLICABLE')&q.evidence_url.str.startswith('https://')&q.reason.str.strip().ne('')].merge(ds,on='cve_id',suffixes=['','_nvd'],validate='m:1')
    approved=approved.sort_values(['kev_status','epss_score','cvss_score'],ascending=False)
    d['approved']=d.camera_id.map(approved.camera_id.value_counts()).fillna(0).astype(int)
    def action(r):
        if not r.verified:return 'Kiểm tra định danh'
        if r.rtsp!=2:return 'Kiểm tra luồng hình'
        if r.approved:return 'Xem kế hoạch khắc phục'
        return 'Chờ xác minh CVE'
    d['action']=d.apply(action,axis=1)
    return d,t,u,approved
def export():
    d,t,u,ap=evidence()
    out=root/'results/camera_dashboard'
    out.mkdir(exist_ok=True)
    d['onvif_time']=t
    d['rtsp_time']=u
    d.to_csv(out/'latest.csv',encoding='utf-8-sig',index=False)
    print(t,u)
    print(d[['camera_id','verified','rtsp','frames','ms','UNKNOWN','NOT_APPLICABLE','approved']].to_string(index=False))
if __name__=='__main__':export()

def measure(camera):
    from statistics import median
    if camera not in {f'CAM{i:02d}' for i in range(1,7)}:
        raise ValueError('Chỉ hỗ trợ sáu camera mô phỏng.')
    def call(py,script):
        try:
            p=subprocess.run([str(py),'-B',str(root/'scripts'/script),camera],cwd=root,
                capture_output=True,timeout=20,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            if p.returncode==0:return json.loads(p.stdout)
        except (OSError,subprocess.TimeoutExpired,ValueError):pass
        return {}
    identity=call(root/'.venv/Scripts/python.exe','read_one_local.py')
    if identity.get('camera_id')!=camera:identity={}
    py=Path.home()/'.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
    tests=[call(py,'video_one_local.py') for _ in range(2)]
    times=[a['first_ms'] for a in tests if a.get('first_ms') is not None]
    return dict(camera_id=camera,identity=identity,rtsp=sum(a.get('closed')==True and a.get('frames')==75 for a in tests),
                frames=sum(a.get('frames',0) for a in tests),ms=median(times) if times else None,
                time=datetime.now().strftime('%d/%m/%Y %H:%M:%S'))

def changes(baseline,info):
    if info.get('response')!='OK':return []
    fields={'manufacturer':'Hãng','model':'Model','firmware':'Firmware'}
    return [(label,str(baseline[k]),str(info.get(k) or 'Không có dữ liệu')) for k,label in fields.items()
            if str(baseline[k]).strip().casefold()!=str(info.get(k) or '').strip().casefold()]

def registered_profile(camera,info):
    from review_sources import register
    fields=['manufacturer','model','firmware']
    if info.get('response')!='OK':
        return None,'Chưa đối chiếu · Không đọc được ONVIF.'
    values=[identity_text(info.get(k)).casefold() for k in fields]
    if not all(values):
        return None,'Thiếu hãng, model hoặc firmware trong phản hồi ONVIF.'
    q=pd.read_csv(register,usecols=['camera_id',*fields],dtype=str,keep_default_na=False).drop_duplicates()
    for k,v in zip(fields,values):
        q=q[q[k].str.strip().str.casefold().eq(v)]
        if q.empty:
            return None,('Có hãng và model trong sổ đối chiếu · Chưa có firmware vừa đọc.' if k=='firmware'
                         else 'Chưa có cặp hãng và model này trong sổ đối chiếu.')
    own=q[q.camera_id.eq(camera)]
    if own.empty:
        return None,'Có hồ sơ trùng hãng, model và firmware ở '+', '.join(sorted(q.camera_id.unique()))+' · Chưa có kết luận riêng cho '+camera+'.'
    return own.iloc[0],'Đã nhận diện '+camera+' · Xem kết quả CVE theo từng nguồn bên dưới.'

def saved_profiles(inventory):
    path=scans/'saved_camera_profiles.json'
    if path.exists():
        return json.loads(path.read_text(encoding='utf-8'))
    return inventory.to_dict('records')

def save_profiles(records):
    path=scans/'saved_camera_profiles.json'
    temp=path.with_suffix('.tmp')
    temp.write_text(json.dumps(records,ensure_ascii=False,indent=2),encoding='utf-8')
    temp.replace(path)

def inventory_search(records):
    import streamlit as st
    with st.container(border=True):
        st.subheader(f'Hồ sơ camera đã lưu · {len(records)}')
        query=st.text_input('Tìm hồ sơ camera',key='saved_camera_search',placeholder='Tên camera, hãng, model hoặc firmware').strip().casefold()
        hits=[r for r in records if all(term in ' '.join(str(r.get(k,'')) for k in ['camera_id','manufacturer','model','firmware']).casefold() for term in query.split())]
        if not hits:
            st.info('Không tìm thấy hồ sơ phù hợp.')
        for start in range(0,len(hits),3):
            for tile,record in zip(st.columns(3),hits[start:start+3]):
                cid=record['camera_id']
                with tile:
                    with st.container(border=True,key='profile_tile_'+cid):
                        col,delete=st.columns([4,1],vertical_alignment='center')
                        with col:
                            if st.button(f"📷 {cid} · {record['manufacturer']}",key='saved_profile_'+cid,width='stretch',type='primary' if st.session_state.get('camera_focus')==cid and st.session_state.get('camera_display_mode')=='saved' else 'secondary'):
                                st.session_state['camera_focus']=cid
                                st.session_state['camera_display_mode']='saved'
                        with delete:
                            with st.popover('🗑',help='Xóa hồ sơ '+cid):
                                st.write('Xóa hồ sơ '+cid+'?')
                                if st.button('Xác nhận xóa',key='delete_profile_'+cid,type='primary'):
                                    save_profiles([r for r in records if r['camera_id']!=cid])
                                    if st.session_state.get('camera_focus')==cid:
                                        st.session_state['camera_display_mode']='idle'
                                    st.rerun()
                        st.caption(str(record.get('model','—')))


def render():
    import streamlit as st
    from html import escape
    from catalog_view import names
    d=pd.read_json(scans/'camera_inventory.json')[['camera_id','manufacturer','model','firmware','onvif_port']]
    options={r.camera_id:f'{r.camera_id}  ·  {r.manufacturer}  ·  {r.model}' for r in d.itertuples()}
    records=saved_profiles(d)
    saved={r['camera_id']:r for r in records}
    st.title('Kiểm tra camera')
    fields=[('Hãng','manufacturer'),('Model','model'),('Firmware','firmware')]
    inventory_search(records)
    a,b=st.columns([3,1],vertical_alignment='bottom')
    camera=a.selectbox('Camera trong ONVIFSim',list(options),format_func=options.get,key='camera_focus',on_change=lambda:st.session_state.update(camera_display_mode='idle'))
    if b.button('Quét camera',type='primary',key='scan_selected',width='stretch'):
        st.session_state['camera_display_mode']='live'
        st.session_state.pop('scan_'+camera,None)
        with st.spinner(f'{camera} · Đọc ONVIF và kiểm tra hai lượt video…'):
            st.session_state['scan_'+camera]=measure(camera)
    mode=st.session_state.get('camera_display_mode','idle')
    fresh=st.session_state.get('scan_'+camera) if mode=='live' else None
    if mode=='saved':
        info=dict(saved.get(camera,{}))
        status='Hồ sơ đã lưu'
    elif fresh:
        info=dict(fresh.get('identity') or {})
        if info.get('camera_id')!=camera or info.get('response')!='OK':
            info={}
        status='Camera vừa quét' if info else 'Không đọc được ONVIF'
    else:
        return
    for _,k in fields:
        info[k]=identity_text(info.get(k))
    missing_fields=[label for label,k in fields if not info[k]]
    cells=''.join(f'<div><small>{label}</small><b>{escape(str(info.get(k) or "—"))}</b></div>' for label,k in fields)
    st.html(f"""<section class="camBox"><div class="camTitle"><strong>{camera}</strong><span>{status}</span></div>
    <div class="camValues">{cells}</div></section>""")
    if fresh and not missing_fields:
        if st.button('Cập nhật hồ sơ' if camera in saved else 'Lưu hồ sơ mới',key='save_current_profile'):
            record={'camera_id':camera,**{k:info[k] for _,k in fields},'onvif_port':int(d.loc[d.camera_id.eq(camera),'onvif_port'].iloc[0]),'saved_at':fresh['time']}
            save_profiles([r for r in records if r['camera_id']!=camera]+[record])
            st.rerun()
    if fresh and fresh['rtsp']!=2:
        st.warning('Chưa đạt hai lượt phát hình. Kiểm tra nguồn video trước khi đo lại.')
    st.subheader('Tra cứu dataset theo định danh camera · CVE ứng viên')
    if not missing_fields:
        from product_lookup import lookup
        signature=('display_v3',camera,mode,fresh['time'] if fresh else info.get('saved_at',''),info['manufacturer'],info['model'],info['firmware'])
        if st.session_state.get('product_lookup_signature')!=signature:
            with st.spinner('Đang tra cứu dữ liệu ngoại tuyến…'):
                st.session_state['product_lookup_result']=lookup(info['manufacturer'],info['model'],info['firmware'])
                st.session_state['product_lookup_signature']=signature
        for code, result in st.session_state['product_lookup_result'].items():
            st.markdown(f'**{code} / {names.get(code,code)}**')
            if result['error']:
                st.warning('Không đọc đủ nguồn: '+result['error'])
            elif result['rows']:
                table=pd.DataFrame(result['rows'])

                visible=table.drop(columns=['Điều kiện nguồn','Tệp nguồn'],errors='ignore').copy()
                visible.insert(2,'Firmware camera',info['firmware'])
                visible=visible.rename(columns={'Firmware công bố':'Phiên bản được nguồn công bố'})
                visible['Kết quả tra cứu']=visible['Kết quả tra cứu'].replace({
                    'Khớp model · cần xác minh điều kiện phiên bản':'Cần đối chiếu phiên bản',
                    'Khớp model · cần xác minh firmware':'Chưa xác định ảnh hưởng'})
                if 'EPSS' in visible:
                    visible['EPSS']=pd.to_numeric(visible['EPSS'],errors='coerce').map(lambda x:f'{x:.2%}' if pd.notna(x) else '—')
                st.dataframe(visible,hide_index=True,column_config={'Nguồn':st.column_config.LinkColumn('Nguồn',display_text='Xem CVE')})
                with st.expander('Xem dữ liệu nguồn chi tiết'):
                    st.dataframe(table,hide_index=True)
                st.download_button('Tải tra cứu '+code,table.to_csv(index=False).encode('utf-8-sig'),
                                   camera+'_'+code+'_lookup.csv','text/csv',key='lookup_'+code)
            else:
                st.info('Không tìm thấy model trong dữ liệu.')

        research_methods(st.session_state['product_lookup_result'])
    else:
        st.info('Cần đủ hãng, model và firmware để tra cứu.')


def research_methods(results):
    import streamlit as st
    from decimal import Decimal, InvalidOperation
    st.subheader('So sánh 5 phương pháp nghiên cứu')
    st.markdown('M01: CVSS · M02: EPSS · M03: KEV · M04: CVSS × EPSS · M05-B: KEV → EPSS → CVSS')
    st.info('M05-B là phương án thử nghiệm xếp hạng ứng viên, chưa xác minh phạm vi ảnh hưởng và chưa chứng minh hiệu quả vượt trội.')
    def number(value,limit):
        try:
            n=Decimal(str(value))
            return n if n.is_finite() and 0<=n<=limit else None
        except (InvalidOperation,ValueError):
            return None
    for code,result in results.items():
        st.markdown('**'+code+'**')
        if result['error']:
            st.warning('Không đọc đủ nguồn để so sánh.')
            continue
        rows={}
        for r in result['rows']:
            key=r['CVE']
            values=(number(r.get('CVSS'),10),number(r.get('EPSS'),1),{'Có':1,'Chưa ghi nhận':0}.get(r.get('KEV')))
            rows.setdefault(key,set()).add(values)
        if not rows:
            st.info('Không tìm thấy model trong dữ liệu.')
            continue
        complete={k:next(iter(v)) for k,v in rows.items() if len(v)==1 and all(x is not None for x in next(iter(v)))}
        if not complete:
            st.info('Chưa đủ CVSS, EPSS và KEV nhất quán để so sánh 5 phương pháp.')
            continue
        scores={m:{} for m in ['M01','M02','M03','M04','M05-B']}
        for k,(x,y,z) in complete.items():
            for m,v in zip(scores,[x,y,z,x*y,(z,y,x)]):
                scores[m][k]=v
        ranks={}
        for m,values in scores.items():
            ordered=sorted(values.values(),reverse=True)
            ranks[m]={k:ordered.index(v)+1 for k,v in values.items()}
        table=pd.DataFrame([{'CVE':k,'CVSS':float(x),'EPSS':f'{y:.2%}','KEV':'Có' if z else 'Chưa ghi nhận',**{m:ranks[m][k] for m in ranks}} for k,(x,y,z) in complete.items()]).sort_values(['M05-B','CVE'])
        st.dataframe(table,hide_index=True)
        if len(complete)<len(rows):
            st.info(f'{len(rows)-len(complete)} CVE thiếu hoặc mâu thuẫn chỉ số, không đưa vào so sánh chung.')
        st.download_button('Tải bảng so sánh '+code,table.to_csv(index=False).encode('utf-8-sig'),code+'_method_ranks.csv','text/csv',key='method_ranks_'+code)

def report_rows(code,r,ap):
    from review_sources import lookup
    message,a=lookup(code,r,ap)
    if message:return pd.DataFrame({'Kết quả':[message]})
    a=a.sort_values(['kev_status','epss_score','cvss_score'],ascending=False)
    cols=['kev_status','epss_score','cvss_score']
    a['Ưu tiên']=pd.Series(list(map(tuple,a[cols].values)),index=a.index).rank(method='min',ascending=False).astype(int)
    a['EPSS']=a.epss_score.map(lambda v:f'{v:.3%}' if pd.notna(v) else '—')
    a['KEV']=a.kev_status.map({1:'Có',0:'Chưa ghi nhận'}).fillna('—')
    return a.rename(columns={'cve_id':'CVE','description':'Mô tả','cvss_version':'Phiên bản CVSS','cvss_score':'CVSS','reason':'Căn cứ','evidence_url':'Nguồn'})[['Ưu tiên','CVE','Mô tả','CVSS','Phiên bản CVSS','EPSS','KEV','Căn cứ','Nguồn']]
    if fresh['rtsp']!=2:st.warning('Chưa đạt hai lượt phát hình. Kiểm tra nguồn video trước khi đo lại.')
    st.subheader('Tra cứu dataset theo định danh ONVIF · CVE ứng viên')
    if online and not missing_fields:
        from product_lookup import lookup
        signature=('display_v2',camera,fresh['time'],info['manufacturer'],info['model'],info['firmware'])
        if st.session_state.get('product_lookup_signature')!=signature:
            with st.spinner('Đang tra cứu dữ liệu ngoại tuyến…'):
                st.session_state['product_lookup_result']=lookup(info['manufacturer'],info['model'],info['firmware'])
                st.session_state['product_lookup_signature']=signature
        for code, result in st.session_state['product_lookup_result'].items():
            st.markdown(f'**{code} / {names.get(code,code)}**')
            if result['error']:
                st.warning('Không đọc đủ nguồn: '+result['error'])
            elif result['rows']:
                table=pd.DataFrame(result['rows'])

                visible=table.drop(columns=['Điều kiện nguồn','Tệp nguồn'],errors='ignore').copy()
                visible.insert(2,'Firmware camera',info['firmware'])
                visible=visible.rename(columns={'Firmware công bố':'Phiên bản được nguồn công bố'})
                visible['Kết quả tra cứu']=visible['Kết quả tra cứu'].replace({
                    'Khớp model · cần xác minh điều kiện phiên bản':'Cần đối chiếu phiên bản',
                    'Khớp model · cần xác minh firmware':'Chưa xác định ảnh hưởng'})
                if 'EPSS' in visible:
                    visible['EPSS']=pd.to_numeric(visible['EPSS'],errors='coerce').map(lambda x:f'{x:.2%}' if pd.notna(x) else '—')
                st.dataframe(visible,hide_index=True,column_config={'Nguồn':st.column_config.LinkColumn('Nguồn',display_text='Xem CVE')})
                with st.expander('Xem dữ liệu nguồn chi tiết'):
                    st.dataframe(table,hide_index=True)
                st.download_button('Tải tra cứu '+code,table.to_csv(index=False).encode('utf-8-sig'),
                                   camera+'_'+code+'_lookup.csv','text/csv',key='lookup_'+code)
            else:
                st.info('Không tìm thấy model trong các trường sản phẩm đã đọc.')

    else:
        st.info('Cần phản hồi ONVIF đủ hãng, model và firmware để tra cứu.')


def report_rows(code,r,ap):
    from review_sources import lookup
    message,a=lookup(code,r,ap)
    if message:return pd.DataFrame({'Kết quả':[message]})
    a=a.sort_values(['kev_status','epss_score','cvss_score'],ascending=False)
    cols=['kev_status','epss_score','cvss_score']
    a['Ưu tiên']=pd.Series(list(map(tuple,a[cols].values)),index=a.index).rank(method='min',ascending=False).astype(int)
    a['EPSS']=a.epss_score.map(lambda v:f'{v:.3%}' if pd.notna(v) else '—')
    a['KEV']=a.kev_status.map({1:'Có',0:'Chưa ghi nhận'}).fillna('—')
    return a.rename(columns={'cve_id':'CVE','description':'Mô tả','cvss_version':'Phiên bản CVSS','cvss_score':'CVSS','reason':'Căn cứ','evidence_url':'Nguồn'})[['Ưu tiên','CVE','Mô tả','CVSS','Phiên bản CVSS','EPSS','KEV','Căn cứ','Nguồn']]

