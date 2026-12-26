from pathlib import Path
import json
import pandas as pd
folder=Path(__file__).resolve().parent/'data/current/catalogs'
names={'DS01':'Camera CCTV','DS02':'CISA CSAF','DS03':'VARIoT'}
def load(code):
    return json.loads((folder/f'{code}.json').read_text('utf8'))
def frame(code):
    obj=load(code)
    def format_value(v):
        if v is None:return '—'
        return f'{v:,}'.replace(',','.') if isinstance(v,int) else str(v).replace('.',',')
    values={'Toàn tập đã đọc':{k:format_value(v) for k,v in obj['all'].items()}}
    if code!='DS01':values['Qua lọc từ khóa']={k:format_value(v) for k,v in obj['filtered'].items()}
    return pd.DataFrame(values).rename_axis('Chỉ số')
def catalog_matrix():
    import hashlib
    index=json.loads((folder/'all_cve_ids.json').read_bytes())
    ids={}
    for code in names:
        raw=(folder/(code+'.json')).read_bytes()
        ids[code]=set(index[code]['ids'])
        if hashlib.sha256(raw).hexdigest()!=index[code]['summary'] or len(ids[code])!=json.loads(raw)['all']['Số lỗi (CVE riêng biệt)']:
            raise ValueError(code)
    keys=sorted(set.union(*ids.values()),reverse=True)
    result=pd.DataFrame(index=pd.Index(keys,name='CVE'))
    for code in names:
        absent='Chưa thấy trong phần đã tải' if load(code)['meta'].get('incomplete') else 'Không thấy'
        result[code]=['Có' if key in ids[code] else absent for key in keys]
    return result

def display():
    import streamlit as st
    for col,(code,name) in zip(st.columns(3),names.items()):
        obj=load(code)
        with col:
            st.metric(code+' · '+name,obj['all']['Số lỗi (CVE riêng biệt)'])
            st.markdown(f"**Ứng viên: {obj['filtered']['Số lỗi (CVE riêng biệt)']}**")
    st.subheader('Tra cứu CVE trong ba nguồn')
    try:
        matrix=catalog_matrix()
    except (OSError,KeyError,TypeError,ValueError):
        st.error('Cần tạo lại chỉ mục bằng scripts/build_catalog_ids.py.')
    else:
        a,b=st.columns([2,1])
        term=a.text_input('Mã CVE',key='catalog_term',placeholder='Nhập mã đầy đủ hoặc một phần mã').strip().upper()
        source=b.selectbox('Nguồn chứa mã',['Tất cả',*names],key='catalog_source')
        selected=matrix[matrix.index.str.contains(term,regex=False)] if term else matrix
        if source in names:
            selected=selected[selected[source].eq('Có')]
        if selected.empty:
            st.info('Không tìm thấy mã trong dữ liệu đã tải với bộ lọc này.')
        else:
            pages=(len(selected)+24)//25
            page=st.number_input('Trang',1,pages,1,key=f'catalog_page_{source}_{term}') if pages>1 else 1
            st.table(selected.iloc[(page-1)*25:page*25])
    st.subheader('Số lỗi và chỉ số theo dataset')
    tables=[]
    tabs=st.tabs([code+' · '+name for code,name in names.items()])
    for tab,(code,name) in zip(tabs,names.items()):
        obj=load(code)
        meta=obj['meta']
        label=f'{code} · {name}'
        if code=='DS03' and meta['incomplete']:
            label+=f" · Đã tải {meta['rows']:,}/{meta['reported']:,} dòng".replace(',','.')
        f=frame(code)
        with tab:
            st.markdown('#### '+label)
            st.dataframe(f,width='stretch',height=322)
        tables.append(f.reset_index().assign(dataset=code))
    return pd.concat(tables,ignore_index=True)
