"""Read-only presentation of published DS01 records. No device matching."""
import json,re
import pandas as pd
import streamlit as st

def catalog(folder):
    return pd.read_csv(folder/'DS01.csv',dtype=str,keep_default_na=False,usecols=['cve_id','configurations','evidence_url']).set_index('cve_id')

def display_version(m,parts):
    v=parts[5]
    limits=[]
    for key,op in [('versionStartIncluding','≥'),('versionStartExcluding','>'),('versionEndIncluding','≤'),('versionEndExcluding','<')]:
        if key in m:limits.append(op+' '+m[key])
    if v not in ('*','-'):limits.insert(0,'= '+v)
    if parts[6] not in ('*','-'):limits.append('Cập nhật '+parts[6])
    return ' và '.join(limits) or ('Không áp dụng' if v=='-' else 'Không giới hạn trong CPE này')

def rows(configs):
    for i,c in enumerate(configs,1):
        for j,node in enumerate(c['nodes'],1):
            for m in node['cpeMatch']:
                parts=re.split(r'(?<!\\):',m['criteria'])
                if len(parts)!=13:raise ValueError('CPE không đúng định dạng')
                vendor,product=parts[3:5]
                product=re.sub(r'\\(.)',r'\1',product)
                kind={'h':'Phần cứng','a':'Ứng dụng','o':'Hệ điều hành'}.get(parts[2],'Khác')
                if product.endswith('_firmware'):kind='Firmware'
                yield {'Cấu hình':i,'Nhóm':j,'Vai trò':'Bị ảnh hưởng' if m['vulnerable'] else 'Điều kiện đi kèm',
                    'Hãng theo NVD':vendor,'Sản phẩm theo CPE':product,'Loại':kind,'Phiên bản':display_version(m,parts),
                    'Giữa nhóm':c.get('operator','—'),'Trong nhóm':node['operator'],'Phủ định':'Có' if node.get('negate') or c.get('negate') else 'Không','CPE gốc':m['criteria']}

def render(folder):
    a=catalog(folder)
    st.subheader('NVD công bố sản phẩm và phiên bản nào?')
    st.caption('DS01 · Bản lưu tại dự án. Tên sản phẩm dùng ký hiệu CPE của NVD. Đây là thông tin công bố, chưa phải kết luận cho camera đang sử dụng.')
    n=a.configurations.map(json.loads).map(bool).sum()
    st.write(f'{len(a)} hồ sơ  ·  {n} có cấu hình  ·  {len(a)-n} thiếu cấu hình')
    options=sorted(a.index)
    code=st.selectbox('Gõ hoặc chọn mã CVE',options,index=options.index('CVE-2013-4975'),key='nvd_reference')
    entry=a.loc[code]
    st.link_button('Mở hồ sơ gốc trên NVD',entry.evidence_url)
    configs=json.loads(entry.configurations)
    if not configs:
        st.warning('Bản lưu thiếu cấu hình. Chưa xác định được model hoặc firmware từ trường này. Xem Description và References trong hồ sơ gốc.')
        return
    data=pd.DataFrame(rows(configs))
    st.markdown('**Sản phẩm được NVD đánh dấu bị ảnh hưởng**')
    fields=['Cấu hình','Nhóm','Hãng theo NVD','Sản phẩm theo CPE','Loại','Phiên bản']
    impacted=data['Vai trò'].eq('Bị ảnh hưởng')
    st.dataframe(data.loc[impacted,fields],hide_index=True)
    if (~impacted).any():
        st.markdown('**Điều kiện đi kèm**')
        st.caption('Đối chiếu theo cùng số cấu hình. Các dòng này mô tả môi trường hoặc phần cứng cần xét cùng sản phẩm bên trên.')
        st.dataframe(data.loc[~impacted,fields],hide_index=True)
    st.caption('= đúng phiên bản · < trước phiên bản · ≤ đến và gồm phiên bản · ≥ từ phiên bản đó. Một hồ sơ có thể có nhiều cấu hình thay thế.')
    with st.expander('Xem logic AND / OR và chuỗi CPE gốc'):
        st.write('AND yêu cầu đủ các điều kiện. OR yêu cầu ít nhất một. Xem cả điều kiện phủ định và các thuộc tính khác trong bản gốc.')
        st.dataframe(data[['Cấu hình','Nhóm','Vai trò','Giữa nhóm','Trong nhóm','Phủ định','CPE gốc']],hide_index=True)
