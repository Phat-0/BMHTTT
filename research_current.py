"""Descriptive comparison of current camera candidate catalogs, not prediction validation."""
from pathlib import Path
import sys,json
from itertools import combinations
import pandas as pd
root=Path(__file__).resolve().parent
sys.path.insert(0,str(root/'scripts'))
from catalog_metrics import dataset

def analyze():
    epss=pd.read_csv(root/'data/raw/epss/epss_scores-current.csv.gz',comment='#',usecols=['cve','epss']).set_index('cve').epss.to_dict()
    kev={v['cveID'] for v in json.loads((root/'data/raw/kev/known_exploited_vulnerabilities.json').read_bytes())['vulnerabilities']}
    rows=[]
    metadata={}
    for code in ('DS01','DS02','DS03'):
        scores,chosen,meta=dataset(code)
        metadata[code]=meta
        for cve in sorted(chosen):
            rows.append(dict(dataset=code,CVE=cve,year=int(cve.split('-')[1]),CVSS=max(scores[cve])[1] if scores[cve] else None,EPSS=epss.get(cve),KEV=int(cve in kev)))
    return pd.DataFrame(rows,columns=['dataset','CVE','year','CVSS','EPSS','KEV']),metadata

def compare(frame,k):
    d=frame.dropna(subset=['CVSS','EPSS','KEV']).copy()
    d=d[d.CVSS.between(0,10)&d.EPSS.between(0,1)]
    d['M01']=d.CVSS
    d['M02']=d.EPSS
    d['M03']=d.KEV
    d['M04']=(d.CVSS*d.EPSS).round(12)
    methods=['M01','M02','M03','M04','M05-B']
    tuples=list(zip(d.KEV,d.EPSS,d.CVSS))
    order={v:i for i,v in enumerate(sorted(set(tuples)))}
    d['M05-B']=[order[v] for v in tuples]
    ranks=d[methods].rank(ascending=False,method='min')
    top={m:set(d.loc[ranks[m]<=k,'CVE']) for m in methods}
    pairs=[]
    for a,b in combinations(methods,2):
        union=top[a]|top[b]
        pairs.append({'A':a,'B':b,'Giao':len(top[a]&top[b]),'Jaccard':len(top[a]&top[b])/len(union) if union else None,'Spearman':d[a].rank().corr(d[b].rank()) if min(d[a].nunique(),d[b].nunique())>1 else None})
    return pd.concat([d[['CVE','CVSS','EPSS','KEV']],ranks],axis=1),pd.DataFrame(pairs),pd.DataFrame({'Phương pháp':methods,'Số CVE trong Top-K (giữ đồng hạng)':[len(top[m]) for m in methods]})

def papers():
    p=pd.read_csv(root/'references/current/literature_comparison.csv',keep_default_na=False)
    keys=[f'P{i:02d}' for i in range(13)]
    p=p.set_index('id').loc[keys].reset_index()
    details=[
      ('Thống kê mức nghiêm trọng CVSS và đọc định danh mô phỏng','Chưa đánh giá quy định tại Úc hoặc kiểm chứng trên thiết bị vật lý'),
      ('Ghi nhận phiên bản firmware do ONVIF trả về','Không phân tích hệ thống tệp hay thành phần nhúng'),
      ('Phân nhóm mức nghiêm trọng của CVE camera','Phạm vi hẹp hơn kiến trúc giám sát đầu cuối'),
      ('Kiểm tra định danh trong phòng mô phỏng','Không kiểm thử xâm nhập hoặc đo khả năng khai thác'),
      ('Tổng hợp bản ghi KEV trong các tập ứng viên','Không có nhật ký honeypot đa địa điểm'),
      ('Ghi nhận phản hồi ONVIF của sáu camera','Chưa thu thập nhật ký pháp chứng'),
      ('Quan sát thông tin thiết bị trong môi trường cục bộ','Không đánh giá hành vi kết nối vô tuyến'),
      ('So sánh thông tin các danh mục công bố','Không triển khai hệ thống đánh lừa hoặc MISP'),
      ('Đo số mã CVE giao nhau giữa ba nguồn','Không đo tổn thất tài chính hoặc phơi nhiễm Internet'),
      ('Phân tích dữ liệu công bố và thứ hạng','Không kiểm thử đa giao thức để tìm lỗi mới'),
      ('Tổng hợp có cấu trúc 13 công trình','Không thực hiện đầy đủ quy trình PRISMA'),
      ('So sánh M01 theo CVSS với M02 theo EPSS và M04 kết hợp','Chưa kiểm định dự báo theo thời gian hoặc huấn luyện lại mô hình'),
      ('Dùng điểm EPSS công bố trong M02, M04 và M05-B','Dùng một ảnh chụp dữ liệu, chưa đo hiệu quả theo ngày')]
    p['implemented'],p['difference']=zip(*details)
    return p[['id','title','doi','methodology','implemented','difference','limitations','evidence']].rename(columns={'methodology':'original_method','limitations':'paper_limitations'})

def conclusion(ranks,pairs,k):
    if ranks.empty:return 'Không đủ chỉ số để xếp hạng.'
    b='M05-B'
    changes=[]
    for a in ['M01','M02','M03','M04']:
        delta=(ranks[b]-ranks[a]).abs()
        changes.append(f'{a} ({int(delta.gt(0).sum())} mã đổi hạng, lệch trung bình {delta.mean():.2f} bậc)')
    row=pairs[(pairs.A=='M02') & (pairs.B==b)].iloc[0]
    rho='không xác định' if pd.isna(row.Spearman) else f'{row.Spearman:.7f}'
    return (f'Trên {len(ranks)} CVE đủ điểm, M05-B so với '+', '.join(changes)+'. '
            f'Ở K={k}, M02 và M05-B có {int(row.Giao)} mã chung, Jaccard {row.Jaccard:.1%}. '
            f'Spearman toàn bảng của hai phương pháp là {rho}. '
            'Chưa có nhãn độc lập để kết luận M05-B hiệu quả hơn.')

def render():
    import streamlit as st
    head,action=st.columns([5,1],vertical_alignment='center')
    head.title('Nghiên cứu và so sánh phương pháp')
    
    @st.cache_data(ttl=300,show_spinner='Đang tự động tính kết quả nghiên cứu…')
    def cached_analysis(signature):
        return analyze()
    files=[root/'data/raw/variot/checkpoint.json',root/'data/current/catalogs/DS02.json',root/'data/current/catalogs/DS03.json',root/'scripts/catalog_metrics.py']
    signature=tuple((str(f),f.stat().st_mtime_ns if f.exists() else 0) for f in files)
    if action.button('Làm mới dữ liệu',key='refresh_study'):
        cached_analysis.clear()
    try:
        d,meta=cached_analysis(signature)
    except (OSError,ValueError,KeyError,AssertionError) as e:
        st.error(str(e))
        return
    for col,code in zip(st.columns(3),['DS01','DS02','DS03']):
        col.metric(code+' · CVE ứng viên',int(d.dataset.eq(code).sum()))
    if meta['DS03'].get('incomplete'):
        st.warning(f"VARIoT mới đọc {meta['DS03']['rows']}/{meta['DS03']['reported']} dòng.")
    st.subheader('Thống kê ứng viên theo hướng P00')
    summary=d.groupby('dataset').agg(CVE=('CVE','size'),CVSS_co_diem=('CVSS','count'),EPSS_co_diem=('EPSS','count'),KEV=('KEV','sum')).reindex(['DS01','DS02','DS03'],fill_value=0)
    with st.container(border=True):
        st.dataframe(summary,width='stretch')
    bands=pd.cut(d.CVSS,[-0.1,0,3.9,6.9,8.9,10],labels=['None','Low','Medium','High','Critical']).astype('object').fillna('Thiếu CVSS 3.x')
    a,b=st.columns(2)
    with a:
        with st.container(border=True):
            st.markdown('**Độ phủ chỉ số**')
            st.bar_chart(summary[['CVE','CVSS_co_diem','EPSS_co_diem']])
    with b:
        with st.container(border=True):
            st.markdown('**Mức độ nghiêm trọng**')
            st.bar_chart(pd.crosstab(d.dataset,bands))
    with st.container(border=True):
        st.markdown('**Phân bố theo năm CVE**')
        st.line_chart(pd.crosstab(d.year,d.dataset))
    st.write('Năm lấy từ mã CVE, không phải ngày công bố. Chỉ dùng CVSS 3.x để đồng nhất phiên bản chính.')
    sets={c:set(d.loc[d.dataset.eq(c),'CVE']) for c in ['DS01','DS02','DS03']}
    st.dataframe(pd.DataFrame([{'A':a,'B':b,'CVE chung':len(sets[a]&sets[b])} for a,b in combinations(sets,2)]),hide_index=True)
    st.subheader('So sánh năm phương pháp')
    st.write('M01 dùng CVSS, M02 dùng EPSS, M03 dùng KEV, M04 dùng CVSS × EPSS. M05-B ưu tiên KEV, sau đó EPSS và cuối cùng CVSS theo thứ tự giảm dần.')
    a,b=st.columns(2)
    code=a.selectbox('Dataset nghiên cứu',list(sets))
    k=b.slider('Ngưỡng hạng K',1,50,10)
    ranks,pairs,counts=compare(d[d.dataset.eq(code)],k)
    st.write(f'{len(ranks)}/{len(sets[code])} CVE đủ CVSS 3.x và EPSS. KEV là trạng thái trong snapshot, không phải nhãn dự báo.')
    if ranks.empty:
        st.warning('Không đủ chỉ số để so sánh.')
    else:
        st.dataframe(ranks,hide_index=True)
        st.bar_chart(counts.set_index('Phương pháp'))
        st.markdown('**Mức độ tương đồng giữa các phương pháp**')
        import altair as alt
        for panel,metric in zip(st.columns(2),['Jaccard','Spearman']):
            methods=['M01','M02','M03','M04','M05-B']
            mirrored=pd.concat([pairs,pairs.rename(columns={'A':'B','B':'A'})],ignore_index=True)
            diagonal=pd.DataFrame({'A':methods,'B':methods,metric:[1.0 if metric=='Jaccard' or ranks[m].nunique()>1 else None for m in methods]})
            heat=pd.concat([mirrored,diagonal],ignore_index=True)
            chart=alt.Chart(heat).mark_rect().encode(x=alt.X('A:N',sort=methods,title=None),y=alt.Y('B:N',sort=methods,title=None),color=alt.Color(metric+':Q',scale=alt.Scale(domain=[0,1] if metric=='Jaccard' else [-1,1],scheme='tealblues')),tooltip=['A','B',metric])
            with panel:
                with st.container(border=True):
                    st.altair_chart(chart.properties(height=240,title=metric),width='stretch')
        st.dataframe(pairs,hide_index=True)
        st.markdown('**Nhận xét từ dữ liệu hiện tại**')
        st.write(conclusion(ranks,pairs,k))
        if k>=len(ranks):
            st.warning('K bao phủ toàn bộ mẫu. Jaccard bằng 1 ở đây không cho thấy thứ tự giống nhau.')
    st.write('Top-K giữ đồng hạng ở biên nên có thể vượt K. Spearman để trống khi điểm không biến thiên. DS02 và DS03 lọc theo từ khóa, các tập có thể trùng CVE.')
    st.subheader('Đối chiếu với 13 công trình')
    st.write('P00 là cơ sở nghiên cứu camera. P11 và P12 là cơ sở sử dụng EPSS. M04 và M05-B là quy tắc thử nghiệm của dự án.')
    st.dataframe(papers().rename(columns={'id':'Mã','title':'Công trình','original_method':'Phương pháp gốc','implemented':'Đã thực hiện','difference':'Khác biệt và giới hạn dự án','paper_limitations':'Hạn chế bài gốc','evidence':'Vị trí bằng chứng'}),hide_index=True,width='stretch')
