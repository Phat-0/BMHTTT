"""Offline study dashboard. Start with streamlit run app_current.py."""
from pathlib import Path
import pandas as pd
import streamlit as st

root=Path(__file__).resolve().parent
folder=root/'results/study_v3'
st.set_page_config(page_title='CCTV-Risk · Nghiên cứu',layout='wide')
import nvd_reference
if st.query_params.get('view')=='nvd':
    st.caption('CCTV-RISK   /   THƯ VIỆN NVD')
    nvd_reference.render(folder)
    st.link_button('Mở trang tổng quan','http://127.0.0.1:8514/')
    st.stop()
view=st.query_params.get('view','cameras')
if view not in ('cameras','research','study'):
    view='cameras'
st.html("""<style>
.stMainBlockContainer{max-width:1440px;padding:4.5rem clamp(1rem,3vw,3rem) 3rem}
.stApp{background:radial-gradient(ellipse at 8% 0%,#c9e5e8 0%,transparent 42%),radial-gradient(ellipse at 95% 12%,#d9e4f6 0%,transparent 40%),linear-gradient(145deg,#eaf1f6,#f5f8fb 65%,#e4edf3);background-attachment:fixed;color:#172c40}
[data-testid="stMainBlockContainer"]>[data-testid="stVerticalBlock"]{gap:1rem}
[data-testid="stHorizontalBlock"]{gap:0.8rem}
[class*="st-key-profile_tile_"]{min-width:0}
[class*="st-key-profile_tile_"] [data-testid="stVerticalBlock"]{gap:0.25rem}
[class*="st-key-profile_tile_"] button{min-height:34px!important;padding:4px 8px!important;font-size:13px}
[class*="st-key-profile_tile_"] [data-testid="stCaptionContainer"]{overflow-wrap:anywhere}
[data-testid="stPopover"] button{border-radius:9px;color:#b42335;border-color:#efc9ce;background:#fff5f5}
[data-testid="stTabs"] [role="tablist"]{background:#e7eef4;border-radius:12px;padding:5px;gap:6px}
[data-testid="stTabs"] [role="tab"]{border-radius:8px;padding:8px 14px}
[data-testid="stTabs"] [aria-selected="true"]{background:white;color:#087e79}
[data-testid="stVegaLiteChart"]{background:white;border-radius:12px;padding:8px}

[data-testid="stHeader"]{background:transparent}
[data-testid="stHeading"] h1{font-size:2rem;letter-spacing:-.045em;color:#102e45}
[data-testid="stHeading"] h2,[data-testid="stHeading"] h3{color:#17445a;letter-spacing:-.025em}
[data-testid="stVerticalBlockBorderWrapper"]{background:#ffffff;border-radius:16px;border-color:#dce5ec;box-shadow:0 4px 16px #16374d08}
[data-testid="stDataFrame"]{border:1px solid #dce5ec;border-radius:12px;overflow:hidden;background:white}
[data-testid="stMetric"]{background:white;border:1px solid #dce5ec;border-radius:14px;padding:16px}
[data-testid="stButton"] button,[data-testid="stDownloadButton"] button{border-radius:10px;min-height:42px;font-weight:600;border-color:#cbd9e3}
[data-testid="stButton"] button[kind="primary"]{background:#087e79;border-color:#087e79;color:white}
[data-testid="stButton"] button[kind="secondary"]{background:white;color:#23465a}
[data-testid="stTextInput"] input{background:white}
.brandLine{background:#102d43;color:#fff;border-radius:18px;padding:22px 26px!important;margin-bottom:12px;box-shadow:0 8px 24px #16374d15}
.brandIdentity{display:flex;align-items:center;gap:15px}
.brandIcon::before{content:"";width:23px;height:27px;background:#d5fffa;clip-path:polygon(50% 0,96% 15%,94% 54%,86% 71%,70% 87%,50% 100%,30% 87%,14% 71%,6% 54%,4% 15%,50% 0,50% 10%,14% 22%,16% 52%,23% 67%,36% 81%,50% 90%,64% 81%,77% 67%,84% 52%,86% 22%,50% 10%)}
.brandIcon{flex-shrink:0;width:44px;height:44px;border-radius:12px;background:#17656d;display:grid;place-items:center;color:#d5fffa}
.brandName{font-size:22px;letter-spacing:1px;line-height:1.2}
.brandSub{font-size:12px;font-weight:400;color:#b9d0dc;letter-spacing:0;margin-top:5px}
.brandLine .localTag{color:#b6eee4;border:1px solid #ffffff35;border-radius:20px;padding:7px 12px;white-space:nowrap}
@media(max-width:700px){.stMainBlockContainer{padding:2.5rem 1rem}.brandLine{padding:15px!important}.brandSub{font-size:11px}.localTag{display:none}}

.brandLine,.camTitle{display:flex;align-items:center;justify-content:space-between;gap:12px}
.brandLine{font-size:14px;font-weight:700;letter-spacing:1.4px;padding:0 0 12px}
.brandLine span{color:#0c9183;font-size:12px}
.camBox{background:linear-gradient(112deg,#0f283d,#124855);border-radius:18px;padding:24px 28px;color:white}
.camTitle strong{font-size:25px;color:white}.camTitle span{background:#ffffff18;padding:5px 13px;border:1px solid #ffffff40;border-radius:20px;font-size:14px}
.camBox p,.camValues small{color:#c2e0e5;font-size:14px}.camValues{border-top:1px solid #ffffff38;padding-top:16px}
.camValues,.steps{display:grid;grid-template-columns:1fr 1.4fr 1.8fr;gap:18px;overflow-wrap:anywhere}
.camValues b,.steps b{display:block;margin:6px 0;font-size:17px}
.steps{grid-template-columns:repeat(3,1fr);font-size:14px;line-height:1.6}
.steps div{border:1px solid #809da755;border-radius:14px;padding:18px}
.steps small{font-weight:700;color:#0a9284;letter-spacing:1px}
@media(max-width:700px){.brandLine{flex-wrap:wrap;padding:16px!important}.camValues,.steps{grid-template-columns:1fr;gap:9px}.camBox{padding:17px}}
</style><div class="brandLine"><div class="brandIdentity"><div class="brandIcon" aria-hidden="true"></div><div><div class="brandName">CCTV-RISK</div><div class="brandSub">Phân tích và ưu tiên lỗ hổng camera giám sát</div></div></div><span class="localTag">ONVIFSIM · CỤC BỘ</span></div>""")
nav=st.columns(3)
for col,(key,label) in zip(nav,[('cameras','Kiểm tra camera'),('research','Dữ liệu'),('study','Nghiên cứu')]):
    if col.button(label,type='primary' if view==key else 'secondary',width='stretch'):
        st.query_params['view']=key
        st.rerun()
if view=='cameras':
    from camera_console import render
    render()
    # Candidate lookup is displayed by camera_console.
    st.stop()
if view=='study':
    from research_current import render
    render()
    st.stop()
from catalog_view import display
st.title('Dữ liệu nghiên cứu')
display()
