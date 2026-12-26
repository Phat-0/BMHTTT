"""Bounded local playback using PyAV. No storage of video, audio or login details."""
import csv,json,sys,subprocess,tempfile,time
from datetime import datetime
from pathlib import Path
from urllib.parse import quote
root=Path(__file__).resolve().parents[1]
inventory=json.loads((root/'results/scans/camera_inventory.json').read_text('utf8'))
def worker(row):
    sys.path.insert(0,str(root/'tools/pyav'))
    import av
    av.logging.set_level(av.logging.PANIC)
    profiles=json.loads((root/'cameras/baseline_6_cameras.json').read_text('utf8'))['cameras']
    c,=[x for x in profiles if x['network']['httpPort']==row['onvif_port']]
    n=c['network']
    path=c['profiles'][0]['streamPath']
    if n['bindAddress']!='127.0.0.1' or n['rtspPort'] not in (8557,8561,8562,8563,8564,8565) or not path.startswith('/') or any(ord(ch)<32 for ch in path):
        raise ValueError('Local simulation only')
    u=next(u for u in c['users'] if u['level']=='User')
    account=':'.join(quote(u[k],safe='') for k in ('username','password'))
    url=f"rtsp://{account}@127.0.0.1:{n['rtspPort']}{path}"
    start=time.monotonic()
    count=0
    with av.open(url,options={'rtsp_transport':'tcp'},timeout=(5,5)) as media:
        for frame in media.decode(video=0):
            count+=1
            if count==1:first=time.monotonic()-start
            if count>=75:break
    print(json.dumps(dict(frames=count,first_ms=round(first*1000) if count else None,closed=True,version=av.__version__)))

if __name__=='__main__':
    try:
        choice=sys.argv[1]
        if choice not in {f'CAM{i:02d}' for i in range(1,7)}:raise ValueError()
        worker(next(r for r in inventory if r['camera_id']==choice))
    except Exception:sys.exit(2)
