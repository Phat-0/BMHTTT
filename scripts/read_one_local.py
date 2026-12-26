"""Read-only identity check with the existing User profile on local ONVIFSim."""
import csv, json, logging
from datetime import datetime
from pathlib import Path
from requests import Session
from zeep import Client
from zeep.transports import Transport
from zeep.wsse.username import UsernameToken
import onvif

root=Path(__file__).resolve().parents[1]
logging.disable(logging.CRITICAL)
wsdl=Path(onvif.__file__).resolve().parents[1]/'wsdl/devicemgmt.wsdl'
cameras=json.loads((root/'cameras/baseline_6_cameras.json').read_text('utf8'))['cameras']
inventory=json.loads((root/'results/scans/camera_inventory.json').read_text('utf8'))
import sys
choice=sys.argv[1]
if choice not in {f'CAM{i:02d}' for i in range(1,7)}:raise ValueError('Invalid profile')
inventory=[entry for entry in inventory if entry['camera_id']==choice]
if len(inventory)!=1:raise ValueError('Ambiguous profile')
rows=[]
for profile in inventory:
    port=profile['onvif_port']
    if port not in (8003,8007,8008,8009,8010,8011):raise ValueError('Unexpected port')
    camera,=[c for c in cameras if c['network']['httpPort']==port]
    if profile['ip']!='127.0.0.1' or camera['network']['bindAddress']!='127.0.0.1':raise ValueError('Local only')
    user=next(u for u in camera['users'] if u['level']=='User')
    result={'camera_id':profile['camera_id'],'onvif_port':port,'role':'User','response':'INCONCLUSIVE','identity_matches':''}
    try:
        with Session() as session:
            session.trust_env=False
            session.max_redirects=0
            service=Client(str(wsdl),transport=Transport(session=session,timeout=4,operation_timeout=5),
                wsse=UsernameToken(user['username'],user['password'],use_digest=True))
            link=service.create_service('{http://www.onvif.org/ver10/device/wsdl}DeviceBinding',f'http://127.0.0.1:{port}/onvif/device_service')
            info=link.GetDeviceInformation()
            result.update(response='OK',manufacturer=str(info.Manufacturer),model=str(info.Model),firmware=str(info.FirmwareVersion))
            result['identity_matches']=all(str(value).casefold()==profile[key].casefold() for key,value in
                [('manufacturer',info.Manufacturer),('model',info.Model),('firmware',info.FirmwareVersion)])
    except Exception as error:
        result['response']=type(error).__name__
    rows.append(result)
    print(json.dumps(result))
