"""Real TLS + browser integration; fake broker only, no SNMP/SSH or live appliance."""
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
from playwright.sync_api import sync_playwright, expect

def verify(source, status, low_battery=False, redesign=False, delivery=False, production=False):
    ns={'__name__':'telemetry_fixture'}
    exec(compile(source,'telemetry-fixture','exec'),ns)
    with tempfile.TemporaryDirectory() as td:
        cert=Path(td)/'cert'; key=Path(td)/'key'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
        config={'bind':'127.0.0.1','interface':'lo','clients':'127.0.0.1/32','ssh_enabled':True}
        status=dict(status,settings=config,monitor=True,mode='ups')
        if production: status=dict(status,revision='revision',nodes=[{'ip':'192.0.2.20','name':'Fixture PVE','pinned':True,'local':False,'receiver':'live'}],firewall=True)
        if delivery: status=dict(status,nodes=[{'ip':'192.0.2.20','name':'Fixture PVE','pinned':True,'local':True}],firewall=True)
        address=status['ups'][0]['ip']
        mode={'age':2,'failure':False,'running':True,'missing':False}
        calls=[]
        def rpc(action,fields=None):
            calls.append(action)
            if action=='status': return status
            if production and action=='update_status':
                return dict(available=True,busy=False,state='complete' if mode.get('update_checked') else 'idle',log='UPDATE_AVAILABLE' if mode.get('update_checked') else '')
            if production and action=='start_update':
                if fields.get('mode')=='check':
                    assert fields=={'mode':'check'},fields
                    mode['update_checked']=True
                    return 'SYNTHETIC — check started'
                assert fields==dict(mode='install',revision='revision',current='test password 12345',confirm='yes'),fields
                return 'SYNTHETIC — install started'
            if production and action=='save_assignments':
                assert fields['revision']=='revision',fields
                assert json.loads(fields['assignments'])==[['192.0.2.20','','selected',[address]]],fields
                status['nodes'][0]['ups_ips']=[address]
                return 'SYNTHETIC — assignments saved'
            if production and action=='remove_node':
                assert fields==dict(ip='192.0.2.20',enrollment_id='',confirm='yes'),fields
                status['nodes']=[]
                return 'SYNTHETIC — node removed'
            if production and action=='verify_cluster':
                assert fields==dict(name='fixture'),fields
                return dict(cluster_verification=True,cluster='fixture',rows=[dict(name=n['name'],ip=n['ip'],status='Verified',ready=True) for n in status['nodes']],passed=True,topology='PASS — topology verified',changed=False)
            if production and action=='shutdown_check':
                assert fields['revision']=='revision',fields
                rows=[dict(name=n['name'],ip=n['ip'],ready=not(mode.get('shutdown_fail') and n['ip']=='192.0.2.21'),attempts=3 if mode.get('shutdown_fail') and n['ip']=='192.0.2.21' else 1,status='Connection or capability check failed' if mode.get('shutdown_fail') and n['ip']=='192.0.2.21' else 'Connected') for n in status['nodes'] if fields['ip'].startswith('cluster:') and n.get('cluster')=='fixture' or n['ip']==fields['ip']]
                return dict(rows=rows,failed=any(not r['ready'] for r in rows),target=fields['ip'],revision=fields['revision'])
            if production and action=='manual_shutdown':
                assert fields in (dict(ip='192.0.2.20',revision='revision',review='yes',confirm='yes',override=''),dict(ip='cluster:fixture',revision='revision',review='yes',confirm='yes',override=''))
                return 'SYNTHETIC — ACCEPTED'
            if production and action=='logs':
                assert fields['category'] in ('monitor','shutdown','web','firewall','all')
                return 'INFO Fixture '+fields['category']+' log'
            if production and action=='save_ups':
                assert fields['probe']=='yes' and fields['port']=='161'
                return 'Read-only probe complete'
            if delivery and action=='testing_run':
                assert fields=={'scenario':'shutdown_delivery','ip':'192.0.2.20','confirm':'yes'},fields
                return 'SYNTHETIC FIXTURE — shutdown_delivery — PASS\nReceiver acknowledgment: PVEUPS_ACK_DRY_RUN'
            assert action=='telemetry',action
            if mode['failure']: raise ValueError('Synthetic broker failure')
            return {'ups':status['ups'],'monitor':mode['running'],'mode':'ups','poll':5,'telemetry':{'at':time.time()-mode['age'],'readings':{address:None if mode['missing'] else {'battery_status':2,'seconds':0,'runtime':55,'charge':100,'source':3}},'metrics':{address:{'input_voltage':119,'output_voltage':119,'load':11}}}}
        ns['rpc']=rpc
        record=ns['password_record']('test password 12345')
        ns['auth_record']=lambda:record
        with ns['Server'](('127.0.0.1',0),ns['Handler'],ctx,config) as server:
            ns['PORT']=server.server_address[1]
            origin='https://127.0.0.1:'+str(ns['PORT'])
            worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
            try:
                with sync_playwright() as p:
                    executable=shutil.which('google-chrome') or shutil.which('chromium') or shutil.which('chromium-browser')
                    assert executable
                    browser=p.chromium.launch(executable_path=executable,args=['--no-sandbox','--disable-dev-shm-usage'])
                    context=browser.new_context(ignore_https_errors=True)
                    page=context.new_page()
                    # Browser wall clock deliberately wrong by a full day.
                    page.add_init_script("Date.now = () => new Date().getTime() + 86400000")
                    errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
                    page.goto(origin)
                    if production:
                        expect(page).to_have_title('UPS Control')
                        expect(page.locator('header')).to_contain_text('UPS Control')
                        expect(page.locator('link[rel=icon]')).to_have_attribute('href','/favicon.svg')
                        icon=page.request.get(origin+'/favicon.svg')
                        assert icon.status==200 and icon.headers['content-type']=='image/svg+xml'
                        assert '<svg' in icon.text()
                    assert page.request.get(origin+'/pveups-local-telemetry').status==401
                    page.locator('input[name=username]').fill('admin')
                    page.locator('input[name=password]').fill('test password 12345')
                    page.locator('form[action="/login"] button').click()
                    card=page.locator('#local-live-telemetry .ups-card')
                    expect(card).to_contain_text('Utility power')
                    for value in ('100%','55 min','119 V','11%'): expect(card).to_contain_text(value)
                    expect(page.locator('#online-count')).to_have_text('1 / 1')
                    data=page.request.get(origin+'/pveups-local-telemetry').json()
                    assert 0<=data['server_time']-data['telemetry']['at']<5,data
                    if production:
                        expect(page.locator('header')).not_to_contain_text('LAB')
                        page.locator('nav a[data-nav=ups]').click()
                        expect(page.locator('#ups-refresh')).to_be_visible()
                        before=calls.count('telemetry')
                        page.locator('#ups-refresh').click()
                        expect(page.locator('#ups-refresh-status')).to_contain_text('Latest monitor readings loaded')
                        assert calls.count('telemetry')>before
                        with page.expect_response(lambda res: '/pveups-local-telemetry' in res.url):
                            page.locator('#ups').get_by_role('button',name='Details').click()
                        expect(page.locator('#ui-dialog')).to_be_visible()
                        page.locator('#ui-dialog-close').click()
                        expect(page.locator('#ups').get_by_role('button',name='Remove UPS')).to_be_visible()
                        page.locator('nav a[data-nav=events]').click()
                        expect(page.locator('#event-log')).to_contain_text('Fixture monitor log')
                        page.locator('#event-category').select_option('firewall')
                        expect(page.locator('#event-log')).to_contain_text('Fixture firewall log')
                        page.locator('nav a[data-nav=dashboard]').click()
                        node_tile=page.locator('#dashboard-nodes')
                        expect(node_tile).to_contain_text('Fixture PVE')
                        expect(node_tile).to_contain_text('192.0.2.20')
                        expect(node_tile.locator('.node-mini small.good')).to_have_text('Verified')
                        expect(node_tile).to_contain_text('Saved enrollment status, not live host power or reachability.')
                        node_tile.get_by_role('button',name='Manage').click()
                        expect(page.locator('#ui-dialog')).to_be_visible()
                        expect(page.locator('#ui-dialog-title')).to_contain_text('Fixture PVE')
                        page.locator('#ui-dialog-close').click()
                        expect(node_tile).to_be_visible()
                        for width in (390,1360):
                            page.set_viewport_size({'width':width,'height':844})
                            for route in ('ups','nodes','clusters','protection','policy','testing','events','settings','dashboard'):
                                page.evaluate('route=>location.hash=route',route)
                                area=page.locator('#'+route)
                                expect(area).to_be_visible()
                                assert area.evaluate('x=>x.getBoundingClientRect().top>=document.querySelector(".topbar").getBoundingClientRect().bottom-1')
                                if width>700:
                                    assert area.evaluate('x=>x.getBoundingClientRect().left>=document.querySelector("header").getBoundingClientRect().right-1')
                                else:
                                    assert area.evaluate('x=>x.getBoundingClientRect().left>=0')
                                assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
                            assert page.locator('.topology small').first.evaluate('x=>getComputedStyle(x).display==="block"')
                        expect(page.locator('nav a[data-nav]')).to_have_count(8)
                        expect(page.locator('#dashboard .summary-grid .tile')).to_have_count(4)
                        page.locator('nav a[data-nav=settings]').click()
                        expect(page.locator('#settings [data-settings-tile]')).to_have_count(4)
                        expect(page.locator('#browser-update-status')).to_have_text('Ready to check GitHub.')
                        page.locator('#update-check-form button').click()
                        expect(page.locator('[data-result-route=settings]')).to_contain_text('check started')
                        expect(page.locator('#browser-update-status')).to_have_text('Update available.')
                        page.locator('[data-dialog=install-update]').click()
                        expect(page.locator('#ui-dialog')).to_be_visible()
                        install_form=page.locator('#ui-dialog form')
                        install_form.locator('[name=current]').fill('test password 12345')
                        install_form.locator('[name=confirm]').check()
                        page.locator('#ui-dialog-close').click()
                        assert calls.count('start_update')==1
                        page.locator('[data-dialog=install-update]').click()
                        install_form.locator('[name=current]').fill('test password 12345')
                        install_form.locator('[name=confirm]').check()
                        install_form.get_by_role('button',name='Install update').click()
                        expect(page.locator('[data-result-route=settings]')).to_contain_text('install started')
                        assert calls.count('start_update')==2
                        page.locator('nav a[data-nav=dashboard]').click()
                        page.locator('#dashboard [data-dialog=add-ups]').click()
                        modal=page.locator('#ui-dialog')
                        expect(modal).to_be_visible()
                        expect(modal.locator('[name=port]')).to_have_value('161')
                        level=modal.locator('[name=level]')
                        expect(level).to_have_value('authPriv')
                        for selection,auth,priv in [('authPriv',True,True),('authNoPriv',True,False),('noAuthNoPriv',False,False)]:
                            level.select_option(selection)
                            for key,shown in [('authpass',auth),('privpass',priv)]:
                                control=modal.locator('[name='+key+']')
                                assert control.is_visible()==shown and control.evaluate('x=>x.required')==shown
                        modal.locator('[name=version]').select_option('2c')
                        expect(level).to_be_hidden()
                        for k,v in [('name','Device'),('ip','192.0.2.90'),('community','fixture')]:
                            modal.locator('[name='+k+']').fill(v)
                        modal.locator('[data-local-probe]').click()
                        expect(modal.locator('.local-probe-result')).to_contain_text('probe complete')
                        page.locator('#ui-dialog-close').click()
                        page.locator('#dashboard [data-dialog=add-node]').click()
                        expect(modal.locator('input[name=ip]')).to_be_visible()
                        expect(modal.locator('[name=all_ups]')).to_be_checked()
                        modal.locator('[name=all_ups]').uncheck()
                        expect(modal.locator('input[name=cluster]')).to_be_visible()
                        modal.locator('input[name=cluster]').fill('Home Lab')
                        assigned=modal.locator('input[name="assigned_ups_'+address+'"]')
                        expect(assigned).to_be_visible()
                        assigned.check()
                        expect(assigned).to_be_checked()
                        page.locator('#ui-dialog-close').click()
                        expect(page.locator('#dashboard .legend')).to_have_count(0)
                        page.locator('#dashboard .summary-link[href="#ups"]').click()
                        expect(page.locator('#ups')).to_be_visible()
                        expect(page.locator('#ups .legend')).to_be_visible()
                        page.locator('nav a[data-nav=dashboard]').click()
                        page.locator('#dashboard .summary-link[href="#nodes"]').click()
                        expect(page.locator('#nodes')).to_be_visible()
                        expect(page.locator('#assignment-table select[name=cluster]')).to_be_visible()
                        page.locator('#nodes .panelhead [data-dialog=add-cluster]').first.click()
                        expect(modal.locator('input[name=name]')).to_be_visible()
                        modal.locator('input[name=name]').fill('Home Lab')
                        page.locator('#ui-dialog-close').click()
                        expect(page.locator('#protection')).not_to_contain_text('Simulation')
                        row=page.locator('#assignment-table [data-assignment-node]')
                        row.locator('details.inline-ups summary').click()
                        row.locator('[name=all_ups]').uncheck()
                        expect(row.locator('input[name="assigned_ups_'+address+'"]')).to_be_checked()
                        page.locator('#assignment-form button[type=submit]').click()
                        expect(page.locator('#ui-action-result')).to_contain_text('assignments saved')
                        assert 'save_assignments' in calls
                        page.locator('nav a[data-nav=nodes]').click()
                        original=status['nodes']
                        status['nodes']=[]
                        page.reload()
                        page.evaluate("location.hash='dashboard'")
                        expect(page.locator('#dashboard-nodes')).to_contain_text('No Proxmox nodes configured')
                        page.locator('nav a[data-nav=protection]').click()
                        page.locator('nav a[data-nav=nodes]').click()
                        expect(page.locator('#nodes')).to_contain_text('No nodes configured')
                        with page.expect_download(timeout=5000) as event:
                            page.get_by_role('button',name='Download cleanup script').click()
                        assert event.value.path().read_text()==ns['CLEANUP']
                        page.evaluate("Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>window.testCopy=text}})")
                        page.locator('#copy-cleanup').click()
                        assert ns['CLEANUP'] in page.evaluate('window.testCopy')
                        status['nodes']=original
                        page.reload()
                        page.locator('nav a[data-nav=protection]').click()
                        page.locator('nav a[data-nav=nodes]').click()
                        page.locator('#nodes [data-dialog^="node-"]').click()
                        remove=modal.get_by_role('button',name='Remove node',exact=True)
                        expect(remove).to_be_visible()
                        remove.click()
                        confirm=page.locator('#remove-node-dialog')
                        expect(confirm).to_be_visible()
                        expect(confirm).to_contain_text('Fixture PVE · 192.0.2.20')
                        expect(confirm).to_contain_text('Host files remain')
                        assert confirm.locator('input[type=checkbox]').count()==0
                        assert 'remove_node' not in calls
                        confirm.get_by_role('button',name='Cancel',exact=True).click()
                        expect(confirm).not_to_be_visible()
                        expect(modal).to_be_visible()
                        assert 'remove_node' not in calls
                        remove.click()
                        expect(confirm).to_be_visible()
                        page.keyboard.press('Escape')
                        expect(confirm).not_to_be_visible()
                        assert 'remove_node' not in calls
                        remove.click()
                        confirm.get_by_role('button',name='Confirm removal').click()
                        expect(page.locator('[data-result-route=nodes]')).to_contain_text('SYNTHETIC')
                        expect(page.locator('#nodes')).to_contain_text('No nodes configured')
                        assert calls.count('remove_node')==1
                        status['nodes']=original
                        page.reload()
                        page.locator('nav a[data-nav=protection]').click()
                        page.locator('nav a[data-nav=protection]').click()
                        expect(page.get_by_role('button',name='Enable protection')).to_be_visible()
                    page.locator('nav a[data-nav=testing]').click()
                    if production:
                        page.set_viewport_size({'width':390,'height':844})
                        assert page.locator('#testing').evaluate('x=>x.scrollWidth<=x.clientWidth+1')
                        page.locator('#theme-toggle').click()
                        assert page.locator('html').get_attribute('data-theme')=='light'
                        page.locator('#theme-toggle').click()
                        page.locator('#test-virtual-form select').select_option('custom')
                        expect(page.locator('#test-virtual-form [name=charge]')).to_be_enabled()
                        panel=page.locator('#actual-shutdown')
                        panel.locator('#shutdown-open').click()
                        confirm=page.locator('#shutdown-dialog')
                        expect(confirm).to_be_visible()
                        expect(confirm).to_contain_text('Fixture PVE · 192.0.2.20')
                        assert 'manual_shutdown' not in calls
                        confirm.get_by_role('button',name='Cancel').click()
                        assert 'manual_shutdown' not in calls
                        panel.locator('#shutdown-open').click()
                        confirm.get_by_role('button',name='Continue').click()
                        expect(confirm.get_by_role('button',name='Confirm shutdown')).to_be_visible()
                        expect(confirm.locator('[name=current]')).to_have_count(0)
                        confirm.get_by_role('button',name='Confirm shutdown').click()
                        expect(page.locator('[data-result-route=testing]')).to_contain_text('SYNTHETIC')
                        assert calls.count('manual_shutdown')==1
                        status['clusters']={'fixture':{'mode':'coordinated','deadline':180,'reserve':60,'fallback':'hold','outside':True}}
                        status['nodes'][0]['cluster']='fixture'
                        status['nodes'].append({'ip':'192.0.2.21','name':'Second PVE','pinned':True,'local':False,'receiver':'live','cluster':'fixture'})
                        page.reload()
                        page.locator('nav a[data-nav=protection]').click()
                        page.locator('nav a[data-nav=nodes]').click()
                        page.locator('#nodes [data-shutdown-target="192.0.2.20"]').click()
                        expect(confirm).to_be_visible()
                        confirm.get_by_role('button',name='Cancel').click()
                        page.locator('nav a[data-nav=dashboard]').click()
                        expect(page.locator('#dashboard-nodes')).to_contain_text('Second PVE')
                        expect(page.locator('#dashboard-nodes [data-shutdown-target="cluster:fixture"]')).to_be_visible()
                        mode['shutdown_fail']=True
                        page.locator('#dashboard-nodes [data-shutdown-target="cluster:fixture"]').click()
                        expect(confirm.get_by_role('button',name='Send anyway')).to_be_visible()
                        expect(confirm).to_contain_text('Second PVE')
                        expect(confirm).to_contain_text('3 / 3 attempts')
                        confirm.get_by_role('button',name='Send anyway').click()
                        expect(confirm).to_contain_text('Final confirmation')
                        confirm.get_by_role('button',name='Cancel').click()
                        assert calls.count('manual_shutdown')==1
                        mode['shutdown_fail']=False
                        page.locator('nav a[data-nav=clusters]').click()
                        page.locator('#cluster-management').get_by_role('button',name='Verify cluster',exact=True).click()
                        expect(page.locator('#ui-action-result')).to_contain_text('Cluster verification passed')
                        expect(page.locator('#ui-action-result')).to_contain_text('No shutdown sent')
                        expect(page.locator('#ui-action-result')).to_contain_text('Second PVE')
                        assert calls.count('manual_shutdown')==1
                        page.locator('#cluster-management [data-shutdown-target="cluster:fixture"]').click()
                        expect(confirm).to_contain_text('Second PVE')
                        confirm.get_by_role('button',name='Continue').click()
                        confirm.get_by_role('button',name='Cancel').click()
                        assert calls.count('manual_shutdown')==1
                        page.locator('nav a[data-nav=testing]').click()
                        panel.locator('select[name=shutdown_target]').select_option('cluster:fixture')
                        panel.locator('#shutdown-open').click()
                        expect(confirm).to_contain_text('Fixture PVE')
                        expect(confirm).to_contain_text('Second PVE')
                        confirm.get_by_role('button',name='Cancel').click()
                        assert calls.count('manual_shutdown')==1
                        panel.locator('#shutdown-open').click()
                        confirm.get_by_role('button',name='Continue').click()
                        expect(confirm.get_by_role('button',name='Confirm shutdown')).to_be_visible()
                        expect(confirm.locator('[name=current]')).to_have_count(0)
                        confirm.get_by_role('button',name='Confirm shutdown').click()
                        expect(page.locator('[data-result-route=testing]')).to_contain_text('SYNTHETIC')
                        assert calls.count('manual_shutdown')==2
                        page.set_viewport_size({'width':1440,'height':900})
                    if low_battery:
                        section=page.locator('#low-battery-test')
                        expect(section).to_be_visible()
                        expect(section).to_contain_text('30%')
                        expect(section).to_contain_text('10 min')
                        expect(section).to_contain_text('journalctl -t pveups -f -n 0')
                        expect(section.get_by_role('button',name='Run real SSH dry run')).to_be_visible()
                        expect(section.get_by_role('button',name='Simulate critical battery')).to_be_visible()
                    if redesign:
                        panel=page.locator('#testing')
                        expect(panel).to_be_visible()
                        expect(panel.locator('.test-policy')).to_contain_text('30%')
                        expect(panel.locator('.test-policy')).to_contain_text('10 min')
                        expect(panel.locator('#low-battery-test').get_by_role('button',name='Run real SSH dry run')).to_be_disabled()
                        expect(panel.get_by_role('button',name='Stop monitoring')).to_be_visible()
                        expect(panel.get_by_role('button',name='Run simulation')).to_be_visible()
                        expect(panel.get_by_role('button',name='Run all safe tests')).to_be_visible()
                        expect(panel.get_by_role('button',name='View test history')).to_be_visible()
                        charge=panel.locator('input[name=charge]')
                        scenario=panel.locator('select[name=scenario]')
                        expect(charge).to_be_disabled()
                        scenario.select_option('custom')
                        expect(charge).to_be_enabled()
                        charge.fill('12')
                        assert panel.locator('#test-virtual-form').evaluate('(f)=>new FormData(f).get("charge")')=='12'
                        assert panel.get_by_role('button',name='Run simulation').evaluate('(b)=>b.form.id')=='test-virtual-form'
                        page.set_viewport_size({'width':1440,'height':900})
                        assert len(panel.locator('.test-layout').evaluate('(el)=>getComputedStyle(el).gridTemplateColumns.split(" ")'))==2
                        page.set_viewport_size({'width':390,'height':844})
                        assert len(panel.locator('.test-layout').evaluate('(el)=>getComputedStyle(el).gridTemplateColumns.split(" ")'))==1
                        assert panel.evaluate('(el)=>el.scrollWidth<=el.clientWidth+1')
                        page.locator('#theme-toggle').click()
                        assert page.locator('html').get_attribute('data-theme')=='light'
                        expect(panel.get_by_role('button',name='Copy command')).to_be_visible()
                        page.locator('#theme-toggle').click()
                        page.set_viewport_size({'width':1440,'height':900})
                    if delivery:
                        section=page.locator('#shutdown-delivery-test')
                        expect(section).to_be_visible()
                        expect(section.get_by_role('button',name='Test shutdown delivery')).to_be_enabled()
                        expect(section.locator('select[name=ip]')).to_have_value('192.0.2.20')
                        form=section.locator('form')
                        csrf=form.locator('input[name=csrf]').input_value()
                        rejected=page.request.post(origin+'/action',form={'action':'testing_run','scenario':'shutdown_delivery','ip':'192.0.2.20','confirm':'yes','csrf':'bad'},headers={'Origin':origin})
                        assert rejected.status==403,rejected.status
                        assert 'testing_run' not in calls
                        section.locator('input[name=confirm]').check()
                        section.get_by_role('button',name='Test shutdown delivery').click()
                        expect(page.locator('#testing')).to_be_visible()
                        expect(page.locator('[data-result-route=testing]')).to_contain_text('PVEUPS_ACK_DRY_RUN')
                        assert calls.count('testing_run')==1
                    page.locator('nav a[data-nav=dashboard]').click()
                    expect(page.locator('#dashboard')).to_be_visible()
                    # After a POST from Testing, telemetry can wait one full 5 s refresh interval.
                    expect(card).to_contain_text('100%',timeout=15000)
                    mode['age']=36
                    expect(card).to_contain_text('Waiting for fresh readings',timeout=12000)
                    expect(page.locator('#online-count')).to_have_text('0 / 1')
                    mode['age']=2;mode['missing']=True
                    expect(card).to_contain_text('Offline / read failed',timeout=12000)
                    mode['missing']=False
                    expect(card).to_contain_text('100%',timeout=12000)
                    mode['failure']=True
                    expect(card).to_contain_text('Refresh unavailable',timeout=12000)
                    mode['failure']=False
                    expect(card).to_contain_text('100%',timeout=12000)
                    mode['running']=False
                    expect(card).to_contain_text('Monitoring stopped',timeout=12000)
                    mode['running']=True
                    expect(card).to_contain_text('100%',timeout=12000)
                    server.sessions.clear()
                    expect(page.locator('form[action="/login"]')).to_be_visible(timeout=12000)
                    assert not errors,errors
                    assert set(calls)==({'status','telemetry','testing_run'} if delivery else {'status','telemetry','manual_shutdown','save_ups','save_assignments','remove_node','logs','verify_cluster','shutdown_check','update_status','start_update'} if production else {'status','telemetry'}),calls
                    browser.close()
            finally: server.shutdown();worker.join(5)
    print('PASS: actual authenticated HTTPS + browser DOM, clock skew, genuine staleness, missing reading, broker failure/recovery, stopped monitoring, session expiry; no physical transport.')


if __name__=='__main__':
    verify(Path('src/pveups-web.py').read_text(),
           dict(ups=[dict(ip='192.0.2.10',name='Demo',version='3')],policy=dict(poll=5,charge=30,runtime=10,confirm=3,loss_timeout=0)),
           production=True)
