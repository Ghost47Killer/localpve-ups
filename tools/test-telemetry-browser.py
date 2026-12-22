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
        if production: status=dict(status,github_update=dict(state='idle'),policy=dict(status['policy'],history_days=30),revision='revision',nodes=[{'ip':'192.0.2.20','name':'Fixture PVE','pinned':True,'local':False,'receiver':'live'}],firewall=True)
        if delivery: status=dict(status,nodes=[{'ip':'192.0.2.20','name':'Fixture PVE','pinned':True,'local':True}],firewall=True)
        address=status['ups'][0]['ip']
        if production:
            import runpy
            from types import SimpleNamespace
            ns['CORE']=SimpleNamespace(**runpy.run_path('src/pveups.py'))
        mode={'age':2,'failure':False,'running':True,'missing':False}
        calls=[]
        anchors=[]
        def rpc(action,fields=None):
            calls.append(action)
            if action=='status': return status
            if production and action=='github_update':
                assert fields==dict(operation='check',revision='revision'),fields
                status['github_update']=dict(state='current')
                return 'Checked approved release'
            if production and action=='github_update_status':
                assert not fields,fields
                return dict(github_update=status['github_update'],revision='revision',protection=status.get('protection',False))
            if production and action=='enable_protection':
                assert fields==dict(revision='revision',confirm='yes'),fields
                status['protection']=True
                return 'SYNTHETIC — enabled'
            if production and action=='disable_protection':
                assert fields==dict(revision='revision',current='test password 12345'),fields
                status['protection']=False
                return 'SYNTHETIC — disabled'
            if production and action=='save_assignments':
                assert fields['revision']=='revision',fields
                assert json.loads(fields['assignments'])==[['192.0.2.20','','selected',[address]]],fields
                status['nodes'][0]['ups_ips']=[address]
                return 'SYNTHETIC — assignments saved'
            if production and action=='remove_node':
                assert fields==dict(ip='192.0.2.20',enrollment_id='',confirm='yes'),fields
                status['nodes']=[]
                return 'SYNTHETIC — node removed'
            if production and action=='manual_shutdown':
                assert fields in (dict(ip='192.0.2.20',revision='revision',review='yes',confirm='yes'),dict(ip='cluster:fixture',revision='revision',review='yes',confirm='yes'))
                return 'SYNTHETIC — ACCEPTED'
            if production and action=='history':
                assert fields['ip'] in {u['ip'] for u in status['ups']} and fields['hours'] in ('24','6'),fields
                anchors.append(fields.get('end'))
                return dict(address=fields['ip'],start=0,end=360,bucket_seconds=60,rows=[
                    [1,'utility',100,55,11,119],[60,'battery',80,40,11,0],
                    [120,'unknown',None,None,None,None],[180,'battery',40,20,11,0]],
                    output_voltage=[[1,119],[60,118],[120,None],[180,117]])
            if production and action=='topology_simulation':
                assert fields['feed0_'+address]=='utility',fields
                assert fields['feed1_'+address]=='battery',fields
                assert fields['feed2_'+address]=='utility',fields
                return 'SYNTHETIC — planned shutdown only'
            if production and action=='incident_summary':
                assert not fields,fields
                return dict(incident=json.dumps(dict(current=None,history=[dict(incident_id='a'*32,at=1700000000,reasons=['192.0.2.20 via 192.0.2.10 low battery'],delivery={'192.0.2.20':dict(state='accepted',attempt=1,result='SENT — ACCEPTED')})])),nodes=status['nodes'])
            if production and action=='logs':
                assert fields['category'] in ('monitor','shutdown','web','firewall','all')
                prefix='2026-12-16T10:00:00+0000 controller python3[21]: 2026-12-16 10:00:00,123 '
                return '\n'.join(prefix+line for line in [
                    'INFO Fixture '+fields['category']+' log','WARNING Fixture repeated','WARNING Fixture repeated',
                    "INFO UPS 192.0.2.10 {'battery_status': 2, 'runtime': 60, 'source': 3}",
                    'Unclassified error text','INFO Fixture '+fields['category']+' log'])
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
                    if production:
                        assert page.request.get(origin+'/pveups-history?ip='+address+'&hours=24',max_redirects=0).status==303
                        assert 'history' not in calls
                        assert page.request.get(origin+'/pveups-history-preview?ip='+address+'&hours=24',max_redirects=0).status==303
                        assert 'history' not in calls
                        assert page.request.get(origin+'/history.js').status==401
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
                        ups_card=page.locator('#ups .ups-management-card')
                        expect(ups_card).to_have_count(1)
                        expect(ups_card).to_contain_text('Fixture PVE')
                        expect(ups_card).to_contain_text('Configured UPS dependencies')
                        expect(ups_card.locator('[data-mini-metric="charge"] svg')).to_be_visible(timeout=15000)
                        expect(ups_card.locator('[data-mini-metric="charge"] svg polyline')).to_have_count(1)
                        expect(ups_card.locator('[data-mini-metric="watts"]')).to_contain_text('No recorded samples')
                        expect(ups_card.locator('[data-mini-metric="output"] svg polyline')).to_have_count(1)
                        before=calls.count('telemetry')
                        page.locator('#ups-refresh').click()
                        expect(page.locator('#ups-refresh-status')).to_contain_text('Latest monitor readings loaded')
                        assert calls.count('telemetry')>before
                        with page.expect_response(lambda res: '/pveups-local-telemetry' in res.url):
                            page.locator('#ups').get_by_role('button',name='Details').click()
                        expect(page.locator('#ui-dialog')).to_be_visible()
                        expect(page.locator('#ui-dialog .ups-detail-stats')).to_be_visible()
                        expect(page.locator('#ui-dialog .ups-detail-stat')).to_have_count(4)
                        expect(page.locator('#ui-dialog')).to_contain_text('Electrical and telemetry')
                        expect(page.locator('#ui-dialog')).to_contain_text('Device and security')
                        page.locator('#ui-dialog-close').click()
                        expect(page.locator('#ups').get_by_role('button',name='Remove UPS')).to_be_visible()
                        page.locator('nav a[data-nav=events]').click()
                        expect(page.locator('#event-log')).to_contain_text('Fixture monitor log')
                        expect(page.locator('#event-count-warning')).to_have_text('2')
                        expect(page.locator('#event-log')).to_contain_text('2 matching entries')
                        expect(page.locator('#incident-cards')).to_contain_text('Physical poweroff unverified')
                        expect(page.locator('#incident-cards')).to_contain_text('Request accepted')
                        expect(page.locator('#event-raw')).not_to_be_visible()
                        expect(page.locator('#event-count-unknown')).to_have_text('1')
                        expect(page.locator('#event-count-info')).to_have_text('2')
                        page.locator('#event-routine').check()
                        expect(page.locator('#event-count-info')).to_have_text('3')
                        page.locator('#event-routine').uncheck()
                        page.locator('#event-search').fill('monitor log')
                        expect(page.locator('#event-log article')).to_have_count(2)
                        expect(page.locator('#event-log')).not_to_contain_text('Time not recorded')
                        page.locator('#event-search').fill('')
                        page.evaluate("Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>window.testCopy=text}})")
                        page.get_by_text('Technical logs',exact=True).click()
                        page.locator('[data-event-copy=event-raw]').click()
                        expect(page.locator('[data-event-copy=event-raw]')).to_have_text('Copied')
                        assert 'Fixture repeated' in page.evaluate('window.testCopy')
                        page.locator('[data-event-level=warning]').click()
                        expect(page.locator('#event-log')).not_to_contain_text('Fixture monitor log')
                        page.locator('[data-event-level=all]').click()
                        page.locator('#event-category').select_option('firewall')
                        expect(page.locator('#event-log')).to_contain_text('Fixture firewall log')
                        page.locator('nav a[data-nav=history]').click()
                        expect(page.locator('#history')).to_be_visible()
                        compare=page.locator('#history .history-compare-card')
                        expect(compare).to_have_count(1)
                        expect(compare.locator('[data-compare-stats="charge"]')).to_contain_text('Last 40%')
                        expect(compare.locator('[data-compare-stats="charge"]')).to_contain_text('Avg 73.3%')
                        page.locator('#history-compare-range').select_option('6')
                        expect(compare.get_by_role('link',name='6 hours',exact=True)).to_be_visible()
                        page.locator('#history-compare-range').select_option('24')
                        expect(compare.get_by_role('link',name='24 hours',exact=True)).to_be_visible()
                        expect(page.locator('#history-compare-status')).to_contain_text('1 / 1 devices loaded')
                        page.locator('#history').get_by_role('link',name='24 hours',exact=True).click()
                        expect(page.get_by_role('heading',name='Battery charge (%)')).to_be_visible()
                        expect(page.locator('nav a[data-nav=history]')).to_have_attribute('aria-current','page')
                        expect(page.locator('nav a[data-nav=dashboard]')).to_have_attribute('href','/#dashboard')
                        expect(page.locator('.history-select select[name=ip]')).to_have_value(address)
                        expect(page.locator('.history-chart-grid')).to_be_visible()
                        expect(page.locator('svg[aria-label="Battery charge (%)"] polyline')).to_have_count(1)
                        expect(page.locator('#history-scale')).to_be_visible()
                        expect(page.locator('#history-pan')).to_be_disabled()
                        assert page.locator('.history-plot').count()==4
                        before_zoom=calls.count('history')
                        page.locator('#history-scale').select_option('4')
                        expect(page.locator('#history-pan')).to_be_enabled()
                        expect(page.locator('#history-viewport')).to_contain_text('Visible range:')
                        assert page.locator('[data-history-plot]').evaluate_all("xs=>xs.every(x=>x.getAttribute('transform').includes('scale(4 1)'))")
                        page.locator('#history-pan').fill('0')
                        expect(page.locator('#history-pan')).to_have_value('0')
                        assert page.locator('[data-history-plot]').evaluate_all("xs=>xs.every(x=>x.getAttribute('transform')==='translate(-168 0) scale(4 1)')")
                        page.locator('#history-reset').click()
                        expect(page.locator('#history-scale')).to_have_value('1')
                        expect(page.locator('#history-pan')).to_be_disabled()
                        assert calls.count('history')==before_zoom
                        for width in (390,768,1360,1920,2560):
                            page.set_viewport_size({'width':width,'height':844})
                            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
                        page.set_viewport_size({'width':1280,'height':720})
                        export=page.request.get(origin+'/pveups-history?ip='+address+'&hours=24')
                        assert export.status==200 and 'attachment' in export.headers['content-disposition']
                        assert 'unknown,,,,' in export.text()
                        page.get_by_role('link',name='Back to history',exact=True).click()
                        expect(page.locator('#history')).to_be_visible()
                        expect(page.locator('nav a[data-nav=testing]')).to_have_count(0)
                        expect(page.locator('#testing')).to_have_count(0)
                        expect(page.get_by_role('button',name='Simulate topology')).to_have_count(0)
                        assert 'manual_shutdown' not in calls
                        page.locator('nav a[data-nav=dashboard]').click()
                        node_tile=page.locator('#dashboard-nodes')
                        expect(node_tile).to_contain_text('Fixture PVE')
                        expect(node_tile).to_contain_text('192.0.2.20')
                        expect(node_tile).to_contain_text('Ready')
                        expect(node_tile.locator('.power-icon')).to_have_count(1)
                        expect(page.locator('#monitor-button')).to_be_visible()
                        expect(page.locator('#protection-button')).to_be_visible()
                        expect(page.locator('.protection-notice')).to_have_count(0)
                        # The reviewed compact card must not inherit the legacy
                        # single-card grid's implicit third column.
                        page.set_viewport_size({'width':1600,'height':900})
                        expect(card.locator('.ups-metrics')).to_be_visible()
                        assert card.locator('.stats').evaluate("x=>getComputedStyle(x).gridColumnStart==='auto'")
                        assert card.locator('.ups-metrics').evaluate("x=>getComputedStyle(x).gridTemplateColumns.split(' ').length===2")
                        assert card.locator('.stats').evaluate("x=>[3,5].includes(getComputedStyle(x).gridTemplateColumns.split(' ').length)")
                        assert card.locator('.battery-meter progress').evaluate("x=>x.getBoundingClientRect().width>=x.parentElement.clientWidth-2")
                        assert page.locator('#power-topology .power-map-scroll').evaluate("x=>x.scrollHeight<=x.clientHeight+2")
                        assert page.locator('#power-topology .power-map').evaluate("x=>x.getBoundingClientRect().height<=321")
                        page.set_viewport_size({'width':1280,'height':720})
                        expect(page.locator('#power-topology')).to_contain_text('Single UPS threshold')
                        feed=page.locator('[data-topology-feed="'+address+'"]')
                        expect(feed).to_have_attribute('title','Utility power',timeout=15000)
                        page.locator('nav a[data-nav=settings]').click()
                        page.locator('[data-settings-jump=backups]').click()
                        expect(page.locator('[data-settings-tile=backups] > section')).to_be_focused()
                        page.locator('nav a[data-nav=dashboard]').click()
                        page.locator('header [data-dialog=software-update]').click()
                        expect(page.locator('#ui-dialog')).to_be_visible()
                        expect(page.locator('#ui-dialog-title')).to_have_text('Update UPS Control')
                        expect(page.locator('#ui-dialog')).to_contain_text('Standard updates trust GitHub')
                        expect(page.locator('#ui-dialog #software-update > summary')).not_to_be_visible()
                        expect(page.locator('#ui-dialog .update-card')).to_have_count(1)
                        expect(page.locator('#ui-dialog')).to_contain_text('Latest Version')
                        assert 'github_update' in calls
                        # This automatic read-only request must consume only
                        # the dedicated lookup budget, not the power/auth budget.
                        # Historical browser migrations used the shared
                        # Sessions limiter. The maintenance candidate splits
                        # login, power and administrator operations.
                        login_budget = getattr(server, 'login_attempts', server.sessions)
                        with login_budget.lock:
                            assert sum(map(len, login_budget.failures.values())) == 1
                        for attr in ('power_attempts','admin_attempts'):
                            budget=getattr(server,attr,None)
                            if budget is not None:
                                with budget.lock:
                                    assert not budget.failures
                        with server.release_checks.lock:
                            assert sum(map(len, server.release_checks.failures.values())) == 1
                        expect(page.locator('#ui-dialog input[type=password]')).to_have_count(0)
                        expect(page.locator('#ui-dialog').get_by_text('Interface update',exact=True)).to_have_count(0)
                        expect(page.locator('#ui-dialog [data-update-backups]')).to_have_count(0)
                        page.locator('#ui-dialog-close').click()
                        expect(page.locator('#ui-dialog')).not_to_be_visible()
                        expect(page.locator('#dashboard')).to_be_visible()
                        expect(node_tile).to_contain_text('Standalone')
                        node_tile.get_by_role('button',name='Manage').click()
                        expect(page.locator('#ui-dialog')).to_be_visible()
                        expect(page.locator('#ui-dialog-title')).to_contain_text('Fixture PVE')
                        page.locator('#ui-dialog-close').click()
                        expect(node_tile).to_be_visible()
                        for width in (390,1360):
                            page.set_viewport_size({'width':width,'height':844})
                            for route in ('ups','nodes','protection','policy','events','history','settings','dashboard'):
                                page.evaluate('route=>location.hash=route',route)
                                area=page.locator('#'+route)
                                expect(area).to_be_visible()
                                assert area.evaluate('x=>x.getBoundingClientRect().top>=document.querySelector("header").getBoundingClientRect().bottom'), (width,route,area.bounding_box(),page.locator('header').bounding_box())
                                assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
                            expect(page.locator('#dashboard').get_by_text('Configured shutdown sequence')).to_have_count(0)
                            expect(page.locator('#dashboard .section-links button')).to_have_count(2)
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
                        expect(page.locator('#ups .legend')).to_have_count(0)
                        page.locator('nav a[data-nav=dashboard]').click()
                        for tile_name in ('Proxmox nodes','Clusters'):
                            page.locator('#dashboard .summary-link[href="#nodes"]').filter(has_text=tile_name).click()
                            expect(page.locator('#nodes')).to_be_visible()
                            if tile_name=='Proxmox nodes':
                                page.locator('nav a[data-nav=dashboard]').click()
                        expect(page.locator('#assignment-table select[name=cluster]')).to_be_visible()
                        expect(page.locator('#protection-page-title')).to_have_text('Proxmox')
                        expect(page.locator('#assignment-table article.inventory-node')).to_have_count(1)
                        expect(page.locator('#assignment-table .power-icon')).to_have_count(1)
                        expect(page.locator('#node-maintenance')).not_to_have_attribute('open','')
                        for width in (2560, 1920, 1366, 768, 390):
                            page.set_viewport_size({'width':width,'height':900})
                            assert page.locator('#nodes').evaluate('x=>x.scrollWidth<=x.clientWidth+1')
                        page.set_viewport_size({'width':1440,'height':900})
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
                        page.locator('[data-subnav=nodes]').click()
                        original=status['nodes']
                        status['nodes']=[]
                        page.reload()
                        page.evaluate("location.hash='dashboard'")
                        expect(page.locator('#dashboard-nodes')).to_contain_text('No Proxmox nodes configured')
                        page.locator('nav a[data-nav=protection]').click()
                        page.locator('[data-subnav=nodes]').click()
                        expect(page.locator('#nodes')).to_contain_text('No nodes configured')
                        page.locator('#node-maintenance > summary').click()
                        with page.expect_download(timeout=5000) as event:
                            page.get_by_role('button',name='Download cleanup script').click()
                        assert event.value.path().read_text()==ns['CLEANUP']
                        page.evaluate("Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>window.testCopy=text}})")
                        page.locator('#copy-cleanup').click()
                        assert ns['CLEANUP'] in page.evaluate('window.testCopy')
                        status['nodes']=original
                        page.reload()
                        page.locator('nav a[data-nav=protection]').click()
                        page.locator('[data-subnav=nodes]').click()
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
                        page.locator('[data-subnav=policy]').click()
                        expect(page.get_by_role('button',name='Enable protection',exact=True)).to_be_visible()
                        page.get_by_role('button',name='Enable protection',exact=True).click()
                        expect(page.get_by_role('button',name='Disable protection',exact=True)).to_be_visible()
                        assert calls.count('enable_protection')==1
                        page.get_by_role('button',name='Disable protection',exact=True).click()
                        expect(page.locator('#ui-dialog input[type=password]')).to_be_visible()
                        page.locator('#ui-dialog input[name=current]').fill('test password 12345')
                        page.locator('#ui-dialog').get_by_role('button',name='Disable protection',exact=True).click()
                        expect(page.get_by_role('button',name='Enable protection',exact=True)).to_be_visible()
                        assert calls.count('disable_protection')==1
                    if production:
                        page.locator('nav a[data-nav=nodes]').click()
                        page.set_viewport_size({'width':390,'height':844})
                        assert page.locator('#nodes').evaluate('x=>x.scrollWidth<=x.clientWidth+1')
                    else:
                        page.locator('nav a[data-nav=testing]').click()
                    if production:
                        page.locator('#theme-toggle').click()
                        assert page.locator('html').get_attribute('data-theme')=='light'
                        page.locator('#theme-toggle').click()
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
                        expect(page.locator('[data-result-route=nodes]')).to_contain_text('SYNTHETIC')
                        assert calls.count('manual_shutdown')==1
                        status['clusters']={'fixture':{'mode':'coordinated','deadline':180,'reserve':60,'fallback':'hold','outside':True}}
                        status['nodes'][0]['cluster']='fixture'
                        status['nodes'].append({'ip':'192.0.2.21','name':'Second PVE','pinned':True,'local':False,'receiver':'live','cluster':'fixture'})
                        page.reload()
                        page.locator('nav a[data-nav=dashboard]').click()
                        expect(page.locator('#dashboard-nodes')).to_contain_text('Second PVE')
                        page.locator('[data-dashboard-shutdown="cluster:fixture"]').click()
                        expect(confirm).to_contain_text('Second PVE')
                        confirm.get_by_role('button',name='Cancel').click()
                        expect(confirm).not_to_be_visible()
                        assert confirm.locator('input[name=review]').input_value()==''
                        assert confirm.locator('input[name=confirm]').input_value()==''
                        assert calls.count('manual_shutdown')==1,calls
                        page.locator('nav a[data-nav=protection]').click()
                        page.locator('[data-subnav=nodes]').click()
                        page.locator('[data-shutdown-target="192.0.2.20"]').click()
                        expect(confirm).to_be_visible()
                        confirm.get_by_role('button',name='Cancel').click()
                        expect(confirm).not_to_be_visible()
                        assert confirm.locator('input[name=review]').input_value()==''
                        assert confirm.locator('input[name=confirm]').input_value()==''
                        assert calls.count('manual_shutdown')==1,calls
                        page.locator('[data-shutdown-target="cluster:fixture"]').click()
                        expect(confirm).to_contain_text('Second PVE')
                        confirm.get_by_role('button',name='Continue').click()
                        confirm.get_by_role('button',name='Cancel').click()
                        expect(confirm).not_to_be_visible()
                        assert confirm.locator('input[name=review]').input_value()==''
                        assert confirm.locator('input[name=confirm]').input_value()==''
                        assert calls.count('manual_shutdown')==1,calls
                        assert calls.count('manual_shutdown')==1
                        page.locator('nav a[data-nav=nodes]').click()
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
                        expect(page.locator('[data-result-route=nodes]')).to_contain_text('SYNTHETIC')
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
                    if production:
                        status['ups']=[dict(ip='192.0.2.'+str(10+i),name=name,version='3',location=loc)
                                       for i,(name,loc) in enumerate(zip('DCBA',['East','West','East','West']))]
                        status['clusters']={k:dict(mode='independent') for k in ('Alpha','Beta')}
                        status['nodes']=[dict(ip='192.0.2.'+str(20+i),name='PVE '+str(i),pinned=True,
                                              local=False,receiver='live',cluster=k,ups_ips=[u['ip'] for u in status['ups'][2*i:2*i+2]])
                                         for i,k in enumerate(status['clusters'])]
                        anchors.clear()
                        page.set_viewport_size({'width':1366,'height':768})
                        page.reload()
                        page.locator('nav a[data-nav=history]').click()
                        summary=page.locator('#history-compare-status')
                        expect(summary).to_contain_text('4 / 4 devices loaded')
                        assert anchors[:4]==[None,'360','360','360'],anchors
                        cards=page.locator('#history .history-compare-card:visible')
                        expect(cards).to_have_count(4)
                        expect(cards.locator('[data-mini-metric]')).to_have_count(24)
                        for i in range(4):
                            expect(cards.nth(i).locator('[data-compare-stats=charge]')).to_have_text('Last 40% · Min 40% · Avg 73.3% · Max 100%')
                        for order,names in [('location','BDAC'),('cluster','CDAB'),('name','ABCD')]:
                            page.locator('#history-compare-sort').select_option(order)
                            expect(cards.locator('h3')).to_have_text(list(names))
                        page.locator('#history-compare-location').select_option('East')
                        expect(cards.locator('h3')).to_have_text(['B','D'])
                        page.locator('#history-compare-cluster').select_option('Alpha')
                        expect(cards.locator('h3')).to_have_text(['D'])
                        page.locator('#history-compare-location').select_option('')
                        page.locator('#history-compare-cluster').select_option('')
                        expect(summary).to_contain_text('4 / 4 devices loaded')
                        for width in (1280,1440,1920):
                            page.set_viewport_size({'width':width,'height':900})
                            page.locator('#theme-toggle').click()
                            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
                        page.locator('nav a[data-nav=dashboard]').click()
                    server.sessions.clear()
                    expect(page.locator('form[action="/login"]')).to_be_visible(timeout=12000)
                    assert not errors,errors
                    assert set(calls)==({'status','telemetry','testing_run'} if delivery else {'status','telemetry','manual_shutdown','save_ups','save_assignments','remove_node','logs','history','github_update','github_update_status','enable_protection','disable_protection','incident_summary'} if production else {'status','telemetry'}),calls
                    browser.close()
            finally: server.shutdown();worker.join(5)
    print('PASS: actual authenticated HTTPS + browser DOM, clock skew, genuine staleness, missing reading, broker failure/recovery, stopped monitoring, session expiry; no physical transport.')


if __name__=='__main__':
    verify(Path('src/pveups-web.py').read_text(),
           dict(ups=[dict(ip='192.0.2.10',name='Demo',version='3')],policy=dict(poll=5,charge=30,runtime=10,confirm=3,loss_timeout=0)),
           production=True)
