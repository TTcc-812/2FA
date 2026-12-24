"""Run with Playwright and Chromium, serving the project on localhost:8177."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright

URL = 'http://127.0.0.1:8177/'
PASSWORD = 'test-only-password'
DATA = {
    'groups': [{'id': 'g1', 'name': '甲'}, {'id': 'g2', 'name': '乙'}],
    'envs': {'g1': [{'id': 'prod', 'name': '线上'}, {'id': 'e1', 'name': '预发'}],
             'g2': [{'id': 'prod', 'name': '线上'}], '': []},
    'board': [
        dict(groupId='g2', env='prod', label='B', secret='JBSWY3DPEHPK3PXP'),
        dict(groupId='g1', env='e1', label='A', secret='MZXW6YTBOI', fav=True, used=100),
        dict(groupId='', label='测试', secret='MZXW6YTB')],
    'v2prefs': dict(filter='all', sort='custom', mask=True, envBy={'g:g1': 'e1'}),
}

def state(p):
    return p.evaluate("""keys => Object.fromEntries(keys.map(k =>
        [k,JSON.parse(localStorage.getItem('simple2fa.'+k))]))""", list(DATA))

def menu(p, action):
    p.click('#nMore')
    p.click('[data-act="'+action+'"]')
    return p.locator('.n-backup')

def reload_click(p, button):
    with p.expect_navigation():
        button.click()
    p.wait_for_selector('#nMore')

def preview(p, path, encrypted=False):
    dlg = menu(p, 'restore')
    dlg.locator('input[type=file]').set_input_files(path)
    pw = dlg.locator('input[type=password]')
    if not encrypted:
        dlg.locator('.n-primary').click()
        dlg.locator('select').wait_for()
        assert not pw.count()
        return dlg
    if encrypted:
        before = state(p)
        pw.fill('wrong-password')
        dlg.locator('.n-primary').click()
        dlg.locator('[role=alert]').wait_for()
        assert state(p) == before
    pw.fill(PASSWORD)
    dlg.locator('.n-primary').click()
    dlg.locator('select').wait_for()
    return dlg

with sync_playwright() as driver, TemporaryDirectory() as folder:
    browser = driver.chromium.launch(executable_path=os.getenv('CHROMIUM') or None)
    errors = []
    old, fresh = browser.new_page(), browser.new_page()
    for page in [old, fresh]:
        page.set_default_timeout(4000)
        page.on('pageerror', lambda e: errors.append(str(e)))
        page.goto(URL)
        page.wait_for_selector('#nMore')
    old.evaluate("""data => Object.entries(data).forEach(([k,v]) =>
        localStorage.setItem('simple2fa.'+k, JSON.stringify(v)))""", DATA)
    old.reload()
    for partial in [False, True]:
        dlg = menu(old, 'export')
        if partial:
            dlg.locator('.backup-options > label input').uncheck()
            dlg.locator('.backup-tree > div').first.get_by_text('预发').click()
            assert '1 个账号' in dlg.locator('[role=status]').inner_text()
        assert not dlg.locator('input[type=password]:visible').count()
        if not partial:
            dlg.get_by_label('加密备份', exact=True).check()
            for field in dlg.locator('input[type=password]').all():
                field.fill(PASSWORD)
        with old.expect_download() as download:
            dlg.locator('.n-primary').click()
        path = Path(folder) / download.value.suggested_filename
        download.value.save_as(path)
        assert (b'MZXW6YTBOI' in path.read_bytes()) == partial
        dlg = preview(fresh, path, encrypted=not partial)
        if partial:
            assert dlg.locator('option').count() == 1
            reload_click(fresh, dlg.locator('.n-primary'))
            assert state(fresh)['board'] == DATA['board'][1:2]
            dlg = preview(fresh, path)
            assert '新增 0' in dlg.locator('[role=status]').inner_text()
        else:
            assert dlg.locator('select').input_value() == 'replace'
            fresh.once('dialog', lambda d: d.accept())
        reload_click(fresh, dlg.locator('.n-primary'))
        if not partial:
            assert state(fresh) == DATA, state(fresh)
            fresh.evaluate('localStorage.clear()')
            fresh.reload()
        else:
            assert len(state(fresh)['board']) == 1
    old.click('#nToOld')
    old.wait_for_selector('#btnExport')
    old.click('#btnRestore')
    old.wait_for_selector('.n-backup input[type=file]')
    assert state(old) == DATA
    assert not errors, errors
    print('Backup tests passed')
    browser.close()
