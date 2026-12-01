"""QR rendering and access rules; no production database required."""
import os
import csv
import io
import ast
import re
import secrets
import sys
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from functools import wraps
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from flask import Flask, abort, session, request, redirect, url_for
from asset_qr import asset_link, register_asset_qr
from date_formats import LOCAL_TZ


class Cursor:
    open_rounds = []
    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def execute(self, sql, params):
        self.sql = sql
        self.cid = params[0]
        if 'FROM computers' in sql:
            assert 'bitlocker_c' not in sql
            assert 'mac_lan' not in sql and 'mac_wifi' not in sql

    def fetchone(self):
        if 'COUNT(*) FILTER' in self.sql:
            return {'expired':2,'due':3}
        return {'id': 7, 'computer_name': 'PC-<test>', 'asset_code': 'TS-007',
                'cpu':'Core i5', 'ram':'16 GB', 'bitlocker_c':'SECRET-RECOVERY-KEY'} if self.cid == 7 else None

    def fetchall(self):
        if 'FROM inventory_rounds' in self.sql:
            assert "r.status='open'" in self.sql
            assert 'i.computer_id=%s' in self.sql
            return self.open_rounds
        if 'id=ANY' in self.sql:
            return [{'id':cid, 'computer_name':f'PC-{cid}', 'asset_code':f'TS-{cid:03}'}
                    for cid in self.cid if cid <= 150]
        return [{'sam_account_name':'alice'}]


class Connection:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def cursor(self, **kwargs):
        return Cursor()

    def close(self):
        pass


class QRTests(unittest.TestCase):
    def setUp(self):
        Cursor.open_rounds = []
        self.app = Flask(__name__, template_folder=str(Path(__file__).resolve().parents[1] / 'app/templates'))
        self.app.secret_key = 'test-only'
        self.app.testing = True
        self.app.add_url_rule('/inventory', endpoint='inventory.page', view_func=lambda: 'Inventory')

        @self.app.route('/login')
        def login():
            return 'Login'

        def admin_required(f):
            @wraps(f)
            def wrapped(*args, **kwargs):
                if not session.get('is_admin'):
                    abort(403)
                return f(*args, **kwargs)
            return wrapped

        register_asset_qr(self.app, Connection, admin_required)
        self.client = self.app.test_client()
        self.env = patch.dict(os.environ, {'ASSET_PUBLIC_BASE_URL':''})
        self.env.start()
        self.addCleanup(self.env.stop)

    def as_user(self, name, admin=False):
        with self.client.session_transaction() as sess:
            sess.update(user=name, is_admin=admin)

    def test_anonymous_scan_shows_guest_information_without_login(self):
        response = self.client.get('/assets/7')
        self.assertEqual(response.status_code,200)
        html = response.get_data(as_text=True)
        self.assertIn('Khách',html)
        self.assertIn('warranty-summary warranty-unknown',html)
        self.assertIn('Chưa có ngày hết hạn bảo hành',html)
        self.assertIn('PC-&lt;test&gt;',html)
        self.assertNotIn('SECRET-RECOVERY-KEY',html)
        self.assertNotIn('guestInventoryLink',html)
        self.assertEqual(response.headers['Cache-Control'],'no-store')
        with self.client.session_transaction() as sess:
            self.assertNotIn('asset_return_to',sess)
            self.assertNotIn('user',sess)
        self.assertEqual(self.client.get('/assets/999').status_code,404)

    def test_guest_detail_shows_remaining_and_expired_warranty_days(self):
        today = datetime.now(LOCAL_TZ).date()
        for days, css, label in [(45,'valid','Còn 45 ngày'),(7,'due','Còn 7 ngày'),
                                  (0,'due','Hết hạn bảo hành hôm nay'),
                                  (-5,'expired','Đã hết hạn bảo hành 5 ngày')]:
            with self.subTest(days=days):
                expiry = today + timedelta(days=days)
                computer = dict(id=7,computer_name='PC-7',asset_code='TS-007',warranty_expiry_date=expiry)
                with patch.object(Cursor,'fetchone',return_value=computer):
                    response = self.client.get('/assets/7')
                html = response.get_data(as_text=True)
                self.assertEqual(response.status_code,200)
                self.assertIn('warranty-summary warranty-'+css,html)
                self.assertIn(label,html)
                self.assertIn(expiry.strftime('%d/%m/%Y'),html)

    def test_guest_inventory_requires_login_and_resumes_same_device(self):
        Cursor.open_rounds=[{'id':10,'name':'Đợt tháng 11','item_id':42,'completed':False}]
        html = self.client.get('/assets/7').get_data(as_text=True)
        self.assertIn('id="guestInventoryLink"',html)
        self.assertIn('href="/assets/7/inventory"',html)
        self.assertNotIn('id="scanInventoryForm"',html)
        self.assertNotIn('Đợt tháng 11',html)
        response = self.client.get('/assets/7/inventory')
        self.assertEqual(response.status_code,302)
        self.assertTrue(response.location.endswith('/login'))
        with self.client.session_transaction() as sess:
            self.assertEqual(sess['asset_return_to'],'/assets/7/inventory')
        self.as_user('admin',True)
        response = self.client.get('/assets/7/inventory')
        self.assertEqual(response.location,'/inventory?round_id=10&item_id=42')
        self.assertEqual(self.client.get('/assets/7').status_code,200)
        self.assertEqual(self.client.get('/assets/7/inventory').location,response.location)
        Cursor.open_rounds=[]
        self.assertEqual(self.client.get('/assets/7/inventory').location,'/assets/7')
        Cursor.open_rounds=[{'id':10,'name':'A','item_id':42,'completed':False},
                            {'id':11,'name':'B','item_id':43,'completed':False}]
        self.assertEqual(self.client.get('/assets/7/inventory').location,'/assets/7')
        self.as_user('alice')
        self.assertEqual(self.client.get('/assets/7/inventory').status_code,403)

    def test_detail_permissions_escaping_and_no_recovery_key(self):
        self.as_user('bob')
        self.assertEqual(self.client.get('/assets/7').status_code,200)
        self.as_user('ALICE')
        response = self.client.get('/assets/7')
        self.assertEqual(response.status_code,200)
        html = response.get_data(as_text=True)
        self.assertIn('PC-&lt;test&gt;',html)
        self.assertIn('showModal()',html)
        self.assertNotIn('SECRET-RECOVERY-KEY',html)
        self.assertEqual(self.client.get('/assets/7/qr').status_code,403)
        self.as_user('admin',True)
        self.assertEqual(self.client.get('/assets/7').status_code,200)
        self.assertEqual(self.client.get('/assets/999').status_code,404)

    def test_actual_login_preserves_only_local_asset_return_paths(self):
        source = Path(__file__).resolve().parents[1] / 'app/app.py'
        module = ast.parse(source.read_text(encoding='utf-8'))
        login = next(n for n in module.body if isinstance(n,ast.FunctionDef) and n.name=='login')
        login.decorator_list = []
        cfg = dict(id='test',domain_suffix='@example.local',ldap_host='dc',base_dn='DC=example',admin_group_dn='CN=Domain Admins')
        ldap = Mock()
        ldap.bind.return_value = True
        ldap.entries = []
        env = dict(request=request,session=session,redirect=redirect,url_for=url_for,_re=re,
                   secrets=secrets,list_active_domain_configs=lambda:[cfg],
                   get_domain_config_by_id=lambda _:cfg,Server=Mock(),Connection=Mock(return_value=ldap),
                   write_log=Mock(),get_ad_users_and_groups=Mock())
        exec(compile(ast.Module(body=[login],type_ignores=[]),str(source),'exec'),env)
        self.app.add_url_rule('/',endpoint='index',view_func=lambda:'Portal')
        self.app.add_url_rule('/login',endpoint='actual_login',view_func=env['login'],methods=['POST'])
        for target,expected in [('/assets/7/inventory','/assets/7/inventory'),('/assets/7','/assets/7'),
                                ('https://other.example/','/'),('//other.example/assets/7','/'),
                                ('/assets/7/inventory?next=https://other.example','/')]:
            with self.subTest(target=target):
                with self.client.session_transaction() as sess:
                    sess.clear()
                    sess['asset_return_to'] = target
                with patch('threading.Thread'):
                    response = self.client.post('/login',data={'username':'admin','password':'test'})
                self.assertEqual(response.location,expected)
                with self.client.session_transaction() as sess:
                    self.assertEqual(sess['user'],'admin')
                    self.assertNotIn('asset_return_to',sess)

    def test_warranty_alert_summary_requires_admin(self):
        self.as_user('alice')
        self.assertEqual(self.client.get('/api/assets/warranty-alerts').status_code,403)
        self.as_user('admin',True)
        result=self.client.get('/api/assets/warranty-alerts')
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json['due'],3)
        self.assertEqual(result.json['expired'],2)
        self.assertEqual(result.json['warning_days'],30)
        self.assertRegex(result.json['today'],r'^\d{4}-\d{2}-\d{2}$')

    def test_bulk_print_permissions_validation_and_pagination(self):
        self.as_user('alice')
        self.assertEqual(self.client.get('/assets/qr/print?ids=7,8').status_code,403)
        self.as_user('admin',True)
        for ids in ('','0','-1','abc','7,,8','2147483648',','.join(['7']*501)):
            self.assertEqual(self.client.get('/assets/qr/print',query_string={'ids':ids}).status_code,400)
        self.assertEqual(self.client.get('/assets/qr/print?ids=7,999').status_code,400)
        response = self.client.get('/assets/qr/print?ids=8,7,8')
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code,200)
        self.assertEqual(html.count('class="qr-label"'),2)
        self.assertNotIn('TS-007',html)
        self.assertIn('QR 20 × 20 mm',html)
        self.assertIn('9 cột × 11 hàng',html)
        self.assertLess(html.index('title="PC-8"'),html.index('title="PC-7"'))
        self.assertIn('data:image/svg+xml;base64,',html)
        self.assertIn('window.print()',html)
        response = self.client.get('/assets/qr/print',query_string={'ids':','.join(map(str,range(1,100)))})
        html = response.get_data(as_text=True)
        self.assertEqual(html.count('class="sheet"'),1)
        self.assertEqual(html.count('class="qr-label"'),99)
        response = self.client.get('/assets/qr/print',query_string={'ids':','.join(map(str,range(1,101)))})
        html = response.get_data(as_text=True)
        self.assertEqual(html.count('class="sheet"'),2)
        self.assertEqual(html.count('class="qr-label"'),100)

    def test_brother_csv_permissions_validation_order_and_urls(self):
        endpoint = '/assets/qr/brother.csv'
        self.assertEqual(self.client.get(endpoint+'?ids=7').status_code,403)
        self.as_user('admin',True)
        for ids in ('','0','-1','abc','7,,8','2147483648',','.join(['7']*501),'7,999'):
            with self.subTest(ids=ids[:20]):
                self.assertEqual(self.client.get(endpoint,query_string={'ids':ids}).status_code,400)
        with patch.dict(os.environ,{'ASSET_PUBLIC_BASE_URL':'http://192.168.99.82'}):
            response = self.client.get(endpoint+'?ids=8,7,8')
        self.assertEqual(response.status_code,200)
        self.assertIn('attachment',response.headers['Content-Disposition'])
        self.assertIn('brother-dk22211-assets.csv',response.headers['Content-Disposition'])
        self.assertEqual(response.headers['Cache-Control'],'no-store')
        self.assertTrue(response.data.startswith(b'\xef\xbb\xbf'))
        records = list(csv.DictReader(io.StringIO(response.data.decode('utf-8-sig'))))
        self.assertEqual(records,[{'DeviceName':'PC-8','QRCodeURL':'http://192.168.99.82/assets/8'},
                                  {'DeviceName':'PC-7','QRCodeURL':'http://192.168.99.82/assets/7'}])
        name = 'Máy "IT", tầng 2\nThiết bị'
        with patch.object(Cursor,'fetchall',return_value=[dict(id=7,computer_name=name,asset_code='TS-007')]):
            response = self.client.get(endpoint+'?ids=7')
        records = list(csv.DictReader(io.StringIO(response.data.decode('utf-8-sig'))))
        self.assertEqual(records[0]['DeviceName'],name)
        self.assertEqual(set(records[0]),{'DeviceName','QRCodeURL'})

    def test_brother_roll_layout_keeps_selection_and_single_label_pages(self):
        endpoint = '/assets/qr/print?layout=dk22211&ids=8,7,8'
        self.assertEqual(self.client.get(endpoint).status_code,403)
        self.as_user('admin',True)
        response = self.client.get(endpoint)
        self.assertEqual(response.status_code,200)
        html = response.get_data(as_text=True)
        self.assertIn('asset-qr-roll.css',html)
        self.assertIn('29 × 30 mm',html)
        self.assertIn('QR 25 × 25 mm',html)
        self.assertEqual(html.count('class="roll-label"'),2)
        self.assertLess(html.index('title="PC-8"'),html.index('title="PC-7"'))
        self.assertIn('DeviceName',html)
        self.assertIn('QRCodeURL',html)
        self.assertIn('Auto Cut / Cut Every 1 label',html)
        self.assertIn('/assets/qr/brother.csv?ids=8,7',html)
        self.assertNotIn('TS-007',html)
        self.assertNotIn('class="sheet"',html)
        self.assertEqual(self.client.get('/assets/qr/print?layout=invalid&ids=7').status_code,400)
        self.assertEqual(self.client.get('/assets/qr/print?layout=dk22211&ids=999').status_code,400)

    def test_scan_shows_inventory_only_for_open_matching_rounds(self):
        self.as_user('admin',True)
        html=self.client.get('/assets/7').get_data(as_text=True)
        self.assertNotIn('id="scanInventoryForm"',html)
        Cursor.open_rounds=[{'id':10,'name':'Đợt tháng 11','item_id':42,'completed':False}]
        html=self.client.get('/assets/7').get_data(as_text=True)
        self.assertIn('id="scanInventoryForm"',html)
        self.assertIn('name="round_id" value="10"',html)
        self.assertIn('name="item_id" value="42"',html)
        self.assertIn('Kiểm kê tài sản',html)
        self.assertNotIn('id="scanRoundSelect"',html)
        Cursor.open_rounds.append({'id':11,'name':'Đợt IT','item_id':43,'completed':True})
        html=self.client.get('/assets/7').get_data(as_text=True)
        self.assertIn('id="scanRoundSelect"',html)
        self.assertIn('value="11" data-item-id="43"',html)
        self.as_user('alice')
        self.assertNotIn('id="scanInventoryForm"',self.client.get('/assets/7').get_data(as_text=True))

    def test_embedded_qr_keeps_download_and_frame_scoped_print(self):
        self.as_user('admin',True)
        result=self.client.get('/assets/7/qr?embedded=1')
        self.assertEqual(result.status_code,200)
        html=result.get_data(as_text=True)
        self.assertIn('class="qr-embedded"',html)
        self.assertIn('data-qr-page',html)
        self.assertIn('download=1',html)
        self.assertNotIn('TS-007',html)
        self.assertIn('window.print()',html)
        self.assertNotIn('← Portal',html)
        self.assertIn('parent.closeAssetQrModal',html)
        plain=self.client.get('/assets/7/qr').get_data(as_text=True)
        self.assertNotIn('class="qr-embedded"',plain)
        self.assertIn('← Portal',plain)
        self.as_user('alice')
        self.assertEqual(self.client.get('/assets/7/qr?embedded=1').status_code,403)

    def test_qr_label_download_and_internal_base_url(self):
        self.as_user('admin',True)
        with patch.dict(os.environ, {'ASSET_PUBLIC_BASE_URL':'http://192.168.99.10:8080/'}):
            response = self.client.get('/assets/7/qr')
            self.assertEqual(response.status_code,200)
            self.assertIn('http://192.168.99.10:8080/assets/7',response.get_data(as_text=True))
            self.assertIn('window.print()',response.get_data(as_text=True))
            svg = self.client.get('/assets/7/qr.svg?download=1')
            self.assertEqual(svg.status_code,200)
            self.assertEqual(svg.mimetype,'image/svg+xml')
            self.assertIn('attachment',svg.headers['Content-Disposition'])
            self.assertIn(b'<svg',svg.data)
            self.assertIn(b'<path',svg.data)
        with self.app.test_request_context(base_url='http://192.168.1.10:80'):
            self.assertEqual(asset_link(7),'http://192.168.1.10/assets/7')
        for invalid in ('javascript:alert(1)', 'https://a/b', 'https://user:pass@a', 'https://a?b=1'):
            with patch.dict(os.environ, {'ASSET_PUBLIC_BASE_URL':invalid}):
                self.assertEqual(self.client.get('/assets/7/qr').status_code,400)


if __name__ == '__main__':
    unittest.main()
