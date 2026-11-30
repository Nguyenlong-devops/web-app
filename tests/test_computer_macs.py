"""Test actual management handlers without connecting to AD or a live database."""
import ast
import csv
import io
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from flask import Flask, request, session, jsonify, make_response
from inventory import parse_asset_date, validate_dates
from mac_addresses import normalize_mac
from date_formats import display_date


class Cursor:
    def __init__(self, replies=(), rows=()):
        self.replies = iter(replies)
        self.rows = rows
        self.calls = []

    def execute(self, sql, params=()):
        if params:
            assert sql.count('%s') == len(params), (sql, params)
        self.calls.append((' '.join(sql.split()), params))

    def fetchone(self): return next(self.replies)
    def fetchall(self): return self.rows
    def close(self): pass


class ComputerMacTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.secret_key = 'test-only'
        source = Path(__file__).resolve().parents[1] / 'app/app.py'
        module = ast.parse(source.read_text(encoding='utf-8'))
        functions = []
        for node in module.body:
            if isinstance(node, ast.FunctionDef) and node.name in (
                    'api_create_computer', 'api_update_computer', 'api_get_computers',
                    'export_computers_csv', 'api_import_computers'):
                node.decorator_list = []
                functions.append(node)
        self.conn = Mock()
        self.log = Mock()
        self.env = dict(request=request, session=session, jsonify=jsonify, make_response=make_response,
                        parse_asset_date=parse_asset_date, validate_dates=validate_dates,
                        normalize_mac=normalize_mac, get_db_connection=lambda:self.conn,
                        write_log=self.log, csv=csv, io=io, display_date=display_date)
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(source), 'exec'), self.env)

    def call(self, name, data, cursor, *args):
        self.conn.cursor.return_value = cursor
        with self.app.test_request_context(json=data, method='POST'):
            session['user'] = 'admin'
            return self.env[name](*args)

    def test_normalization_and_invalid_input(self):
        for value in ('aabbccddeeff', 'aa-bb-cc-dd-ee-ff', 'aabb.ccdd.eeff', ' AA:BB:CC:DD:EE:FF '):
            self.assertEqual(normalize_mac(value), 'AA:BB:CC:DD:EE:FF')
        for value in ('', None, '  '): self.assertEqual(normalize_mac(value), '')
        for value in ('aa:bb-cc:dd:ee:ff', 'GG:BB:CC:DD:EE:FF', '1234', 42, ['AA']):
            with self.subTest(value=value), self.assertRaises(ValueError): normalize_mac(value)

    def test_create_writes_both_normalized_macs(self):
        cursor = Cursor(replies=[(7,)])
        response = self.call('api_create_computer', dict(computer_name='PC', mac_lan='aabbccddeeff',
                             mac_wifi='1122.3344.5566'), cursor)
        self.assertEqual(response.json['status'], 'success')
        sql, params = cursor.calls[0]
        columns = sql.split('(',1)[1].split(')',1)[0].split(',')
        saved = dict(zip(columns,params))
        self.assertEqual(saved['mac_lan'],'AA:BB:CC:DD:EE:FF')
        self.assertEqual(saved['mac_wifi'],'11:22:33:44:55:66')
        self.conn.commit.assert_called_once()

    def test_update_preserves_omitted_mac_clears_blank_and_logs_change(self):
        # Match the SELECT column order used for the before/after audit comparison.
        old = ['AA:BB:CC:DD:EE:FF','11:22:33:44:55:66',None,None,
               '', '', 'PC', '', '', '', '', '', '', '', '', 'in_use', '']
        cursor = Cursor(replies=[(None,None), tuple(old)])
        response = self.call('api_update_computer',dict(computer_name='PC',mac_wifi=''),cursor,7)
        self.assertEqual(response.json['status'],'success')
        mac_update = next(params for sql,params in cursor.calls if sql.startswith('UPDATE computers SET mac_lan='))
        self.assertEqual(mac_update,('AA:BB:CC:DD:EE:FF','',7))
        self.assertIn('MAC Wi-Fi',str(self.log.call_args))
        self.assertIn('11:22:33:44:55:66',str(self.log.call_args))

    def test_invalid_mac_rejected_before_database_write(self):
        for name,args in [('api_create_computer',()),('api_update_computer',(7,))]:
            cursor = Cursor()
            response,status = self.call(name,dict(computer_name='PC',mac_lan='bad'),cursor,*args)
            self.assertEqual(status,400)
            self.assertEqual(response.json['status'],'error')
            self.assertEqual(cursor.calls,[])

    def test_admin_list_and_csv_include_mac_fields(self):
        row = [7,'TS','Laptop','PC','','','','','','','','','in_use','',None,'',
               '', '', '', '', '', '', None, None, 'AA:BB:CC:DD:EE:FF','11:22:33:44:55:66']
        response = self.call('api_get_computers',{},Cursor(rows=[tuple(row)]))
        self.assertEqual(response.json['computers'][0]['mac_lan'],'AA:BB:CC:DD:EE:FF')
        self.assertEqual(response.json['computers'][0]['mac_wifi'],'11:22:33:44:55:66')
        export_row = ['']*20 + ['AA:BB:CC:DD:EE:FF','11:22:33:44:55:66',None,None]
        response = self.call('export_computers_csv',{},Cursor(rows=[tuple(export_row)]))
        rows = list(csv.DictReader(io.StringIO(response.data.decode('utf-8-sig'))))
        self.assertEqual(rows[0]['MAC LAN'],'AA:BB:CC:DD:EE:FF')
        self.assertEqual(rows[0]['MAC Wi-Fi'],'11:22:33:44:55:66')

    def test_csv_import_preserves_missing_columns_and_validates_present_values(self):
        for extra,expected in [('',[]),(',MAC LAN,MAC Wi-Fi',[('AA:BB:CC:DD:EE:FF',7),('',7)])]:
            cursor = Cursor(replies=[(7,)], rows=[])
            self.conn.cursor.return_value = cursor
            content = 'Mã Tài Sản,Tên'+extra+'\nTS,PC'+(',aabbccddeeff,' if extra else '')+'\n'
            with self.app.test_request_context(method='POST',data={'file':(io.BytesIO(content.encode()),'computers.csv')}):
                session['user'] = 'admin'
                response = self.env['api_import_computers']()
            self.assertEqual(response.json['status'],'success')
            updates = [params for sql,params in cursor.calls if sql.startswith(('UPDATE computers SET mac_lan=', 'UPDATE computers SET mac_wifi='))]
            self.assertEqual(updates,expected)

    def test_invalid_csv_mac_rolls_back_import(self):
        cursor = Cursor(replies=[(7,)], rows=[])
        self.conn.cursor.return_value = cursor
        content = b'M\xc3\xa3 T\xc3\xa0i S\xe1\xba\xa3n,T\xc3\xaan,MAC LAN\nTS,PC,bad\n'
        with self.app.test_request_context(method='POST',data={'file':(io.BytesIO(content),'computers.csv')}):
            session['user'] = 'admin'
            response = self.env['api_import_computers']()
        self.assertEqual(response.json['status'],'error')
        self.conn.rollback.assert_called_once()
        self.conn.commit.assert_not_called()


if __name__ == '__main__': unittest.main()
