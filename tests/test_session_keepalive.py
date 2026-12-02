import ast
import sys
import unittest
from pathlib import Path
from datetime import timedelta
from unittest.mock import patch
from flask import Flask, request, session, jsonify, redirect, url_for


class SessionKeepaliveTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.secret_key = 'test-only'
        self.app.config.update(PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),SESSION_REFRESH_EACH_REQUEST=True)
        source = Path(__file__).resolve().parents[1] / 'app/app.py'
        nodes = []
        for node in ast.parse(source.read_text(encoding='utf-8')).body:
            if isinstance(node,ast.FunctionDef) and node.name in ('_enforce_idle_session_timeout','_csrf_protect','_is_ajax_request','login_required','session_keepalive'):
                node.decorator_list = [] if node.name != 'session_keepalive' else [ast.Name(id='login_required',ctx=ast.Load())]
                nodes.append(node)
        env = dict(request=request,session=session,jsonify=jsonify,redirect=redirect,url_for=url_for,
                   DEMO_MODE=False,_CSRF_EXEMPT_PATHS={'/login'})
        module = ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[]))
        exec(compile(module,str(source),'exec'),env)
        self.app.before_request(env['_enforce_idle_session_timeout'])
        self.app.before_request(env['_csrf_protect'])
        self.app.add_url_rule('/api/session/keepalive',view_func=env['session_keepalive'],methods=['POST'])
        @self.app.route('/login',methods=['POST'])
        def login():
            session.update(user='admin',csrf_token='test-token')
            return 'ok'
        self.client=self.app.test_client()

    def heartbeat(self,token='test-token'):
        return self.client.post('/api/session/keepalive',headers={'Accept':'application/json','X-CSRF-Token':token})

    def test_requires_authentication_and_csrf(self):
        self.assertEqual(self.heartbeat().status_code,401)
        self.client.post('/login')
        self.assertEqual(self.heartbeat('wrong').status_code,403)
        response=self.heartbeat()
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json['idle_timeout_seconds'],900)
        self.assertEqual(response.headers['Cache-Control'],'no-store')
        self.assertEqual(self.client.get('/api/session/keepalive').status_code,405)

    def test_sliding_session_survives_active_requests_and_expired_session_is_not_revived(self):
        clock=2000000000
        with patch('itsdangerous.timed.TimestampSigner.get_timestamp',side_effect=lambda:clock):
            self.client.post('/login')
            original=self.client.get_cookie('session').value
            for _ in range(4):
                clock+=600
                response=self.heartbeat()
                self.assertEqual(response.status_code,200)
            self.assertNotEqual(self.client.get_cookie('session').value,original)
            clock+=901
            self.assertEqual(self.heartbeat().status_code,401)
            with self.client.session_transaction() as current:
                self.assertNotIn('user',current)


if __name__=='__main__':unittest.main()
