"""Stable internal asset links and printable SVG QR labels."""
import io
import base64
import os
import csv
from urllib.parse import urlsplit
from datetime import datetime, timedelta

from flask import Blueprint, abort, redirect, render_template, request, send_file, session, url_for, jsonify
from psycopg2.extras import RealDictCursor

from inventory import FIELDS
from date_formats import display_date, warranty_status, LOCAL_TZ


def asset_link(cid):
    base = os.environ.get('ASSET_PUBLIC_BASE_URL', '').strip().rstrip('/') or request.host_url.rstrip('/')
    parts = urlsplit(base)
    if parts.scheme not in ('http', 'https') or not parts.netloc or parts.username or parts.password or parts.query or parts.fragment or parts.path:
        abort(400, 'ASSET_PUBLIC_BASE_URL cần có dạng https://portal.noibo hoặc http://IP:port')
    return f'{base}/assets/{cid}'


def register_asset_qr(app, get_db_connection, admin_required):
    bp = Blueprint('asset_qr', __name__)
    app.jinja_env.filters['date_display'] = display_date

    @bp.route('/api/assets/warranty-alerts')
    @admin_required
    def warranty_alerts():
        today = datetime.now(LOCAL_TZ).date()
        conn = get_db_connection()
        try:
            with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute('''SELECT
                    COUNT(*) FILTER (WHERE warranty_expiry_date < %s)::int AS expired,
                    COUNT(*) FILTER (WHERE warranty_expiry_date BETWEEN %s AND %s)::int AS due
                    FROM computers''', (today, today, today + timedelta(days=30)))
                summary = dict(cur.fetchone())
            return jsonify(**summary, today=today.isoformat(), warning_days=30)
        finally:
            conn.close()

    def qr_bytes(link, border=4):
        import qrcode
        from qrcode.image.svg import SvgPathImage
        output = io.BytesIO()
        qrcode.make(link, image_factory=SvgPathImage, box_size=10, border=border).save(output)
        return output.getvalue()

    def selected_computers():
        raw = request.args.get('ids', '').split(',')
        if not raw or len(raw) > 500 or any(not x.isascii() or not x.isdigit() or len(x) > 10 for x in raw):
            abort(400, 'Chọn từ 1 đến 500 thiết bị để in QR.')
        ids = list(dict.fromkeys(int(x) for x in raw))
        if any(x < 1 or x > 2147483647 for x in ids):
            abort(400, 'ID thiết bị không hợp lệ.')
        conn = get_db_connection()
        try:
            with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute('SELECT id,computer_name,asset_code FROM computers WHERE id=ANY(%s)', (ids,))
                found = {row['id']: row for row in cur.fetchall()}
        finally:
            conn.close()
        if len(found) != len(ids):
            abort(400, 'Một số thiết bị đã bị xóa. Hãy tải lại danh sách trước khi in.')
        return [found[cid] for cid in ids]

    @bp.route('/assets/qr/brother.csv')
    @admin_required
    def brother_csv():
        computers = selected_computers()
        output = io.StringIO(newline='')
        writer = csv.writer(output)
        writer.writerow(['DeviceName', 'QRCodeURL'])
        for computer in computers:
            writer.writerow([computer['computer_name'], asset_link(computer['id'])])
        response = send_file(io.BytesIO(output.getvalue().encode('utf-8-sig')),
            mimetype='text/csv; charset=utf-8', as_attachment=True,
            download_name='brother-dk22211-assets.csv', max_age=0)
        response.headers['Cache-Control'] = 'no-store'
        return response

    @bp.route('/assets/qr/print')
    @admin_required
    def bulk_labels():
        layout = request.args.get('layout', 'a4')
        if layout not in ('a4', 'dk22211', 'dk11201'):
            abort(400, 'Khổ tem không hợp lệ.')
        computers = selected_computers()
        labels = []
        for computer in computers:
            cid = computer['id']
            link = asset_link(cid)
            qr_border = 2 if layout == 'dk11201' else 4
            labels.append({**computer, 'qr_src': 'data:image/svg+xml;base64,' + base64.b64encode(qr_bytes(link, border=qr_border)).decode('ascii')})
        template = 'asset_qr_roll.html' if layout == 'dk22211' else ('asset_qr_dk11201.html' if layout == 'dk11201' else 'asset_qr_bulk.html')
        return render_template(template,
            labels=labels, sheets=[labels[i:i+99] for i in range(0,len(labels),99)],
            label_groups=[labels[i:i+4] for i in range(0, len(labels), 4)],
            count=len(labels), base_link=asset_link(labels[0]['id']),
            selection_ids=','.join(str(c['id']) for c in computers))

    def get_computer(cid):
        conn = get_db_connection()
        try:
            with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                # Whitelist information fields; recovery keys never enter this view.
                columns = ','.join('c.' + k for k in FIELDS)
                cur.execute('SELECT c.id,' + columns + ' FROM computers c WHERE c.id=%s', (cid,))
                computer = cur.fetchone()
                if not computer:
                    abort(404)
                cur.execute('SELECT sam_account_name FROM user_computers WHERE computer_id=%s ORDER BY sam_account_name', (cid,))
                users = [r['sam_account_name'] for r in cur.fetchall()]
                return computer, users
        finally:
            conn.close()

    def get_open_rounds(cid):
        conn = get_db_connection()
        try:
            with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute('''SELECT r.id, r.name, i.id AS item_id, i.completed
                    FROM inventory_rounds r JOIN inventory_items i ON i.round_id=r.id
                    WHERE i.computer_id=%s AND r.status='open'
                    ORDER BY r.created_at DESC, r.id DESC''', (cid,))
                return cur.fetchall()
        finally:
            conn.close()

    @bp.route('/assets/<int:cid>')
    def detail(cid):
        # QR scans are read-only guest views; inventory changes still require admin login.
        computer, users = get_computer(cid)
        open_rounds = get_open_rounds(cid)
        response = app.make_response(render_template('asset_detail.html', computer=computer,
            users=users, fields=FIELDS, open_rounds=open_rounds,
            warranty=warranty_status(computer.get('warranty_expiry_date'))))
        response.headers['Cache-Control'] = 'no-store'
        return response

    @bp.route('/assets/<int:cid>/inventory')
    def start_inventory(cid):
        get_computer(cid)
        if not session.get('user'):
            session['asset_return_to'] = url_for('asset_qr.start_inventory', cid=cid)
            return redirect(url_for('login'))
        if not session.get('is_admin'):
            abort(403, 'Kiểm kê tài sản yêu cầu quyền quản trị viên.')
        # Recheck after login: the round may have closed while credentials were entered.
        rounds = get_open_rounds(cid)
        if len(rounds) == 1:
            return redirect(url_for('inventory.page', round_id=rounds[0]['id'], item_id=rounds[0]['item_id']))
        return redirect(url_for('asset_qr.detail', cid=cid))

    @bp.route('/assets/<int:cid>/qr')
    @admin_required
    def label(cid):
        computer, _ = get_computer(cid)
        return render_template('asset_qr.html', computer=computer, link=asset_link(cid), embedded=request.args.get('embedded') == '1')

    @bp.route('/assets/<int:cid>/qr.svg')
    @admin_required
    def svg(cid):
        get_computer(cid)
        output = io.BytesIO(qr_bytes(asset_link(cid)))
        return send_file(output, mimetype='image/svg+xml', as_attachment=request.args.get('download') == '1',
                         download_name=f'asset-{cid}-qr.svg', max_age=0)

    app.register_blueprint(bp)
