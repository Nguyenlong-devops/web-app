'use strict';
(() => {
    const configElement = document.getElementById('session-activity-config');
    if (!configElement) return;
    const config = JSON.parse(configElement.textContent);
    const timeout = config.timeoutMs;
    const interval = 60000;
    const storageKey = 'pv_session_activity:' + config.user;
    let lastActivity = Date.now(), lastSent = Date.now(), lastPublished = 0;
    let dirty = false, inFlight = false, expired = false;

    function expire() {
        if (expired) return;
        expired = true;
        clearInterval(timer);
        window.dispatchEvent(new Event('session:expired'));
        if (typeof window.showSessionExpiredModal === 'function') {
            window.showSessionExpiredModal();
        } else {
            const notice = document.createElement('div');
            notice.setAttribute('role', 'alert');
            notice.style.cssText = 'position:fixed;inset:12px 12px auto;z-index:99999;padding:16px;background:#fff0e9;color:#832a10;border:1px solid #e8a68a;border-radius:10px;font:14px system-ui;box-shadow:0 4px 20px #0002';
            notice.textContent = 'Phiên đăng nhập đã hết hạn. Nội dung đang nhập vẫn được giữ trên trang. ';
            const link = document.createElement('a');
            link.href = '/login'; link.target = '_blank'; link.rel = 'noopener';
            link.textContent = 'Đăng nhập lại';
            notice.append(link); document.body.append(notice);
        }
    }

    async function keepAlive() {
        if (expired || inFlight || !dirty || Date.now() - lastSent < interval) return;
        inFlight = true; dirty = false; lastSent = Date.now();
        try {
            const response = await fetch('/api/session/keepalive', {
                method: 'POST', credentials: 'same-origin', cache: 'no-store',
                headers: {'Accept':'application/json', 'X-CSRF-Token':config.csrfToken}
            });
            if ([401,403].includes(response.status) || response.redirected) expire();
            else if (!response.ok) dirty = true;
        } catch (_) {
            // Retry only while there has been recent user interaction; never recreate a session.
            dirty = true;
        } finally { inFlight = false; }
    }

    function check() {
        if (expired) return;
        if (Date.now() - lastActivity >= timeout) { expire(); return; }
        // A single trailing refresh covers the last action between throttled requests.
        keepAlive();
    }

    function activity(event) {
        if (!event.isTrusted || expired) return;
        if (Date.now() - lastActivity >= timeout) { expire(); return; }
        lastActivity = Date.now(); dirty = true;
        if (lastActivity - lastPublished >= 1000) {
            try { localStorage.setItem(storageKey, String(lastActivity)); } catch (_) {}
            lastPublished = lastActivity;
        }
        keepAlive();
    }

    for (const name of ['pointermove','pointerdown','keydown','input','scroll','touchstart','click']) {
        document.addEventListener(name, activity, {passive:true, capture:true});
    }
    window.addEventListener('storage', event => {
        if (event.key !== storageKey || expired) return;
        const timestamp = Number(event.newValue);
        if (Number.isFinite(timestamp) && timestamp > lastActivity && timestamp <= Date.now()) lastActivity = timestamp;
    });
    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') check();
    });
    const timer = setInterval(check, 10000);
    window.SessionActivity = {expire};
})();
