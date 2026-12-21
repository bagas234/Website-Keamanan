from collections import defaultdict, deque
from ipaddress import ip_address
from math import ceil
from threading import Lock
from time import monotonic

from flask import abort, make_response, request


def register_firewall(app):
    try:
        allowed_ip = ip_address(app.config["MOCK_LOCK_ALLOWED_IP"])
    except (ValueError, TypeError) as error:
        raise RuntimeError(
            "MOCK_LOCK_ALLOWED_IP harus berupa alamat IP yang valid."
        ) from error

    limit = app.config["AUTH_RATE_LIMIT"]
    window = app.config["AUTH_RATE_WINDOW_SECONDS"]
    if limit < 1 or window < 1:
        raise RuntimeError(
            "AUTH_RATE_LIMIT dan AUTH_RATE_WINDOW_SECONDS harus lebih besar dari 0."
        )

    attempts_by_ip = defaultdict(deque)
    attempts_lock = Lock()
    last_pruned_at = 0.0

    @app.before_request
    def enforce_firewall():
        try:
            client_ip = ip_address(request.remote_addr)
        except (ValueError, TypeError):
            abort(403)

        if client_ip != allowed_ip and not client_ip.is_loopback:
            abort(403)

        if (
            request.method == "POST"
            and request.content_length
            and request.mimetype not in {
                "application/x-www-form-urlencoded",
                "multipart/form-data",
            }
        ):
            abort(415, description="Tipe konten permintaan tidak didukung.")

        if (
            request.method != "POST"
            or request.endpoint not in {"auth.login", "auth.register"}
        ):
            return None

        nonlocal last_pruned_at
        now = monotonic()
        cutoff = now - window
        client_ip = request.remote_addr or "unknown"

        with attempts_lock:
            if now - last_pruned_at >= min(window, 60):
                for ip, attempts in list(attempts_by_ip.items()):
                    while attempts and attempts[0] <= cutoff:
                        attempts.popleft()
                    if not attempts:
                        del attempts_by_ip[ip]
                last_pruned_at = now

            attempts = attempts_by_ip[client_ip]
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()

            if len(attempts) >= limit:
                retry_after = max(1, ceil(attempts[0] + window - now))
                response = make_response(
                    "Terlalu banyak percobaan autentikasi. Coba lagi nanti.\n",
                    429,
                )
                response.headers["Retry-After"] = str(retry_after)
                return response

            attempts.append(now)

        return None
