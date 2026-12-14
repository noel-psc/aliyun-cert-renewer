import os
import socket
import ssl
import sys
import time


WARNING_SECONDS = 14 * 86400


def check(host, context):
    with socket.create_connection((host, 443), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=host) as conn:
            return ssl.cert_time_to_seconds(conn.getpeercert()['notAfter'])


def monitor(hosts, probe=check):
    if not hosts:
        print('Missing TLS_HOSTS', file=sys.stderr)
        return 1
    context = ssl.create_default_context()
    failed = False
    for index, host in enumerate(hosts, 1):
        try:
            expires = probe(host, context)
        except (OSError, ValueError) as error:
            print(f'::error::Target {index}: {type(error).__name__}')
            failed = True
            continue
        remaining = expires - time.time()
        if remaining <= WARNING_SECONDS:
            print(f'::error::Target {index}: only {remaining / 86400:.2f} days left')
            failed = True
        else:
            print(f'Target {index}: valid for {remaining / 86400:.2f} days')
    return int(failed)


if __name__ == '__main__':
    sys.exit(monitor(os.getenv('TLS_HOSTS', '').split()))
