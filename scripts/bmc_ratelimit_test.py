#!/usr/bin/env python3
"""
BMC Web Login Rate Limit Test
Tests if the Supermicro BMC web interface has rate limiting/lockout
"""

import requests
import time
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

TARGET = "https://10.0.0.5"
LOGIN_URL = f"{TARGET}/cgi/login.cgi"

# Deliberately wrong credentials to test rate limiting
TEST_USER = "ratelimit_test"
TEST_PASS = "wrong_password"

print("=" * 60)
print("  BMC WEB LOGIN RATE LIMIT TEST")
print(f"  Target: {LOGIN_URL}")
print("=" * 60)
print(f"\n  Sending 20 failed logins, tracking response behavior\n")

results = []

for i in range(1, 21):
    start = time.time()
    try:
        resp = requests.post(
            LOGIN_URL,
            data={"name": TEST_USER, "pwd": TEST_PASS},
            verify=False,
            timeout=10,
            allow_redirects=False
        )
        elapsed = time.time() - start

        status = resp.status_code
        length = len(resp.text)
        cookies = dict(resp.cookies)
        headers_interesting = {
            k: v for k, v in resp.headers.items()
            if k.lower() in ['set-cookie', 'x-rate-limit', 'retry-after', 'location']
        }

        results.append({
            'attempt': i,
            'status': status,
            'length': length,
            'time': elapsed,
            'cookies': cookies,
            'headers': headers_interesting
        })

        print(f"  [{i:2d}] HTTP {status} | {length:5d} bytes | {elapsed:.2f}s | cookies={bool(cookies)} | {headers_interesting}")

        # Check for lockout indicators
        if status == 429:
            print(f"  [!] HTTP 429 — RATE LIMITED at attempt {i}")
            break
        elif status == 403:
            print(f"  [!] HTTP 403 — BLOCKED at attempt {i}")
            break
        elif elapsed > 5:
            print(f"  [!] Response delayed to {elapsed:.1f}s — possible progressive delay")

    except requests.exceptions.ConnectionError:
        elapsed = time.time() - start
        print(f"  [{i:2d}] CONNECTION REFUSED | {elapsed:.2f}s — BLOCKED!")
        results.append({'attempt': i, 'status': 'BLOCKED', 'time': elapsed})
        break
    except requests.exceptions.Timeout:
        elapsed = time.time() - start
        print(f"  [{i:2d}] TIMEOUT | {elapsed:.2f}s — possible rate limit")
        results.append({'attempt': i, 'status': 'TIMEOUT', 'time': elapsed})

    # No delay — testing raw rate limit
    time.sleep(0.5)

# Analysis
print(f"\n{'='*60}")
print("  ANALYSIS")
print(f"{'='*60}")

statuses = [r['status'] for r in results if isinstance(r.get('status'), int)]
times = [r['time'] for r in results]

if all(s == 200 for s in statuses):
    print(f"  All {len(statuses)} attempts returned HTTP 200")
    print(f"  Response times: min={min(times):.2f}s, max={max(times):.2f}s, avg={sum(times)/len(times):.2f}s")

    # Check for progressive delay
    first_half = times[:len(times)//2]
    second_half = times[len(times)//2:]
    avg_first = sum(first_half) / len(first_half)
    avg_second = sum(second_half) / len(second_half)

    if avg_second > avg_first * 2:
        print(f"  [!] Progressive delay detected: {avg_first:.2f}s -> {avg_second:.2f}s")
    else:
        print(f"  [+] NO rate limiting detected after {len(statuses)} attempts")
        print(f"  [+] NO progressive delay (first half: {avg_first:.2f}s, second half: {avg_second:.2f}s)")
        print(f"  [+] NO account lockout")
        print(f"  -> BMC web login is BRUTE FORCEABLE")

elif 429 in statuses or 403 in statuses:
    block_at = next(r['attempt'] for r in results if r.get('status') in [429, 403])
    print(f"  Rate limiting kicks in at attempt {block_at}")
elif 'BLOCKED' in [r.get('status') for r in results]:
    block_at = next(r['attempt'] for r in results if r.get('status') == 'BLOCKED')
    print(f"  Connection blocked at attempt {block_at}")

# Check response consistency
if statuses:
    lengths = [r['length'] for r in results if 'length' in r]
    if len(set(lengths)) == 1:
        print(f"  All responses same size ({lengths[0]} bytes) — consistent error page")
    else:
        print(f"  Response sizes vary: {set(lengths)} — check for different behavior")
