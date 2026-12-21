import sys
import json
import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import _tls

def load_payloads(source_path=None):
    """قراءة القيم المراد اختبارها من ملف أو من stdin"""
    payloads = []
    if source_path:
        with open(source_path, 'r', encoding='utf-8') as f:
            payloads = [line.strip() for line in f if line.strip()]
    else:
        # قراءة من stdin إذا لم يُعطَ ملف
        for line in sys.stdin:
            line = line.strip()
            if line:
                payloads.append(line)
    return payloads

def build_test_url(base_url, payload, param_name='url'):
    """إضافة معلمة الاختبار إلى URL"""
    parsed = urlparse(base_url)
    query = parse_qs(parsed.query)
    query[param_name] = [payload]
    new_query = urlencode(query, doseq=True)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))

def test_redirect(target_url, payloads, param_name='url'):
    vulnerable = []
    headers = {'User-Agent': 'open-redirect-checker'}
    for payload in payloads:
        test_url = build_test_url(target_url, payload, param_name)
        try:
            resp = requests.get(test_url, headers=headers, timeout=10, verify=_tls.verify(), allow_redirects=False)
        except requests.RequestException:
            continue
        location = resp.headers.get('Location', '')
        if off_site_location(test_url, payload, location):
            vulnerable.append({'payload': payload, 'type': 'Location header', 'test_url': test_url})
            continue
        # A body that mentions the payload is text on a page, not a redirect. Only the
        # Location header can send a browser somewhere, so the body is not a finding.
    return vulnerable


def off_site_location(test_url, payload, location):
    """Whether this Location sends the browser to the host the payload asked for.

    The payload appearing in the Location is not enough: a locale redirect that carries
    the parameter along - `/?url=//example.org/` answering `/en/?url=//example.org/` -
    contains it and goes nowhere. The destination host decides.
    """
    if not location:
        return False
    target_host = urlparse(test_url).netloc.lower()
    location_host = urlparse(location).netloc.lower()
    payload_host = urlparse(payload if '//' in payload else '//' + payload).netloc.lower().lstrip('.')
    if not location_host or not payload_host:
        return False
    if location_host == target_host:
        return False
    return location_host == payload_host or location_host.endswith('.' + payload_host)

def main():
    _tls.consume()
    if len(sys.argv) < 2:
        sys.stderr.write('Usage: python open_redirect_checker.py <target_url> [payload_file]\n')
        sys.exit(1)
    target_url = sys.argv[1]
    payload_file = sys.argv[2] if len(sys.argv) > 2 else None
    payloads = load_payloads(payload_file)
    results = test_redirect(target_url, payloads)
    output = {
        'target': target_url,
        'vulnerable_payloads': results,
        'checked': len(payloads)
    }
    print(json.dumps(output, ensure_ascii=False, indent=2))

if __name__ == '__main__':
    main()
