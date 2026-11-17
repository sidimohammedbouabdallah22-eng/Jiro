"""Verified-HTTPS protocol client for the owned Keycloak recovery rehearsal."""
import base64
import hashlib
import hmac
from html.parser import HTMLParser
import http.cookiejar
import json
import ssl
import struct
import time
import urllib.parse
import urllib.request


def otp(secret, step, encoded=False):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8)) if encoded else secret.encode()
    value = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    number = struct.unpack('>I', value[value[-1] & 15:(value[-1] & 15) + 4])[0] & 0x7fffffff
    return str(number % 1000000).zfill(6)


def public_keys(document):
    keys = document.get('keys')
    if not isinstance(keys, list) or not keys or len(keys) > 64:
        raise ValueError('invalid provider key set')
    result = {}
    for key in keys:
        identity = key.get('kid')
        if not isinstance(identity, str) or not identity or identity in result:
            raise ValueError('ambiguous provider key identity')
        result[identity] = key
    return result


class Forms(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.forms, self.current = [], None
        self.feed(text)

    def handle_starttag(self, tag, attributes):
        values = dict(attributes)
        if tag == 'form':
            self.current = dict(action=values.get('action'), method=values.get('method', 'get'), fields={})
            self.forms.append(self.current)
        elif tag == 'input' and self.current is not None and values.get('name'):
            self.current['fields'][values['name']] = values.get('value', '')

    def handle_endtag(self, tag):
        if tag == 'form':
            self.current = None

    def login(self, field, origin):
        candidates = [form for form in self.forms if field in form['fields']]
        if len(candidates) != 1:
            raise ValueError('expected one provider login form')
        form = candidates[0]
        target = urllib.parse.urlsplit(form['action'] or '')
        if form['method'].lower() != 'post' or target.scheme != 'https' or target.scheme + '://' + target.netloc != origin:
            raise ValueError('unexpected provider form destination')
        return form


class Client:
    def __init__(self, origin, provider, ca):
        self.origin, self.provider = origin, provider
        self.context = ssl.create_default_context(cafile=str(ca))
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.cookies), urllib.request.HTTPSHandler(context=self.context))

    def request(self, url, data=None, form=False, bearer=None):
        headers = {'Origin':self.provider if url.startswith(self.provider + '/') else self.origin}
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data).encode() if form else json.dumps(data).encode()
            headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        if bearer:
            headers['Authorization'] = 'Bearer ' + bearer
        with self.opener.open(urllib.request.Request(url, data=body, headers=headers), timeout=15) as response:
            content = response.read((2 << 20) + 1)
            if len(content) > 2 << 20:
                raise ValueError('oversized identity response')
            return response.geturl(), content

    def api(self, path, data=None, bearer=None):
        _, body = self.request(self.origin + '/api/v1/' + path, data, bearer=bearer)
        return json.loads(body)

    def sso(self, password, secret, username='qa-viewer', application_ids=None):
        if application_ids is None:
            application_ids = ['qa-0']
        started = self.api('login/oidc', {})
        parsed = urllib.parse.urlsplit(started['url'])
        if parsed.scheme + '://' + parsed.netloc != self.provider:
            raise ValueError('unexpected provider authorization destination')
        query = urllib.parse.parse_qs(parsed.query)
        assert query['code_challenge_method'] == ['S256'] and query['state'] and query['nonce']
        _, page = self.request(started['url'])
        form = Forms(page.decode()).login('username', self.provider)
        fields = dict(form['fields'], username='organization-user', password=password)
        _, page = self.request(form['action'], fields, form=True)
        form = Forms(page.decode()).login('otp', self.provider)
        fields = dict(form['fields'], otp=otp(secret, int(time.time() // 30)))
        self.request(form['action'], fields, form=True)
        identity = self.api('me')
        assert identity['username'] == username and identity['authentication_method'] == 'oidc'
        assert identity['strong_authentication'] and identity['role'] == 'viewer'
        assert not identity.get('bootstrap', False)
        config = self.api('config')
        assert [app['application_id'] for app in config['applications']] == application_ids
        return dict(assured_sso=True, role=identity['role'], username=identity['username'], pkce=True, scoped=True)
