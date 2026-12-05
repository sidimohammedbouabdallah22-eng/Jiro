"""Client cancellation on bounded lab proxy denials; no external connections."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from browser_proxy import BrowserProxy


class BrowserProxyTests(unittest.TestCase):
    def lab(self):
        return SimpleNamespace(lanes={'upload':dict(peer='127.0.0.2',port=1)},
            ports={'proxy':45678},records=[],lock=threading.Lock())

    def handler(self,lab,path):
        proxy=BrowserProxy(lab);self.addCleanup(proxy.server.server_close)
        handler=proxy.server.RequestHandlerClass.__new__(proxy.server.RequestHandlerClass)
        handler.path=path;handler.command='POST';handler.headers={};handler.rfile=io.BytesIO()
        return proxy,handler

    def test_cancelled_connect_denial_is_still_recorded(self):
        for error in [BrokenPipeError,ConnectionResetError,ConnectionAbortedError,TimeoutError]:
            with self.subTest(error=error):
                lab=self.lab();proxy,handler=self.handler(lab,'outside.invalid:443')
                handler.send_error=Mock(side_effect=error('synthetic cancelled denial'))
                handler.do_CONNECT()
                handler.send_error.assert_called_once_with(403)
                self.assertEqual(proxy.blocked,[dict(profile='startup',host='outside.invalid')])
                self.assertTrue(handler.close_connection);self.assertEqual(lab.records,[])

    def test_cancelled_forward_denial_is_still_recorded(self):
        lab=self.lab();proxy,handler=self.handler(lab,'http://outside.invalid/')
        handler.send_error=Mock(side_effect=ConnectionAbortedError())
        handler.forward();handler.send_error.assert_called_once_with(403)
        self.assertEqual(proxy.blocked,[dict(profile='startup',host='outside.invalid')])
        self.assertTrue(handler.close_connection);self.assertEqual(lab.records,[])

    def test_cancelled_invalid_body_denial_releases_no_unowned_slot(self):
        for headers,body in [({'Content-Length':str((2<<20)+1)},b''),
                             ({'Content-Length':'4'},b'x'),({'Transfer-Encoding':'chunked'},b'')]:
            lab=self.lab();proxy,handler=self.handler(lab,'http://erp.joint.test:45678/upload')
            handler.headers=headers;handler.rfile=io.BytesIO(body)
            handler.send_error=Mock(side_effect=ConnectionResetError())
            handler.forward();handler.send_error.assert_called_once_with(400)
            self.assertTrue(handler.close_connection);self.assertEqual(proxy.active,0)
            self.assertEqual(lab.records,[]);self.assertEqual(proxy.blocked,[])

    def test_cancelled_saturation_denial_retains_its_counter(self):
        lab=self.lab();proxy,handler=self.handler(lab,'http://erp.joint.test:45678/')
        proxy.slots=Mock();proxy.slots.acquire.return_value=False
        handler.send_error=Mock(side_effect=BrokenPipeError())
        handler.forward();handler.send_error.assert_called_once_with(503)
        self.assertEqual(proxy.saturated,1);proxy.slots.release.assert_not_called()
        self.assertTrue(handler.close_connection);self.assertEqual(lab.records,[])

    def test_logic_errors_are_not_hidden_by_denial_handling(self):
        _,handler=self.handler(self.lab(),'outside.invalid:443')
        handler.send_error=Mock(side_effect=ValueError('synthetic logic error'))
        with self.assertRaises(ValueError):handler.do_CONNECT()

    def test_real_allowed_round_trip_and_external_denial(self):
        class Backend(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                body=b'synthetic allowed application';self.send_response(200)
                self.send_header('Content-Length',str(len(body)))
                self.send_header('X-OpenWAF-Request-ID','synthetic-round-trip')
                self.end_headers();self.wfile.write(body)
        backend=ThreadingHTTPServer(('127.0.0.1',0),Backend)
        thread=threading.Thread(target=backend.serve_forever,daemon=True);thread.start()
        lab=self.lab();lab.lanes['upload']['port']=backend.server_port
        proxy=BrowserProxy(lab);proxy.start()
        try:
            for target,expected in [('http://erp.joint.test:45678/index',200),('http://outside.invalid/',403)]:
                client=http.client.HTTPConnection('127.0.0.1',proxy.server.server_port,timeout=3)
                try:
                    client.request('GET',target);response=client.getresponse();body=response.read()
                    self.assertEqual(response.status,expected)
                    if expected==200:self.assertEqual(body,b'synthetic allowed application')
                finally:client.close()
            proxy.wait_idle();self.assertEqual(len(lab.records),1)
            self.assertTrue(lab.records[0]['valid'])
            self.assertEqual(lab.records[0]['request_id'],'synthetic-round-trip')
            self.assertEqual(proxy.blocked,[dict(profile='startup',host='outside.invalid')])
        finally:
            proxy.close();backend.shutdown();backend.server_close();thread.join(timeout=3)


class ProxyTests(unittest.TestCase):
    def test_tls_tunnel_relays_opaque_bytes_to_the_bound_origin(self):
        class Backend(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', '4')
                self.end_headers()
                self.wfile.write(b'live')

        backend = ThreadingHTTPServer(('127.0.0.1',0),Backend)
        thread = threading.Thread(target=backend.serve_forever,daemon=True)
        thread.start()
        lab = SimpleNamespace(ports={'proxy':43210},records=[],lock=threading.Lock(),
            lanes={'upload':dict(port=backend.server_port,peer='127.0.0.2')})
        proxy = BrowserProxy(lab,tunnel_tls=True)
        proxy.start()
        connection = http.client.HTTPConnection('127.0.0.1',proxy.server.server_port,timeout=5)
        try:
            connection.set_tunnel('erp.joint.test',43210)
            connection.request('GET','/asset')
            response = connection.getresponse()
            self.assertEqual((response.status,response.read()),(200,b'live'))
            self.assertEqual(proxy.tunnels,1)
            self.assertEqual(lab.records,[])
        finally:
            connection.close()
            proxy.close()
            backend.shutdown()
            backend.server_close()
            thread.join(timeout=5)

    def test_http_connect_head_and_not_modified(self):
        content = b'owned asset'

        class Backend(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == '/cached':
                    self.send_response(304)
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header('Content-Length',str(len(content)))
                    self.end_headers()
                    self.wfile.write(content)

            def do_HEAD(self):
                self.send_response(200)
                self.send_header('Content-Length',str(len(content)))
                self.end_headers()

        backend = ThreadingHTTPServer(('127.0.0.1',0),Backend)
        thread = threading.Thread(target=backend.serve_forever,daemon=True)
        thread.start()
        lab = SimpleNamespace(ports={'proxy':43210},records=[],lock=threading.Lock(),
            lanes={'upload':dict(port=backend.server_port,peer='127.0.0.2')})
        proxy = BrowserProxy(lab)
        self.assertEqual(proxy.server.request_queue_size,128)
        proxy.start()
        try:
            for method,path,status,length,body in [
                ('GET','/asset',200,str(len(content)),content),
                ('HEAD','/asset',200,str(len(content)),b''),
                ('GET','/cached',304,None,b''),
            ]:
                connection = http.client.HTTPConnection('127.0.0.1',proxy.server.server_port,timeout=5)
                connection.set_tunnel('erp.joint.test',43210)
                connection.request(method,path)
                response = connection.getresponse()
                self.assertEqual(response.status,status)
                self.assertEqual(response.getheader('Content-Length'),length)
                self.assertEqual(response.read(),body)
                connection.close()
            proxy.wait_idle()
            self.assertEqual(len(lab.records),3)
            self.assertTrue(all(row['app']=='dolibarr' and row['valid'] for row in lab.records))
            denied = http.client.HTTPConnection('127.0.0.1',proxy.server.server_port,timeout=5)
            denied.request('CONNECT','outside.example:443')
            self.assertEqual(denied.getresponse().status,403)
            denied.close()
        finally:
            proxy.close()
            backend.shutdown()
            backend.server_close()
            thread.join(timeout=5)


if __name__=='__main__':unittest.main()
