"""TLS handshake with itself in memory, then one request and reply. argv: cert key"""
import ssl
import sys

a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
sc.load_cert_chain(*sys.argv[1:])
cc = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
cc.check_hostname, cc.verify_mode = False, ssl.CERT_NONE
s, c = sc.wrap_bio(a, b, server_side=True), cc.wrap_bio(b, a)
for _ in range(4):
    for side in (c, s):
        try:
            side.do_handshake()
        except ssl.SSLWantReadError:
            pass
c.write(b"plaintext-request")
s.read(100)
s.write(b"plaintext-reply")
c.read(100)
