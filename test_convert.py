import base64, csv, io, unittest
from convert import convert, parse

OVPN = '''client
dev tun
proto tcp-client
remote 8.8.8.8 443
cipher AES-128-CBC
auth SHA1
<ca>
-----BEGIN CERTIFICATE-----
TEST
-----END CERTIFICATE-----
</ca>
<cert>TEST</cert>
<key>TEST</key>
'''

def row(text=OVPN):
    return dict(HostName='test', IP='8.8.8.8', CountryShort='JP', OpenVPN_ConfigData_Base64=base64.b64encode(text.encode()).decode())

class Tests(unittest.TestCase):
    def test_parse(self):
        p = parse(row())[0]
        self.assertEqual((p['proto'],p['port'],p['cipher']),('tcp',443,'AES-128-CBC'))
    def test_unsupported(self):
        with self.assertRaises(ValueError): parse(row(OVPN.replace('AES-128-CBC','BF-CBC')))
    def test_external(self):
        with self.assertRaises(ValueError): parse(row(OVPN+'tls-auth file 1\n'))
    def test_csv(self):
        out=io.StringIO(); w=csv.DictWriter(out,fieldnames=list(row())); w.writeheader(); w.writerow(row()); w.writerow(row())
        result=convert('*vpn_servers\n#'+out.getvalue()+'*\n')
        self.assertEqual(len(result['proxies']),1)
        self.assertEqual(result['rules'],['MATCH,VPNGate'])
    def test_empty(self):
        with self.assertRaises(ValueError): convert('#HostName,IP\n*\n')
