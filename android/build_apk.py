#!/usr/bin/env python3
"""Builds an Android APK that shows the textbook web app offline in a WebView.

No Android SDK needed: the script writes the Dalvik bytecode (classes.dex),
the binary manifest, a one-entry resource table for the icon, zips everything
and signs it with APK Signature Scheme v2.

Usage: python3 build_apk.py <site_dir> <icon.png> <keystore_dir> <out.apk>
"""
import hashlib, io, os, struct, sys, zipfile, zlib, datetime

PKG = 'com.anton.englishbooks'
CLS = 'L' + PKG.replace('.', '/') + '/Main;'
LABEL = 'Учебники английского'
VERSION_CODE, VERSION_NAME = 1, '1.0'
MIN_SDK, TARGET_SDK = 24, 34
START_URL = 'file:///android_asset/index.html'

# ---------------------------------------------------------------- DEX

def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def mutf8(s):
    out = bytearray()
    for ch in s:
        c = ord(ch)
        if 0 < c < 0x80:
            out.append(c)
        elif c < 0x800:
            out += bytes([0xc0 | c >> 6, 0x80 | c & 0x3f])
        else:
            out += bytes([0xe0 | c >> 12, 0x80 | (c >> 6) & 0x3f, 0x80 | c & 0x3f])
    return bytes(out)

ACT, BUNDLE, CTX, VIEW = 'Landroid/app/Activity;', 'Landroid/os/Bundle;', 'Landroid/content/Context;', 'Landroid/view/View;'
WS, WV, STR = 'Landroid/webkit/WebSettings;', 'Landroid/webkit/WebView;', 'Ljava/lang/String;'

# methods: (class, name, return, params)
M_ACT_INIT = (ACT, '<init>', 'V', ())
M_ACT_ONCREATE = (ACT, 'onCreate', 'V', (BUNDLE,))
M_ACT_BACK = (ACT, 'onBackPressed', 'V', ())
M_INIT = (CLS, '<init>', 'V', ())
M_ONCREATE = (CLS, 'onCreate', 'V', (BUNDLE,))
M_BACK = (CLS, 'onBackPressed', 'V', ())
M_SETCONTENT = (CLS, 'setContentView', 'V', (VIEW,))
M_REQFEATURE = (CLS, 'requestWindowFeature', 'Z', ('I',))
M_JS = (WS, 'setJavaScriptEnabled', 'V', ('Z',))
M_DOM = (WS, 'setDomStorageEnabled', 'V', ('Z',))
M_FILE = (WS, 'setAllowFileAccess', 'V', ('Z',))
M_FILEURL = (WS, 'setAllowFileAccessFromFileURLs', 'V', ('Z',))
M_WV_INIT = (WV, '<init>', 'V', (CTX,))
M_SETTINGS = (WV, 'getSettings', WS, ())
M_LOAD = (WV, 'loadUrl', 'V', (STR,))
M_CANBACK = (WV, 'canGoBack', 'Z', ())
M_GOBACK = (WV, 'goBack', 'V', ())
METHODS = [M_ACT_INIT, M_ACT_ONCREATE, M_ACT_BACK, M_INIT, M_ONCREATE, M_BACK, M_SETCONTENT, M_REQFEATURE,
           M_JS, M_DOM, M_FILE, M_FILEURL, M_WV_INIT, M_SETTINGS, M_LOAD, M_CANBACK, M_GOBACK]
F_W = (CLS, 'w', WV)

def shorty(t):
    return 'L' if t[0] in 'L[' else t

def build_dex():
    protos = sorted({(m[2], m[3]) for m in METHODS})
    types = {CLS, ACT, F_W[2]} | {m[0] for m in METHODS} | {p[0] for p in protos} | {t for p in protos for t in p[1]}
    strings = set(types) | {m[1] for m in METHODS} | {F_W[1], START_URL}
    strings |= {shorty(r) + ''.join(shorty(x) for x in ps) for r, ps in protos}
    # dex orders strings by UTF-16 code units; all strings here are ASCII
    strings = sorted(strings, key=lambda s: [ord(c) for c in s])
    sidx = {s: i for i, s in enumerate(strings)}
    types = sorted(types, key=lambda t: sidx[t])
    tidx = {t: i for i, t in enumerate(types)}
    protos = sorted(protos, key=lambda p: (tidx[p[0]], [tidx[x] for x in p[1]]))
    pidx = {p: i for i, p in enumerate(protos)}
    methods = sorted(METHODS, key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[(m[2], m[3])]))
    midx = {m: i for i, m in enumerate(methods)}
    fidx = {F_W: 0}

    def inv(op, method, *regs):  # format 35c
        r = list(regs) + [0] * (5 - len(regs))
        return [(len(regs) << 12) | (r[4] << 8) | op, midx[method], (r[3] << 12) | (r[2] << 8) | (r[1] << 4) | r[0]]
    VIRT, SUPER, DIRECT, RET = 0x6e, 0x6f, 0x70, [0x000e]

    # <init>: v0 = this
    init = (1, 1, 1, inv(DIRECT, M_ACT_INIT, 0) + RET)
    # onCreate: v0 webview, v1 tmp, v2 tmp, v3 this, v4 bundle
    oc = []
    oc += inv(SUPER, M_ACT_ONCREATE, 3, 4)
    oc += [(1 << 12) | (1 << 8) | 0x12]                      # const/4 v1, 1   (FEATURE_NO_TITLE)
    oc += inv(VIRT, M_REQFEATURE, 3, 1)
    oc += [(0 << 8) | 0x22, tidx[WV]]                          # new-instance v0, WebView
    oc += inv(DIRECT, M_WV_INIT, 0, 3)
    oc += [(3 << 12) | (0 << 8) | 0x5b, fidx[F_W]]             # iput-object v0, v3, w
    oc += inv(VIRT, M_SETTINGS, 0)
    oc += [(1 << 8) | 0x0c]                                    # move-result-object v1
    oc += [(1 << 12) | (2 << 8) | 0x12]                        # const/4 v2, 1
    for m in (M_JS, M_DOM, M_FILE, M_FILEURL):
        oc += inv(VIRT, m, 1, 2)
    oc += [(1 << 8) | 0x1a, sidx[START_URL]]                   # const-string v1, url
    oc += inv(VIRT, M_LOAD, 0, 1)
    oc += inv(VIRT, M_SETCONTENT, 3, 0)
    oc += RET
    oncreate = (5, 2, 2, oc)
    # onBackPressed: v0 webview, v1 flag, v2 this
    ob = [(2 << 12) | (0 << 8) | 0x54, fidx[F_W]]              # iget-object v0, v2, w
    ob += inv(VIRT, M_CANBACK, 0)
    ob += [(1 << 8) | 0x0a]                                    # move-result v1
    ob += [(1 << 8) | 0x38, 6]                                 # if-eqz v1, +6
    ob += inv(VIRT, M_GOBACK, 0)
    ob += RET
    ob += inv(SUPER, M_ACT_BACK, 2)
    ob += RET
    assert ob[6:8] == [(1 << 8) | 0x38, 6] and len(ob[:6]) + 6 == len(ob) - 4
    onback = (3, 1, 1, ob)

    n_str, n_type, n_proto, n_field, n_meth = len(strings), len(types), len(protos), 1, len(methods)
    off = 0x70
    str_ids_off = off; off += 4 * n_str
    type_ids_off = off; off += 4 * n_type
    proto_ids_off = off; off += 12 * n_proto
    field_ids_off = off; off += 8 * n_field
    method_ids_off = off; off += 8 * n_meth
    class_defs_off = off; off += 32
    data_off = off

    data = bytearray()
    def pos():
        return data_off + len(data)
    def align4():
        while pos() % 4:
            data.append(0)

    code_offs = {}
    for key, (regs, ins, outs, insns) in (('init', init), ('oncreate', oncreate), ('onback', onback)):
        align4()
        code_offs[key] = pos()
        data += struct.pack('<HHHHII', regs, ins, outs, 0, 0, len(insns))
        data += b''.join(struct.pack('<H', u) for u in insns)
    code_start = code_offs['init']

    align4()
    tl_start = pos()
    tl_offs = {}
    for params in sorted({p[1] for p in protos if p[1]}, key=lambda ps: [tidx[x] for x in ps]):
        align4()
        tl_offs[params] = pos()
        data += struct.pack('<I', len(params)) + b''.join(struct.pack('<H', tidx[t]) for t in params)
    n_tl = len(tl_offs)

    sd_start = pos()
    sd_offs = []
    for s in strings:
        sd_offs.append(pos())
        data += uleb(len(s)) + mutf8(s) + b'\0'

    cd_off = pos()
    virt = sorted([M_BACK, M_ONCREATE], key=lambda m: midx[m])
    cd = uleb(0) + uleb(1) + uleb(1) + uleb(2)
    cd += uleb(0) + uleb(0x2)                                          # private WebView w
    cd += uleb(midx[M_INIT]) + uleb(0x10001) + uleb(code_offs['init'])  # public constructor
    prev = 0
    for m in virt:
        key = 'onback' if m == M_BACK else 'oncreate'
        cd += uleb(midx[m] - prev) + uleb(0x1) + uleb(code_offs[key])
        prev = midx[m]
    data += cd

    align4()
    map_off = pos()
    items = [(0x0000, 1, 0), (0x0001, n_str, str_ids_off), (0x0002, n_type, type_ids_off),
             (0x0003, n_proto, proto_ids_off), (0x0004, n_field, field_ids_off), (0x0005, n_meth, method_ids_off),
             (0x0006, 1, class_defs_off), (0x2001, 3, code_start), (0x1001, n_tl, tl_start),
             (0x2002, n_str, sd_start), (0x2000, 1, cd_off), (0x1000, 1, map_off)]
    data += struct.pack('<I', len(items)) + b''.join(struct.pack('<HHII', t, 0, n, o) for t, n, o in items)

    body = bytearray()
    body += b''.join(struct.pack('<I', o) for o in sd_offs)
    body += b''.join(struct.pack('<I', sidx[t]) for t in types)
    for r, ps in protos:
        s = shorty(r) + ''.join(shorty(x) for x in ps)
        body += struct.pack('<III', sidx[s], tidx[r], tl_offs.get(ps, 0))
    body += struct.pack('<HHI', tidx[F_W[0]], tidx[F_W[2]], sidx[F_W[1]])
    for m in methods:
        body += struct.pack('<HHI', tidx[m[0]], pidx[(m[2], m[3])], sidx[m[1]])
    body += struct.pack('<IIIIIIII', tidx[CLS], 0x1, tidx[ACT], 0, 0xffffffff, 0, cd_off, 0)
    assert 0x70 + len(body) == data_off

    file_size = data_off + len(data)
    hdr = bytearray(b'dex\n035\0' + b'\0' * 24)
    hdr += struct.pack('<IIIIII', file_size, 0x70, 0x12345678, 0, 0, map_off)
    hdr += struct.pack('<II', n_str, str_ids_off) + struct.pack('<II', n_type, type_ids_off)
    hdr += struct.pack('<II', n_proto, proto_ids_off) + struct.pack('<II', n_field, field_ids_off)
    hdr += struct.pack('<II', n_meth, method_ids_off) + struct.pack('<II', 1, class_defs_off)
    hdr += struct.pack('<II', len(data), data_off)
    dex = bytearray(hdr + body + data)
    assert len(dex) == file_size
    dex[12:32] = hashlib.sha1(dex[32:]).digest()
    dex[8:12] = struct.pack('<I', zlib.adler32(bytes(dex[12:])))
    return bytes(dex)

# ---------------------------------------------------------------- binary XML and resource table

def pool(strings):
    """ResStringPool, UTF-16."""
    offs, blob = [], bytearray()
    for s in strings:
        offs.append(len(blob))
        u = s.encode('utf-16-le')
        blob += struct.pack('<H', len(u) // 2) + u + b'\0\0'
    while len(blob) % 4:
        blob.append(0)
    start = 28 + 4 * len(strings)
    size = start + len(blob)
    return struct.pack('<HHIIIIII', 0x0001, 28, size, len(strings), 0, 0, start, 0) + b''.join(struct.pack('<I', o) for o in offs) + bytes(blob)

ANDROID_NS = 'http://schemas.android.com/apk/res/android'
ATTR_IDS = {'theme': 0x01010000, 'label': 0x01010001, 'icon': 0x01010002, 'name': 0x01010003, 'exported': 0x01010010,
            'configChanges': 0x0101001f, 'minSdkVersion': 0x0101020c, 'versionCode': 0x0101021b,
            'versionName': 0x0101021c, 'windowSoftInputMode': 0x0101022b, 'targetSdkVersion': 0x01010270,
            'allowBackup': 0x01010280}
T_REF, T_STR, T_DEC, T_HEX, T_BOOL = 0x01, 0x03, 0x10, 0x11, 0x12
ICON_ID = 0x7f010000

def manifest_xml():
    A = lambda n, t, v: ('a', n, t, v)
    tree = ('manifest', [A('versionCode', T_DEC, VERSION_CODE), A('versionName', T_STR, VERSION_NAME), ('p', 'package', T_STR, PKG)], [
        ('uses-sdk', [A('minSdkVersion', T_DEC, MIN_SDK), A('targetSdkVersion', T_DEC, TARGET_SDK)], []),
        ('application', [A('label', T_STR, LABEL), A('icon', T_REF, ICON_ID), A('allowBackup', T_BOOL, True)], [
            ('activity', [A('name', T_STR, PKG + '.Main'), A('exported', T_BOOL, True),
                          A('configChanges', T_HEX, 0x80 | 0x20 | 0x10 | 0x400 | 0x800 | 0x100 | 0x200 | 0x1000),
                          A('windowSoftInputMode', T_HEX, 0x10)], [
                ('intent-filter', [], [
                    ('action', [A('name', T_STR, 'android.intent.action.MAIN')], []),
                    ('category', [A('name', T_STR, 'android.intent.category.LAUNCHER')], [])])])])])
    attr_names, others = [], ['android', ANDROID_NS]
    def walk(n):
        tag, attrs, kids = n
        for a in attrs:
            if a[0] == 'a' and a[1] not in attr_names:
                attr_names.append(a[1])
        for a in attrs:
            for s in ([a[1]] if a[0] == 'p' else []) + ([a[3]] if a[2] == T_STR else []):
                if s not in others:
                    others.append(s)
        if tag not in others:
            others.append(tag)
        for k in kids:
            walk(k)
    walk(tree)
    attr_names.sort(key=lambda n: ATTR_IDS[n])
    strs = attr_names + [s for s in others if s not in attr_names]
    si = {s: i for i, s in enumerate(strs)}
    resmap = struct.pack('<HHI', 0x0180, 8, 8 + 4 * len(attr_names)) + b''.join(struct.pack('<I', ATTR_IDS[n]) for n in attr_names)
    nodes = bytearray()
    nsp, nsu = si['android'], si[ANDROID_NS]
    nodes += struct.pack('<HHIIIII', 0x0100, 16, 24, 1, 0xffffffff, nsp, nsu)
    line = [1]
    def emit(n):
        tag, attrs, kids = n
        line[0] += 1
        enc = []
        for a in attrs:
            kind, name, t, v = a
            ns = nsu if kind == 'a' else 0xffffffff
            raw = si[v] if t == T_STR else 0xffffffff
            data = si[v] if t == T_STR else (0xffffffff if v is True else 0) if t == T_BOOL else v
            key = ATTR_IDS[name] if kind == 'a' else 0x7fffffff
            enc.append((key, struct.pack('<IIIHBBI', ns, si[name], raw, 8, 0, t, data)))
        enc.sort(key=lambda e: e[0])
        body = struct.pack('<IIHHHHHH', 0xffffffff, si[tag], 20, 20, len(enc), 0, 0, 0) + b''.join(e[1] for e in enc)
        nodes.extend(struct.pack('<HHIII', 0x0102, 16, 16 + len(body), line[0], 0xffffffff) + body)
        for k in kids:
            emit(k)
        nodes.extend(struct.pack('<HHIIIII', 0x0103, 16, 24, line[0], 0xffffffff, 0xffffffff, si[tag]))
    emit(tree)
    nodes += struct.pack('<HHIIIII', 0x0101, 16, 24, line[0], 0xffffffff, nsp, nsu)
    sp = pool(strs)
    body = sp + resmap + bytes(nodes)
    return struct.pack('<HHI', 0x0003, 8, 8 + len(body)) + body

def resources_arsc(icon_path):
    gpool = pool([icon_path])
    tpool, kpool = pool(['drawable']), pool(['icon'])
    name = PKG.encode('utf-16-le').ljust(256, b'\0')
    pkg_hdr_size = 288
    spec = struct.pack('<HHIBBHI', 0x0202, 16, 20, 1, 0, 0, 1) + struct.pack('<I', 0x0100)  # varies by density
    config = bytearray(64)
    struct.pack_into('<I', config, 0, 64)
    struct.pack_into('<H', config, 14, 640)  # xxxhdpi
    entries = struct.pack('<HHI', 8, 0, 0) + struct.pack('<HBBI', 8, 0, T_STR, 0)
    thdr = 20 + 64
    ttype = struct.pack('<HHIBBHII', 0x0201, thdr, thdr + 4 + len(entries), 1, 0, 0, 1, thdr + 4) + bytes(config) + struct.pack('<I', 0) + entries
    type_strings_off = pkg_hdr_size
    key_strings_off = pkg_hdr_size + len(tpool)
    pkg_body = tpool + kpool + spec + ttype
    pkg = struct.pack('<HHII', 0x0200, pkg_hdr_size, pkg_hdr_size + len(pkg_body), 0x7f) + name
    pkg += struct.pack('<IIIII', type_strings_off, 1, key_strings_off, 1, 0)
    assert len(pkg) == pkg_hdr_size
    pkg += pkg_body
    body = gpool + pkg
    return struct.pack('<HHII', 0x0002, 12, 12 + len(body), 1) + body

# ---------------------------------------------------------------- zip and v2 signature

STORE_EXT = ('.mp3', '.png', '.jpg', '.jpeg', '.woff2', '.arsc')

def build_zip(files):
    """files: list of (name, bytes). Stored entries aligned to 4 bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        for name, data in files:
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            zi.create_system = 0
            if name.endswith(STORE_EXT):
                zi.compress_type = zipfile.ZIP_STORED
                hdr_len = 30 + len(name.encode())
                pad = (-(buf.tell() + hdr_len)) % 4
                zi.extra = b'\0' * pad
            else:
                zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, data)
    return buf.getvalue()

def chunked_digest(parts):
    digests = []
    for p in parts:
        for i in range(0, len(p), 1 << 20):
            c = p[i:i + (1 << 20)]
            digests.append(hashlib.sha256(b'\xa5' + struct.pack('<I', len(c)) + c).digest())
    return hashlib.sha256(b'\x5a' + struct.pack('<I', len(digests)) + b''.join(digests)).digest()

def lp(b):
    return struct.pack('<I', len(b)) + b

def sign_v2(apk, key, cert_der):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    eocd = apk.rfind(b'PK\x05\x06')
    cd_off, = struct.unpack_from('<I', apk, eocd + 16)
    sec1, cd, eo = apk[:cd_off], apk[cd_off:eocd], apk[eocd:]
    digest = chunked_digest([sec1, cd, eo])
    ALG = 0x0103  # RSASSA-PKCS1-v1_5 with SHA2-256
    signed_data = lp(lp(struct.pack('<I', ALG) + lp(digest))) + lp(lp(cert_der)) + lp(b'')
    sig = key.sign(signed_data, padding.PKCS1v15(), hashes.SHA256())
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    signer = lp(signed_data) + lp(lp(struct.pack('<I', ALG) + lp(sig))) + lp(pub)
    v2 = lp(lp(signer))
    pair = struct.pack('<Q', 4 + len(v2)) + struct.pack('<I', 0x7109871a) + v2
    size = len(pair) + 8 + 16
    block = struct.pack('<Q', size) + pair + struct.pack('<Q', size) + b'APK Sig Block 42'
    eo = bytearray(eo)
    struct.pack_into('<I', eo, 16, cd_off + len(block))
    return sec1 + block + cd + bytes(eo)

def load_or_make_key(d):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    os.makedirs(d, exist_ok=True)
    kp, cp = os.path.join(d, 'key.pem'), os.path.join(d, 'cert.der')
    if os.path.exists(kp):
        key = serialization.load_pem_private_key(open(kp, 'rb').read(), None)
        return key, open(cp, 'rb').read()
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'English Books')])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365 * 30)).sign(key, hashes.SHA256()))
    open(kp, 'wb').write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    der = cert.public_bytes(serialization.Encoding.DER)
    open(cp, 'wb').write(der)
    return key, der

SKIP = {'sw.js', 'manifest.webmanifest', 'README.md', '.nojekyll', '.gitignore'}

def main(site, icon, keydir, out):
    files = [('AndroidManifest.xml', manifest_xml()), ('classes.dex', build_dex())]
    files.append(('resources.arsc', resources_arsc('res/drawable/icon.png')))
    files.append(('res/drawable/icon.png', open(icon, 'rb').read()))
    for root, dirs, names in os.walk(site):
        dirs[:] = sorted(d for d in dirs if not d.startswith('.') and d not in ('android', 'download'))
        for n in sorted(names):
            if n in SKIP or n.startswith('.'):
                continue
            p = os.path.join(root, n)
            files.append(('assets/' + os.path.relpath(p, site).replace(os.sep, '/'), open(p, 'rb').read()))
    key, cert = load_or_make_key(keydir)
    apk = sign_v2(build_zip(files), key, cert)
    open(out, 'wb').write(apk)
    print('APK', out, len(apk), 'bytes,', len(files), 'files')

if __name__ == '__main__':
    main(*sys.argv[1:5])
