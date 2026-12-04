"""테스트용 디스크 이미지를 직접 만들어 낸다.

외부 포맷 도구 없이 FAT12/16/32, exFAT, NTFS 구조를 바이트 단위로 기록하고,
그 안에 "삭제된 파일"을 넣은 뒤 정답(원본 SHA-256)을 expected.json 에 남긴다.

    python make_test_images.py <출력폴더>
"""
import hashlib
import io
import json
import os
import sqlite3
import struct
import sys
import tempfile
import wave
import zipfile
import zlib

SEC = 512


def sha(b):
    return hashlib.sha256(b).hexdigest()


def rnd(n, seed):
    """재현 가능한 의사 난수 바이트"""
    out = bytearray()
    h = hashlib.sha256(str(seed).encode()).digest()
    while len(out) < n:
        h = hashlib.sha256(h).digest()
        out += h
    return bytes(out[:n])


# ───────────────────────── 샘플 파일 ─────────────────────────

def make_samples():
    s = {}
    try:
        from PIL import Image
        im = Image.new("RGB", (320, 240))
        im.putdata([((x * 7) % 256, (y * 5) % 256, (x * y) % 256) for y in range(240) for x in range(320)])
        ex = Image.Exif()
        ex[0x010F] = "DeepTraceCam"
        ex[0x0110] = "DT-1000"
        ex[0x0132] = "2026:11:20 14:03:22"
        b = io.BytesIO(); im.save(b, "JPEG", quality=90, exif=ex); s["jpg"] = b.getvalue()
        b = io.BytesIO(); im.save(b, "PNG"); s["png"] = b.getvalue()
        b = io.BytesIO(); im.convert("P").save(b, "GIF", save_all=True, append_images=[im.rotate(90).convert("P")]); s["gif"] = b.getvalue()
        b = io.BytesIO(); im.save(b, "BMP"); s["bmp"] = b.getvalue()
    except ImportError:
        # Pillow 가 없으면 구조만 올바른 최소 파일을 직접 만든다(그림으로 열리지는 않을 수 있음)
        def seg(marker, body):
            return b"\xff" + bytes([marker]) + struct.pack(">H", len(body) + 2) + body
        s["jpg"] = (b"\xff\xd8" + seg(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00") + seg(0xDB, b"\x00" + bytes(range(1, 65)))
                    + seg(0xC0, b"\x08\x00\x10\x00\x10\x01\x01\x11\x00") + seg(0xC4, b"\x00" + bytes(16) )
                    + seg(0xDA, b"\x01\x01\x00\x00\x3f\x00") + rnd(9000, "jpg").replace(b"\xff", b"\x7f") + b"\xff\xd9")
        s["gif"] = (b"GIF89a" + struct.pack("<HHBBB", 16, 16, 0, 0, 0) + b"\x2c" + struct.pack("<HHHHB", 0, 0, 16, 16, 0)
                    + b"\x08" + b"".join(b"\xc8" + rnd(200, "gif%d" % i) for i in range(20)) + b"\x00\x3b")
        pix = rnd(64 * 64 * 3, "bmp")
        s["bmp"] = b"BM" + struct.pack("<IIIIiiHHIIiiII", 54 + len(pix), 0, 54, 40, 64, 64, 1, 24, 0, len(pix), 2835, 2835, 0, 0) + pix
        raw = b"".join(b"\x00" + bytes([(x * 3) % 256 for x in range(64 * 3)]) for _ in range(64))
        def chunk(t, d):
            return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
        s["png"] = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0))
                    + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))

    # PDF (xref 와 startxref 가 정확한 최소 문서)
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R >>"]
    stream = b"BT /F1 12 Tf 20 100 Td (Confidential transfer memo: account 110-234-567890) Tj ET\n" + rnd(3000, "pdf").hex().encode()
    objs.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
    pdf = b"%PDF-1.4\n"
    offs = []
    for i, o in enumerate(objs):
        offs.append(len(pdf))
        pdf += b"%d 0 obj\n" % (i + 1) + o + b"\nendobj\n"
    x = len(pdf)
    pdf += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offs:
        pdf += b"%010d 00000 n \n" % o
    pdf += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
    s["pdf"] = pdf

    # DOCX / XLSX (ZIP 기반)
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        z.writestr("word/document.xml",
                   '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
                   '<w:p><w:r><w:t>기밀 회의록: 거래처 연락처 kim.minsu@example.co.kr, 010-2345-6789</w:t></w:r></w:p>'
                   '<w:p><w:r><w:t>비밀번호는 Winter2026! 이며 자료는 삭제할 것. 송금 계좌 확인.</w:t></w:r></w:p>'
                   + "".join("<w:p><w:r><w:t>본문 %d %s</w:t></w:r></w:p>" % (i, rnd(40, i).hex()) for i in range(200))
                   + "</w:body></w:document>")
    s["docx"] = b.getvalue()

    class NoSeek(io.RawIOBase):          # 크기를 뒤에 적는(data descriptor) ZIP 을 만들기 위한 스트림
        def __init__(self): self.b = bytearray()
        def writable(self): return True
        def write(self, d): self.b += d; return len(d)
    ns = NoSeek()
    with zipfile.ZipFile(ns, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/workbook.xml", "<workbook>" + rnd(5000, "xl").hex() + "</workbook>")
        z.writestr("xl/worksheets/sheet1.xml", "<sheet>" + rnd(9000, "sh").hex() + "</sheet>")
    s["xlsx"] = bytes(ns.b)

    # OLE2 복합 문서(.doc 모양): 헤더 + FAT 1섹터 + 디렉터리 1섹터 + 데이터 6섹터
    h = bytearray(512)
    h[0:8] = bytes.fromhex("D0CF11E0A1B11AE1")
    struct.pack_into("<HHHHH", h, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", h, 44, 1)              # FAT 섹터 수
    struct.pack_into("<I", h, 48, 1)              # 디렉터리 시작 섹터
    struct.pack_into("<I", h, 56, 0x1000)
    struct.pack_into("<I", h, 60, 0xFFFFFFFE)
    struct.pack_into("<I", h, 68, 0xFFFFFFFE)
    for i in range(109):
        struct.pack_into("<I", h, 76 + i * 4, 0 if i == 0 else 0xFFFFFFFF)
    fat = [0xFFFFFFFD, 0xFFFFFFFE, 3, 4, 5, 6, 7, 0xFFFFFFFE] + [0xFFFFFFFF] * 120
    d = bytearray(512)
    for i, nm in enumerate(["Root Entry", "WordDocument"]):
        e = nm.encode("utf-16le")
        d[i * 128:i * 128 + len(e)] = e
        struct.pack_into("<H", d, i * 128 + 64, len(e) + 2)
    s["doc"] = bytes(h) + struct.pack("<128I", *fat) + bytes(d) + rnd(6 * 512, "ole")

    # MP4: ftyp + moov + mdat
    def box(t, body):
        return struct.pack(">I", len(body) + 8) + t + body
    s["mp4"] = box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2mp41") + box(b"moov", box(b"mvhd", bytes(100))) + box(b"mdat", rnd(70000, "mp4"))

    b = io.BytesIO()
    with wave.open(b, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(8000); w.writeframes(rnd(16000, "wav"))
    s["wav"] = b.getvalue()

    body = rnd(5000, "7z"); nh = rnd(120, "7zh")
    s["7z"] = b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<IQQI", 0, len(body), len(nh), 0) + body + nh

    p = os.path.join(tempfile.gettempdir(), "_dt_sample.sqlite")
    if os.path.exists(p): os.remove(p)
    c = sqlite3.connect(p)
    c.execute("create table urls(id integer primary key, url text, title text, visit_time text)")
    c.executemany("insert into urls(url,title,visit_time) values(?,?,?)",
                  [("https://example.com/page%d?q=%s" % (i, rnd(8, i).hex()), "title %d" % i, "2026-11-2%d 10:00:00" % (i % 9)) for i in range(300)])
    c.commit(); c.close()
    s["sqlite"] = open(p, "rb").read(); os.remove(p)

    # PE 실행 파일 모양(헤더 + 섹션 1개)
    pe = bytearray(0x400 + 0x600)
    pe[0:2] = b"MZ"; struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", pe, 0x98, 0x20B)
    sh = 0x98 + 0xF0
    pe[sh:sh + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", pe, sh + 8, 0x600, 0x1000, 0x600, 0x400)
    pe[0x400:] = rnd(0x600, "pe")
    s["exe"] = bytes(pe)

    s["txt"] = ("삭제된 메모\r\n로그인: admin / P@ssw0rd!2026\r\n연락처 010-9876-5432, lee@example.com\r\n"
                "서버 192.168.10.25 에서 자료 반출 후 흔적 삭제 예정\r\n").encode("utf-8") * 3
    s["bin"] = rnd(20000, "bin")          # 엔트로피가 높은(암호화된 것처럼 보이는) 데이터
    return s


# ───────────────────────── FAT ─────────────────────────

def lfn_sum(short11):
    c = 0
    for b in short11:
        c = (((c & 1) << 7) + (c >> 1) + b) & 0xFF
    return c


class Fat:
    def __init__(self, size, ftype, spc):
        self.t, self.spc = ftype, spc
        self.tot = size // SEC
        self.rsvd = 32 if ftype == 32 else 1
        self.root_ents = 0 if ftype == 32 else 512
        root_secs = self.root_ents * 32 // SEC
        per = {12: 1.5, 16: 2, 32: 4}[ftype]
        fatsz = 1
        while True:
            clus = (self.tot - self.rsvd - 2 * fatsz - root_secs) // spc
            if fatsz * SEC >= (clus + 2) * per:
                break
            fatsz += 1
        self.fatsz, self.clus = fatsz, clus
        limits = {12: (1, 4084), 16: (4085, 65524), 32: (65525, 1 << 28)}[ftype]
        assert limits[0] <= clus <= limits[1], (ftype, clus)
        self.data_sec = self.rsvd + 2 * fatsz + root_secs
        self.img = bytearray(size)
        self.fat = [0] * (clus + 2)
        self.fat[0], self.fat[1] = 0xFFFFFF8, 0xFFFFFFF
        self.next = 2
        self.dirs = {}            # 경로 → [클러스터 목록 또는 None(고정 루트), 엔트리 bytearray]
        self.n = 0
        if ftype == 32:
            self.dirs["/"] = [self.alloc(8), bytearray()]
        else:
            self.dirs["/"] = [None, bytearray()]
        self.eoc = {12: 0xFFF, 16: 0xFFFF, 32: 0x0FFFFFFF}[ftype]

    def off(self, c):
        return (self.data_sec + (c - 2) * self.spc) * SEC

    def alloc(self, n, mark=True):
        cl = list(range(self.next, self.next + n))
        self.next += n
        assert self.next <= self.clus + 2
        if mark:
            for a, b in zip(cl, cl[1:] + [None]):
                self.fat[a] = b if b else 0x0FFFFFFF
        return cl

    def put(self, clusters, data):
        cs = self.spc * SEC
        for i, c in enumerate(clusters):
            part = data[i * cs:(i + 1) * cs]
            self.img[self.off(c):self.off(c) + len(part)] = part

    def entries(self, name, attr, cluster, size, deleted, force_lfn=False):
        self.n += 1
        base, _, ext = name.rpartition(".") if "." in name else (name, "", "")
        plain = name.isascii() and name.upper() == name and len(base) <= 8 and len(ext) <= 3 and " " not in name
        if plain and not force_lfn:
            short = base.ljust(8).encode() + ext.ljust(3).encode()
            lfn = []
        else:
            sext = "".join(ch for ch in ext.upper() if ch.isascii() and ch.isalnum())[:3]
            short = ("F%05d~1" % self.n).encode() + sext.ljust(3).encode()
            u = name.encode("utf-16le") + b"\x00\x00"
            while len(u) % 26:
                u += b"\xff\xff"
            cs = lfn_sum(short)
            parts = [u[i:i + 26] for i in range(0, len(u), 26)]
            lfn = []
            for i, p in enumerate(parts):
                seq = (i + 1) | (0x40 if i == len(parts) - 1 else 0)
                e = bytes([seq]) + p[0:10] + bytes([0x0F, 0, cs]) + p[10:22] + b"\x00\x00" + p[22:26]
                lfn.insert(0, e)
        date = ((2026 - 1980) << 9) | (11 << 5) | 20
        time = (14 << 11) | (30 << 5) | 5
        e = bytearray(32)
        e[0:11] = short
        e[11] = attr
        struct.pack_into("<HHHHHHHI", e, 14, time, date, date, (cluster >> 16) if self.t == 32 else 0, time, date, cluster & 0xFFFF, size)
        out = bytearray()
        for x in lfn + [bytes(e)]:
            x = bytearray(x)
            if deleted:
                x[0] = 0xE5
            out += x
        return out

    def mkdir(self, parent, name, deleted=False):
        cl = self.alloc(4, mark=not deleted)
        path = parent + name + "/"
        pc = self.dirs[parent][0]
        pcl = pc[0] if pc else 0
        date = ((2026 - 1980) << 9) | (11 << 5) | 20
        ents = bytearray()
        for nm, c in ((b".          ", cl[0]), (b"..         ", pcl if parent != "/" else 0)):
            e = bytearray(32); e[0:11] = nm; e[11] = 0x10
            struct.pack_into("<HHHHHHHI", e, 14, 0, date, date, (c >> 16) if self.t == 32 else 0, 0, date, c & 0xFFFF, 0)
            ents += e
        self.dirs[path] = [cl, ents]
        self.dirs[parent][1] += self.entries(name, 0x10, cl[0], 0, deleted)
        return path

    def add(self, parent, name, data, deleted=False, reuse=False, gap=None, entry_deleted=None):
        """파일 추가. deleted: FAT 체인 없이 데이터만 남김. reuse: 다음 파일이 같은 자리를 덮어씀.
        gap: (이름, 데이터) 를 주면 파일 중간에 살아 있는 파일이 끼어들어 조각난 상태를 만든다."""
        cs = self.spc * SEC
        n = max(1, -(-len(data) // cs))
        if gap:
            half = n // 2
            c1 = self.alloc(half, mark=False)
            self.add(parent, gap[0], gap[1])
            c2 = self.alloc(n - half, mark=False)
            cl = c1 + c2
            if not deleted:
                for a, b in zip(cl, cl[1:] + [None]):
                    self.fat[a] = b if b else 0x0FFFFFFF
        else:
            start = self.next
            cl = self.alloc(n, mark=not deleted)
            if reuse:
                self.next = start
        self.put(cl, data)
        ed = deleted if entry_deleted is None else entry_deleted
        self.dirs[parent][1] += self.entries(name, 0x20, cl[0], len(data), ed)

    def raw(self, data):
        """디렉터리 엔트리 없이 빈 공간에 데이터만 기록(카빙 대상). 클러스터 번호를 돌려준다."""
        cs = self.spc * SEC
        cl = self.alloc(max(1, -(-len(data) // cs)), mark=False)
        self.put(cl, data)
        return self.off(cl[0])

    def finish(self):
        b = bytearray(512)
        b[0:3] = b"\xEB\x58\x90"; b[3:11] = b"MSDOS5.0"
        struct.pack_into("<HBHBHHBHHHII", b, 11, SEC, self.spc, self.rsvd, 2, self.root_ents,
                         self.tot if self.tot < 65536 and self.t != 32 else 0, 0xF8,
                         self.fatsz if self.t != 32 else 0, 63, 255, 0,
                         self.tot if (self.tot >= 65536 or self.t == 32) else 0)
        if self.t == 32:
            struct.pack_into("<IHHIHH", b, 36, self.fatsz, 0, 0, self.dirs["/"][0][0], 1, 6)
            b[82:90] = b"FAT32   "
        else:
            b[54:62] = b"FAT%d   " % self.t
        b[510:512] = b"\x55\xAA"
        self.img[0:512] = b
        if self.t == 32:
            raw = b"".join(struct.pack("<I", v & 0x0FFFFFFF) for v in self.fat)
        elif self.t == 16:
            raw = b"".join(struct.pack("<H", v & 0xFFFF) for v in self.fat)
        else:
            raw = bytearray((len(self.fat) * 3 + 1) // 2 + 1)
            for i, v in enumerate(self.fat):
                v &= 0xFFF
                o = i + i // 2
                if i & 1:
                    raw[o] |= (v << 4) & 0xF0; raw[o + 1] = v >> 4
                else:
                    raw[o] = v & 0xFF; raw[o + 1] |= v >> 8
        for k in range(2):
            o = (self.rsvd + k * self.fatsz) * SEC
            self.img[o:o + len(raw)] = raw
        for path, (cl, ents) in self.dirs.items():
            if cl is None:
                o = (self.rsvd + 2 * self.fatsz) * SEC
                assert len(ents) <= self.root_ents * 32
                self.img[o:o + len(ents)] = ents
            else:
                assert len(ents) <= len(cl) * self.spc * SEC, path
                self.put(cl, bytes(ents))
        return bytes(self.img)


# ───────────────────────── exFAT ─────────────────────────

class Exfat:
    def __init__(self, size):
        self.spc = 8
        self.cs = self.spc * SEC
        self.tot = size // SEC
        self.fat_off = 128
        self.heap = 1024
        self.clus = (self.tot - self.heap) // self.spc
        self.fat_len = -(-(self.clus + 2) * 4 // SEC)
        assert self.fat_off + self.fat_len <= self.heap
        self.img = bytearray(size)
        self.fat = [0] * (self.clus + 2)
        self.fat[0], self.fat[1] = 0xFFFFFFF8, 0xFFFFFFFF
        self.bm = bytearray(-(-self.clus // 8))
        self.next = 2
        self.bm_cl = self.take(-(-len(self.bm) // self.cs), True, True)
        self.up_cl = self.take(1, True, True)
        self.root_cl = self.take(2, True, True)
        self.dirs = {"/": [self.root_cl, bytearray()]}
        e = bytearray(32); e[0] = 0x81; struct.pack_into("<IQ", e, 20, self.bm_cl[0], len(self.bm)); self.dirs["/"][1] += e
        e = bytearray(32); e[0] = 0x82; struct.pack_into("<IQ", e, 20, self.up_cl[0], 16); self.dirs["/"][1] += e

    def off(self, c):
        return (self.heap + (c - 2) * self.spc) * SEC

    def take(self, n, used, chain):
        cl = list(range(self.next, self.next + n))
        self.next += n
        for a, b in zip(cl, cl[1:] + [None]):
            if used:
                self.bm[(a - 2) >> 3] |= 1 << ((a - 2) & 7)
            if chain:
                self.fat[a] = b if b else 0xFFFFFFFF
        return cl

    def entry_set(self, name, attr, first, length, flags, deleted):
        u = name.encode("utf-16le")
        nparts = -(-len(name.encode("utf-16le")) // 30)
        ts = (((2026 - 1980) << 9 | 11 << 5 | 21) << 16) | (9 << 11 | 15 << 5 | 10)
        f = bytearray(32); f[0] = 0x85; f[1] = 1 + nparts
        struct.pack_into("<H", f, 4, attr); struct.pack_into("<III", f, 8, ts, ts, ts)
        s = bytearray(32); s[0] = 0xC0; s[1] = flags; s[3] = len(u) // 2
        struct.pack_into("<Q", s, 8, length); struct.pack_into("<IQ", s, 20, first, length)
        out = f + s
        for i in range(nparts):
            n = bytearray(32); n[0] = 0xC1
            chunk = u[i * 30:(i + 1) * 30]
            n[2:2 + len(chunk)] = chunk
            out += n
        if deleted:
            for i in range(0, len(out), 32):
                out[i] &= 0x7F
        return out

    def mkdir(self, parent, name, deleted=False):
        cl = self.take(1, not deleted, False)
        path = parent + name + "/"
        self.dirs[path] = [cl, bytearray()]
        self.dirs[parent][1] += self.entry_set(name, 0x10, cl[0], self.cs, 3, deleted)
        return path

    def add(self, parent, name, data, deleted=False, fragmented=False, reuse=False):
        n = max(1, -(-len(data) // self.cs))
        if fragmented:
            # FAT 체인을 쓰는 조각난 파일(삭제돼도 체인은 남는다)
            c1 = self.take(n // 2, not deleted, False)
            self.take(3, True, True)                       # 사이에 낀 다른 파일
            c2 = self.take(n - n // 2, not deleted, False)
            cl = c1 + c2
            for a, b in zip(cl, cl[1:] + [None]):
                self.fat[a] = b if b else 0xFFFFFFFF
            flags = 1
        else:
            start = self.next
            cl = self.take(n, not deleted, False)
            flags = 3
            if reuse:
                self.next = start
        for i, c in enumerate(cl):
            part = data[i * self.cs:(i + 1) * self.cs]
            self.img[self.off(c):self.off(c) + len(part)] = part
        self.dirs[parent][1] += self.entry_set(name, 0x20, cl[0], len(data), flags, deleted)

    def finish(self):
        b = bytearray(512)
        b[0:3] = b"\xEB\x76\x90"; b[3:11] = b"EXFAT   "
        struct.pack_into("<QQIIIIIIHH", b, 64, 0, self.tot, self.fat_off, self.fat_len, self.heap, self.clus,
                         self.root_cl[0], 0x12345678, 0x0100, 0)
        b[108], b[109], b[110], b[111] = 9, 3, 1, 0x80
        b[510:512] = b"\x55\xAA"
        self.img[0:512] = b
        raw = b"".join(struct.pack("<I", v) for v in self.fat)
        self.img[self.fat_off * SEC:self.fat_off * SEC + len(raw)] = raw
        o = self.off(self.bm_cl[0]); self.img[o:o + len(self.bm)] = self.bm
        for path, (cl, ents) in self.dirs.items():
            assert len(ents) <= len(cl) * self.cs
            o = self.off(cl[0]); self.img[o:o + len(ents)] = ents
        return bytes(self.img)


# ───────────────────────── NTFS ─────────────────────────

def ft(y, mo, d, h, mi, s):
    import datetime
    dt = datetime.datetime(y, mo, d, h, mi, s, tzinfo=datetime.timezone.utc)
    return (int(dt.timestamp()) + 11644473600) * 10000000


class Ntfs:
    CS, RS = 4096, 1024

    def __init__(self, size):
        self.nclus = size // self.CS
        self.img = bytearray(size)
        self.bm = bytearray(-(-self.nclus // 8))
        self.mft_lcn, self.mft_recs = 4, 64
        self.recs = {}
        self.next = 32
        for c in range(0, 32):
            self.use(c)
        self.attr_id = 0

    def use(self, c):
        self.bm[c >> 3] |= 1 << (c & 7)

    def take(self, n, used):
        c = self.next
        self.next += n
        if used:
            for k in range(c, c + n):
                self.use(k)
        return c

    def res(self, typ, content):
        ln = (24 + len(content) + 7) & ~7
        a = bytearray(ln)
        struct.pack_into("<IIBBHHHIHBB", a, 0, typ, ln, 0, 0, 24, 0, self.attr_id, len(content), 24, 0, 0)
        a[24:24 + len(content)] = content
        self.attr_id += 1
        return bytes(a)

    @staticmethod
    def runs(lst):
        out, prev = b"", 0
        for lcn, n in lst:
            d = lcn - prev
            prev = lcn
            lb = n.to_bytes((n.bit_length() + 7) // 8 or 1, "little")
            k = 1
            while not (-(1 << (8 * k - 1)) <= d < (1 << (8 * k - 1))):
                k += 1
            db = d.to_bytes(k, "little", signed=True)
            out += bytes([(len(db) << 4) | len(lb)]) + lb + db
        return out + b"\x00"

    def nonres(self, typ, runlist, real, flags=0):
        r = self.runs(runlist)
        alloc = sum(n for _, n in runlist) * self.CS
        ln = (64 + len(r) + 7) & ~7
        a = bytearray(ln)
        struct.pack_into("<IIBBHHH", a, 0, typ, ln, 1, 0, 64, flags, self.attr_id)
        struct.pack_into("<QQHHIQQQ", a, 16, 0, alloc // self.CS - 1, 64, 0, 0, alloc, real, real)
        a[64:64 + len(r)] = r
        self.attr_id += 1
        return bytes(a)

    def si(self):
        t = ft(2026, 11, 22, 3, 14, 15)
        return self.res(0x10, struct.pack("<QQQQ", t, t + 600 * 10 ** 7, t + 3600 * 10 ** 7, t) + bytes(16))

    def fname(self, name, parent, size, ns=1):
        t = ft(2026, 11, 22, 3, 14, 15)
        u = name.encode("utf-16le")
        c = struct.pack("<QQQQQQQIIBB", parent | (1 << 48), t, t, t, t, size, size, 0x20, 0, len(u) // 2, ns) + u
        return self.res(0x30, c)

    def record(self, no, flags, attrs):
        rec = bytearray(self.RS)
        rec[0:4] = b"FILE"
        body = b"".join(attrs) + b"\xff\xff\xff\xff\x00\x00\x00\x00"
        struct.pack_into("<HH", rec, 4, 0x30, 3)
        struct.pack_into("<HHHHII", rec, 0x10, 1, 1, 0x38, flags, 0x38 + len(body), self.RS)
        struct.pack_into("<I", rec, 0x2C, no)
        rec[0x38:0x38 + len(body)] = body
        usn = b"\x07\x00"
        rec[0x30:0x32] = usn
        rec[0x32:0x34] = rec[510:512]; rec[510:512] = usn
        rec[0x34:0x36] = rec[1022:1024]; rec[1022:1024] = usn
        self.recs[no] = bytes(rec)

    def write(self, lcn, data):
        self.img[lcn * self.CS:lcn * self.CS + len(data)] = data

    def file(self, no, name, parent, data, deleted, mode="nonres", extra_names=()):
        attrs = [self.si()] + [self.fname(n, parent, len(data), ns) for n, ns in extra_names] + [self.fname(name, parent, len(data))]
        n = max(1, -(-len(data) // self.CS))
        if mode == "resident":
            attrs.append(self.res(0x80, data))
        elif mode == "frag":
            # 두 조각: 뒤 조각이 앞 조각보다 낮은 위치에 놓인다(음수 오프셋 런)
            a = self.take(n - n // 2, not deleted)
            self.take(5, True)
            b = self.take(n // 2, not deleted)
            h1 = (n // 2) * self.CS
            self.write(b, data[:h1]); self.write(a, data[h1:])
            attrs.append(self.nonres(0x80, [(b, n // 2), (a, n - n // 2)], len(data)))
        elif mode == "overwritten":
            c = self.take(n, True)                       # 지워진 뒤 다른 파일이 차지한 상태
            self.write(c, rnd(n * self.CS, "ow"))
            attrs.append(self.nonres(0x80, [(c, n)], len(data)))
        elif mode == "compressed":
            c = self.take(n, False)
            self.write(c, data)
            attrs.append(self.nonres(0x80, [(c, n)], len(data), flags=1))
        else:
            c = self.take(n, not deleted)
            self.write(c, data)
            attrs.append(self.nonres(0x80, [(c, n)], len(data)))
        self.record(no, 0 if deleted else 1, attrs)

    def directory(self, no, name, parent, deleted=False):
        self.record(no, 2 if deleted else 3, [self.si(), self.fname(name, parent, 0)])

    def raw(self, data):
        c = self.take(max(1, -(-len(data) // self.CS)), False)
        self.write(c, data)

    def finish(self):
        bm_lcn = 20
        self.record(0, 1, [self.si(), self.fname("$MFT", 5, 0, 3), self.nonres(0x80, [(self.mft_lcn, self.mft_recs * self.RS // self.CS)], self.mft_recs * self.RS)])
        self.record(5, 3, [self.si(), self.fname(".", 5, 0, 3)])
        self.record(6, 1, [self.si(), self.fname("$Bitmap", 5, 0, 3), self.nonres(0x80, [(bm_lcn, 1)], len(self.bm))])
        for no, rec in self.recs.items():
            o = self.mft_lcn * self.CS + no * self.RS
            self.img[o:o + self.RS] = rec
        self.write(bm_lcn, bytes(self.bm))
        b = bytearray(512)
        b[0:3] = b"\xEB\x52\x90"; b[3:11] = b"NTFS    "
        struct.pack_into("<HBH", b, 0x0B, SEC, self.CS // SEC, 0)
        b[0x15] = 0xF8
        struct.pack_into("<QQQ", b, 0x28, self.nclus * (self.CS // SEC), self.mft_lcn, self.nclus // 2)
        b[0x40] = 0xF6; b[0x44] = 0xF6
        b[510:512] = b"\x55\xAA"
        self.img[0:512] = b
        return bytes(self.img)


# ───────────────────────── 디스크 조립 ─────────────────────────

MIB = 1 << 20


def mbr_entry(typ, start, size):
    return struct.pack("<BBBBBBBBII", 0, 0, 0, 0, typ, 0, 0, 0, start // SEC, size // SEC)


def main(out):
    os.makedirs(out, exist_ok=True)
    S = make_samples()
    exp = {}

    def want(img, method, name, data, status="good"):
        exp.setdefault(img, []).append({"method": method, "name": name, "sha256": sha(data), "size": len(data), "status": status})

    def carve(img, kind):
        exp.setdefault(img, []).append({"method": "carve", "name": kind, "sha256": sha(S[kind]), "size": len(S[kind]), "status": "carved"})

    def absent(img, kind):
        exp.setdefault(img, []).append({"method": "carve", "name": kind, "sha256": sha(S[kind]), "absent": True})

    # ── disk1: MBR = FAT32 + NTFS + 확장 파티션(논리 FAT12) ──
    d1 = "disk1_mbr.img"
    f = Fat(40 * MIB, 32, 1)
    f.add("/", "KEEP.TXT", b"this file is alive\r\n" * 50)
    f.add("/", "기밀_회의록.docx", S["docx"], deleted=True); want(d1, "fat", "기밀_회의록.docx", S["docx"])
    f.add("/", "vacation photo 2026.jpg", S["jpg"], deleted=True); want(d1, "fat", "vacation photo 2026.jpg", S["jpg"])
    f.add("/", "NOTE.TXT", S["txt"], deleted=True); want(d1, "fat", "_OTE.TXT", S["txt"])
    f.add("/", "fragmented_archive.bin", S["bin"], deleted=True, gap=("LIVE_GAP.DAT", rnd(3000, "gap")))
    want(d1, "fat", "fragmented_archive.bin", S["bin"])
    f.add("/", "lost_report.pdf", S["pdf"], deleted=True, reuse=True)
    f.add("/", "NEWFILE.DAT", rnd(len(S["pdf"]) + 100, "new"))
    exp[d1].append({"method": "fat", "name": "lost_report.pdf", "status": "overwritten"})
    live = f.mkdir("/", "프로젝트")
    f.add(live, "설계서 최종본.pdf", S["pdf"], deleted=True); want(d1, "fat", "설계서 최종본.pdf", S["pdf"])
    f.add(live, "살아있는파일.png", S["png"])                  # 삭제되지 않음 → 결과에 나오면 안 됨
    absent(d1, "png")
    gone = f.mkdir("/", "deleted_folder", deleted=True)
    f.add(gone, "inside deleted dir.sqlite", S["sqlite"], deleted=True); want(d1, "fat", "inside deleted dir.sqlite", S["sqlite"])
    for k in ("gif", "mp4", "xlsx", "doc", "7z", "exe", "wav", "bmp"):     # 디렉터리 기록이 없는 데이터 → 카빙으로만 찾을 수 있음
        if k in S:
            f.raw(S[k]); carve(d1, k)
    p1 = f.finish()

    n = Ntfs(16 * MIB)
    n.directory(16, "보고서", 5)
    n.file(17, "비밀계획.txt", 16, S["txt"][:300], True, "resident"); want(d1, "ntfs", "비밀계획.txt", S["txt"][:300])
    n.file(18, "photo_fragmented.jpg", 16, S["jpg"], True, "frag"); want(d1, "ntfs", "photo_fragmented.jpg", S["jpg"])
    n.file(19, "old.bin", 5, S["bin"], True, "overwritten"); exp[d1].append({"method": "ntfs", "name": "old.bin", "status": "overwritten"})
    n.file(20, "keep.txt", 5, b"alive " * 2000, False)
    n.directory(21, "지운폴더", 5, deleted=True)
    n.file(22, "inside.pdf", 21, S["pdf"], True); want(d1, "ntfs", "inside.pdf", S["pdf"])
    n.file(23, "Long File Name Document.docx", 16, S["docx"], True, extra_names=[("LONGFI~1.DOC", 2)])
    want(d1, "ntfs", "Long File Name Document.docx", S["docx"])
    n.file(24, "packed.dat", 5, S["bin"], True, "compressed"); exp[d1].append({"method": "ntfs", "name": "packed.dat", "status": "unsupported"})
    n.raw(S["png"])                                                       # NTFS 빈 공간에 남은 PNG
    exp[d1].append({"method": "carve", "name": "png(ntfs)", "sha256": sha(S["png"]), "size": len(S["png"]), "status": "carved", "min_offset": 41 * MIB})
    p2 = n.finish()

    f12 = Fat(2 * MIB, 12, 1)
    f12.add("/", "OLDMEMO.TXT", S["txt"], deleted=True); want(d1, "fat", "_LDMEMO.TXT", S["txt"])
    f12.add("/", "floppy picture.png", S["png"], deleted=True); want(d1, "fat", "floppy picture.png", S["png"])
    p3 = f12.finish()

    disk = bytearray(64 * MIB)
    o1, o2, oe = 1 * MIB, 41 * MIB, 57 * MIB
    disk[o1:o1 + len(p1)] = p1
    disk[o2:o2 + len(p2)] = p2
    o3 = oe + 64 * SEC
    disk[o3:o3 + len(p3)] = p3
    disk[446:446 + 48] = mbr_entry(0x0C, o1, len(p1)) + mbr_entry(0x07, o2, len(p2)) + mbr_entry(0x0F, oe, 7 * MIB)
    disk[510:512] = b"\x55\xAA"
    disk[oe + 446:oe + 462] = mbr_entry(0x01, 64 * SEC, len(p3))
    disk[oe + 510:oe + 512] = b"\x55\xAA"
    open(os.path.join(out, d1), "wb").write(disk)

    # ── disk2: GPT = exFAT + FAT16, 파티션 밖 빈 영역에도 데이터 ──
    d2 = "disk2_gpt.img"
    x = Exfat(16 * MIB)
    x.add("/", "살아있음.txt", b"alive\n" * 100)
    x.add("/", "삭제된 가족사진.jpg", S["jpg"], deleted=True); want(d2, "exfat", "삭제된 가족사진.jpg", S["jpg"])
    x.add("/", "a very long deleted file name that needs several name entries.docx", S["docx"], deleted=True)
    want(d2, "exfat", "a very long deleted file name that needs several name entries.docx", S["docx"])
    x.add("/", "chained.bin", S["bin"], deleted=True, fragmented=True); want(d2, "exfat", "chained.bin", S["bin"])
    sub = x.mkdir("/", "자료")
    x.add(sub, "history.sqlite", S["sqlite"], deleted=True); want(d2, "exfat", "history.sqlite", S["sqlite"])
    x.add("/", "gone.pdf", S["pdf"], deleted=True, reuse=True)
    x.add("/", "newer.dat", rnd(len(S["pdf"]), "nw"))
    exp[d2].append({"method": "exfat", "name": "gone.pdf", "status": "overwritten"})
    e1 = x.finish()

    f16 = Fat(16 * MIB, 16, 4)
    d = f16.mkdir("/", "DOCS")
    f16.add(d, "budget 2026.xlsx", S["xlsx"], deleted=True); want(d2, "fat", "budget 2026.xlsx", S["xlsx"])
    f16.add("/", "CLIP.MP4", S["mp4"], deleted=True); want(d2, "fat", "_LIP.MP4", S["mp4"])
    e2 = f16.finish()

    disk = bytearray(40 * MIB)
    g1, g2 = 1 * MIB, 18 * MIB
    disk[g1:g1 + len(e1)] = e1
    disk[g2:g2 + len(e2)] = e2
    disk[446:462] = mbr_entry(0xEE, SEC, len(disk) - SEC)
    disk[510:512] = b"\x55\xAA"
    hdr = bytearray(SEC)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<IIIIQQQQ", hdr, 8, 0x10000, 92, 0, 0, 1, len(disk) // SEC - 1, 34, len(disk) // SEC - 34)
    struct.pack_into("<QIII", hdr, 72, 2, 128, 128, 0)
    disk[SEC:2 * SEC] = hdr
    for i, (st, ln) in enumerate(((g1, len(e1)), (g2, len(e2)))):
        e = bytearray(128)
        e[0:16] = bytes.fromhex("A2A0D0EBE5B9334487C068B6B72699C7")
        e[16:32] = rnd(16, "guid%d" % i)
        struct.pack_into("<QQ", e, 32, st // SEC, (st + ln) // SEC - 1)
        disk[2 * SEC + i * 128:2 * SEC + (i + 1) * 128] = e
    gap = 35 * MIB                                     # 어떤 파티션에도 속하지 않는 영역
    for k in ("pdf", "png", "gif"):
        if k in S:
            disk[gap:gap + len(S[k])] = S[k]; carve(d2, k)
            gap += (len(S[k]) + 4095) & ~4095
    open(os.path.join(out, d2), "wb").write(disk)

    # ── usb: 파티션 테이블 없이 바로 FAT32(USB 메모리에서 흔한 형태) ──
    d3 = "usb_fat32.img"
    open(os.path.join(out, d3), "wb").write(p1)
    exp[d3] = [e for e in exp[d1] if e["method"] == "fat" and not e["name"].startswith(("_LDMEMO", "floppy"))] + \
              [e for e in exp[d1] if e["method"] == "carve" and "min_offset" not in e]

    json.dump(exp, open(os.path.join(out, "expected.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    os.makedirs(os.path.join(out, "samples"), exist_ok=True)
    for k, v in S.items():
        open(os.path.join(out, "samples", "sample." + k), "wb").write(v)
    print("images written to", out)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "test_images")
