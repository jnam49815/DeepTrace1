"""복구된 파일을 내 PC 안에서만 분석하는 모듈(인터넷 연결 불필요)

하는 일
  - 해시(SHA-256, MD5), 실제 파일 형식 판별, 확장자 위장 탐지
  - 엔트로피 계산으로 암호화·압축 의심 데이터 탐지
  - 문서 본문 추출(txt, docx/xlsx/pptx/hwpx, pdf, sqlite, 그 외 문자열)
  - 이메일·전화번호·URL·IP·주민등록번호·카드번호·민감 키워드 검색
  - JPEG EXIF(촬영 기기, 시각, GPS)
  - 위험도 점수와 시간대별 활동 분석

여기의 판정은 규칙과 통계에 따른 것으로, 수사의 단서일 뿐 결론이 아니다.
"""
import calendar
import hashlib
import json
import math
import os
import re
import sqlite3
import statistics
import struct
import sys
import time
import zipfile
import zlib

ROOT = (os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, "frozen", False)
        else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MAX_DEEP = 64 << 20          # 이보다 큰 파일은 본문 분석을 앞부분만 한다

MAGIC = [
    (b"\xFF\xD8\xFF", "jpg"), (b"\x89PNG\r\n\x1a\n", "png"), (b"GIF87a", "gif"), (b"GIF89a", "gif"),
    (b"%PDF-", "pdf"), (b"PK\x03\x04", "zip"), (b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", "ole"),
    (b"7z\xBC\xAF\x27\x1C", "7z"), (b"Rar!\x1A\x07", "rar"), (b"SQLite format 3\x00", "sqlite"),
    (b"MZ", "exe"), (b"BM", "bmp"), (b"\x1F\x8B", "gz"), (b"ID3", "mp3"), (b"\x7FELF", "elf"),
    (b"<?xml", "xml"), (b"{\\rtf", "rtf"), (b"OggS", "ogg"), (b"fLaC", "flac"), (b"\x00\x00\x01\x00", "ico"),
]
SAME = [
    {"jpg", "jpeg", "jfif"}, {"zip", "docx", "xlsx", "pptx", "hwpx", "apk", "jar", "epub", "odt", "ods", "odp"},
    {"ole", "doc", "xls", "ppt", "hwp", "msg", "msi"}, {"exe", "dll", "sys", "scr", "ocx"},
    {"mp4", "mov", "m4a", "m4v", "3gp", "heic"}, {"sqlite", "db", "sqlite3"}, {"riff", "wav", "avi", "webp"},
    {"txt", "log", "csv", "ini", "md", "json", "html", "htm", "xml", "py", "c", "cpp", "h", "java", "js", "css", "bat", "ps1", "svg"},
]
TEXT_EXT = SAME[-1]
COMPRESSED = {"jpg", "png", "gif", "zip", "7z", "rar", "gz", "mp4", "mp3", "pdf", "ogg", "flac", "riff"}

KEYWORDS = ["비밀번호", "패스워드", "password", "passwd", "기밀", "대외비", "confidential", "secret", "계좌", "송금",
            "입금", "비자금", "뇌물", "삭제", "흔적", "증거", "유출", "반출", "해킹", "랜섬", "bitcoin", "wallet",
            "지갑 주소", "마약", "협박", "주민등록", "여권", "인증서", "private key", "BEGIN RSA PRIVATE KEY"]

RE_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,10}")
RE_PHONE = re.compile(r"(?<![0-9A-Za-z])01[016789][- .]?\d{3,4}[- .]?\d{4}(?![0-9A-Za-z])")
RE_URL = re.compile(r"https?://[^\s\"'<>)\\]{4,200}")
RE_IP = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
RE_RRN = re.compile(r"(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-[1-4]\d{6}(?!\d)")
RE_CARD = re.compile(r"(?<![\d-])(?:\d{4}[- ]){3}\d{4}(?![\d-])")
RE_ACCT = re.compile(r"(?<![\d-])\d{3,6}-\d{2,6}-\d{4,8}(?![\d-])")


def load_keywords():
    """프로젝트 폴더에 keywords.txt 가 있으면 한 줄에 하나씩 추가 키워드로 쓴다."""
    kw = list(KEYWORDS)
    p = os.path.join(ROOT, "keywords.txt")
    if os.path.isfile(p):
        with open(p, encoding="utf-8-sig") as f:
            kw += [x.strip() for x in f if x.strip() and not x.startswith("#")]
    return kw


def entropy(data):
    """바이트 분포의 섀넌 엔트로피(0~8). 8 에 가까우면 암호화·압축된 데이터일 가능성이 높다."""
    if not data:
        return 0.0
    n = len(data)
    e = 0.0
    for v in range(256):
        c = data.count(bytes([v]))
        if c:
            p = c / n
            e -= p * math.log2(p)
    return round(e, 3)


def detect_type(head, path=None):
    for sig, t in MAGIC:
        if head.startswith(sig):
            if t == "zip" and path:
                return zip_kind(path)
            if t == "ole":
                return "ole"
            return t
    if head[4:8] == b"ftyp":
        return "mp4"
    if head[:4] == b"RIFF":
        return "riff"
    sample = head[:4096]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return "txt"
    if sample and sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 0x80) == len(sample) and b"\x00" not in sample:
        # 글자 중간에서 잘렸을 수 있으므로 끝의 몇 바이트를 떼어 가며 확인한다
        for enc in ("utf-8", "cp949"):
            for cut in range(0, 4):
                try:
                    sample[:len(sample) - cut].decode(enc)
                    return "txt"
                except UnicodeDecodeError:
                    continue
    return "unknown"


def zip_kind(path):
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
    except Exception:
        return "zip"
    for prefix, kind in (("word/", "docx"), ("xl/", "xlsx"), ("ppt/", "pptx"), ("Contents/", "hwpx")):
        if any(n.startswith(prefix) for n in names):
            return kind
    return "zip"


def same_family(a, b):
    if a == b:
        return True
    return any(a in s and b in s for s in SAME)


def decode_text(data):
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    for enc in ("utf-8-sig", "cp949"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def strings(data):
    """형식을 모르는 파일에서 읽을 수 있는 문자열만 뽑는다(ASCII 와 UTF-16)."""
    out = [m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{6,}", data)]
    out += [m.decode("utf-16le", "replace") for m in re.findall(rb"(?:[\x20-\x7e]\x00){6,}", data)]
    return "\n".join(out)


def extract_text(path, kind, size):
    """(본문 문자열, 부가 정보 dict)"""
    info = {}
    try:
        if kind in ("docx", "xlsx", "pptx", "hwpx", "zip"):
            parts = []
            with zipfile.ZipFile(path) as z:
                infos = z.infolist()
                info["zip_entries"] = len(infos)
                if any(i.flag_bits & 1 for i in infos):
                    info["zip_encrypted"] = True
                    return "", info
                total = 0
                for i in infos:
                    low = i.filename.lower()
                    if low.endswith((".xml", ".txt", ".rels", ".csv", ".json", ".html")) and i.file_size < (8 << 20):
                        raw = z.read(i)
                        total += len(raw)
                        parts.append(re.sub(r"<[^>]+>", " ", raw.decode("utf-8", "replace")))
                        if total > (16 << 20):
                            break
            return "\n".join(parts), info
        with open(path, "rb") as f:
            data = f.read(MAX_DEEP)
        if kind == "txt" or kind in ("xml", "rtf"):
            return decode_text(data), info
        if kind == "pdf":
            chunks = [data]
            for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
                try:
                    chunks.append(zlib.decompress(m.group(1)))
                except zlib.error:
                    pass
            body = b"\n".join(chunks)
            lit = re.findall(rb"\(((?:\\.|[^\\()]){1,400})\)", body)
            info["pdf_encrypted"] = b"/Encrypt" in data
            return "\n".join(x.decode("latin-1") for x in lit) + "\n" + strings(data[:4 << 20]), info
        if kind == "sqlite":
            rows = []
            con = sqlite3.connect("file:" + path.replace("\\", "/").replace("?", "%3f").replace("#", "%23") + "?mode=ro", uri=True)
            try:
                tables = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
                info["sqlite_tables"] = tables[:50]
                for t in tables[:30]:
                    for r in con.execute('select * from "%s" limit 200' % t.replace('"', '""')):
                        rows.append(" | ".join(str(c) for c in r if c is not None))
            finally:
                con.close()
            return "\n".join(rows), info
        return strings(data[:8 << 20]), info
    except Exception as e:                 # 손상된 파일은 흔하다. 분석 전체가 멈추지 않게 한다.
        info["parse_error"] = type(e).__name__
        try:
            with open(path, "rb") as f:
                return strings(f.read(4 << 20)), info
        except OSError:
            return "", info


def luhn(num):
    s, alt = 0, False
    for ch in reversed(num):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        s += d
        alt = not alt
    return s % 10 == 0


def find_indicators(text, keywords):
    ind = {}
    def uniq(items, limit=20):
        seen = []
        for x in items:
            if x not in seen:
                seen.append(x)
            if len(seen) >= limit:
                break
        return seen
    em = uniq(RE_EMAIL.findall(text))
    ph = uniq(RE_PHONE.findall(text))
    ur = uniq(RE_URL.findall(text))
    ip = uniq(x for x in RE_IP.findall(text) if not x.startswith(("0.", "255.")) and x not in ("1.0.0.0", "2.0.0.0"))
    rrn = uniq(m[:8] + "******" for m in RE_RRN.findall(text))                       # 뒷자리는 가린다
    card = uniq(m[:4] + "-****-****-" + m[-4:] for m in RE_CARD.findall(text) if luhn(re.sub(r"\D", "", m)))
    acct = uniq((m for m in RE_ACCT.findall(text) if not RE_PHONE.fullmatch(m)), 10)
    low = text.lower()
    kws = [k for k in keywords if k.lower() in low]
    for name, val in (("emails", em), ("phones", ph), ("urls", ur), ("ips", ip), ("resident_ids", rrn),
                      ("cards", card), ("accounts", acct), ("keywords", kws)):
        if val:
            ind[name] = val
    return ind


def exif(path):
    """JPEG 의 EXIF 에서 기기, 촬영 시각, GPS 좌표를 읽는다."""
    out = {}
    try:
        with open(path, "rb") as f:
            data = f.read(256 << 10)
        i = data.find(b"Exif\x00\x00")
        if i < 0:
            return out
        t = data[i + 6:]
        en = "<" if t[:2] == b"II" else ">"

        def ifd(off):
            res = {}
            n = struct.unpack_from(en + "H", t, off)[0]
            for k in range(min(n, 200)):
                tag, typ, cnt, val = struct.unpack_from(en + "HHI4s", t, off + 2 + k * 12)
                res[tag] = (typ, cnt, val)
            return res

        def text(entry):
            typ, cnt, val = entry
            if cnt <= 4:
                return val[:cnt].split(b"\x00")[0].decode("latin-1")
            o = struct.unpack(en + "I", val)[0]
            return t[o:o + cnt].split(b"\x00")[0].decode("latin-1")

        def rationals(entry):
            o = struct.unpack(en + "I", entry[2])[0]
            vals = []
            for k in range(entry[1]):
                a, b = struct.unpack_from(en + "II", t, o + k * 8)
                vals.append(a / b if b else 0.0)
            return vals

        d0 = ifd(struct.unpack_from(en + "I", t, 4)[0])
        for tag, key in ((0x010F, "make"), (0x0110, "model"), (0x0132, "datetime"), (0x0131, "software")):
            if tag in d0:
                out[key] = text(d0[tag])
        if 0x8769 in d0:
            sub = ifd(struct.unpack(en + "I", d0[0x8769][2])[0])
            if 0x9003 in sub:
                out["taken"] = text(sub[0x9003])
        if 0x8825 in d0:
            g = ifd(struct.unpack(en + "I", d0[0x8825][2])[0])
            if 2 in g and 4 in g:
                la, lo = rationals(g[2]), rationals(g[4])
                lat = la[0] + la[1] / 60 + la[2] / 3600
                lon = lo[0] + lo[1] / 60 + lo[2] / 3600
                if 1 in g and g[1][2][:1] == b"S":
                    lat = -lat
                if 3 in g and g[3][2][:1] == b"W":
                    lon = -lon
                out["gps"] = "%.6f, %.6f" % (lat, lon)
    except Exception:
        pass
    return out


def score(a):
    """위험도 점수(0~100)와 그 이유. 규칙 기반이며 단서의 우선순위를 정하기 위한 것이다."""
    s, why = 0, []
    ind = a.get("indicators", {})
    if ind.get("resident_ids"):
        s += 40; why.append("주민등록번호 형식 %d건" % len(ind["resident_ids"]))
    if ind.get("cards"):
        s += 40; why.append("카드번호 형식 %d건" % len(ind["cards"]))
    kw = ind.get("keywords", [])
    if any(k.lower() in ("비밀번호", "패스워드", "password", "passwd", "private key", "begin rsa private key") for k in kw):
        s += 25; why.append("비밀번호·키 관련 표현")
    if kw:
        s += min(25, 6 * len(kw)); why.append("민감 키워드: " + ", ".join(kw[:8]))
    if ind.get("accounts"):
        s += 10; why.append("계좌번호 형식 %d건" % len(ind["accounts"]))
    n_contact = len(ind.get("emails", [])) + len(ind.get("phones", []))
    if n_contact:
        s += min(15, 3 * n_contact); why.append("연락처 %d건" % n_contact)
    if a.get("ext_mismatch"):
        s += 30; why.append("확장자 위장 의심: 이름은 .%s, 실제 내용은 %s" % (a.get("ext", ""), a["type"]))
    if a.get("high_entropy"):
        s += 20; why.append("엔트로피 %.2f — 암호화되었거나 압축된 데이터로 보임" % a["entropy"])
    if a.get("zip_encrypted") or a.get("pdf_encrypted"):
        s += 20; why.append("암호가 걸린 파일")
    if a["type"] in ("exe", "elf"):
        s += 15; why.append("실행 파일")
    if a.get("exif", {}).get("gps"):
        s += 10; why.append("사진에 GPS 위치 정보 포함")
    if a.get("off_hours"):
        s += 5; why.append("심야(00~05시) 시각 기록")
    s = min(100, s)
    return s, why


def parse_time(t):
    """시각 문자열 → (년, 월, 일, 시, 분, 초). NTFS 시각(끝이 Z, UTC)은 이 PC 의 현지 시각으로 바꾼다."""
    m = re.match(r"(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)", t or "")
    if not m:
        return None
    v = tuple(int(x) for x in m.groups())
    if t.endswith("Z"):
        try:
            return tuple(time.localtime(calendar.timegm(v + (0, 0, 0))))[:6]
        except (OverflowError, OSError, ValueError):
            return v
    return v


def local_time(t):
    v = parse_time(t)
    return "%04d-%02d-%02d %02d:%02d:%02d" % v if v else ""


def analyze_case(case_dir, on_progress=None):
    with open(os.path.join(case_dir, "manifest.json"), encoding="utf-8") as f:
        man = json.load(f)
    keywords = load_keywords()
    results = []
    items = man["items"]
    by_hash = {}
    for n, it in enumerate(items):
        if on_progress:
            on_progress(n * 100 // max(1, len(items)), "분석 " + it["name"])
        a = {"id": it["id"], "type": "", "sha256": "", "md5": "", "entropy": None, "indicators": {}, "risk": 0, "reasons": []}
        ext = it["name"].rsplit(".", 1)[-1].lower() if "." in it["name"] else ""
        a["ext"] = ext
        path = os.path.join(case_dir, it["out"]) if it.get("out") else ""
        if path and os.path.isfile(path):
            h1, h2 = hashlib.sha256(), hashlib.md5()
            head = b""
            sample = b""
            with open(path, "rb") as f:
                while True:
                    b = f.read(4 << 20)
                    if not b:
                        break
                    if not head:
                        head = b[:8192]
                        sample = b
                    h1.update(b); h2.update(b)
            a["sha256"], a["md5"] = h1.hexdigest(), h2.hexdigest()
            a["type"] = detect_type(head, path)
            a["entropy"] = entropy(sample[:2 << 20])
            if ext and a["type"] != "unknown" and it["method"] != "carve" and not same_family(ext, a["type"]):
                a["ext_mismatch"] = True
            base = a["type"] if a["type"] != "unknown" else ext
            fam_compressed = base in COMPRESSED or any(base in s and (s & COMPRESSED or "zip" in s) for s in SAME[:2] + SAME[4:5])
            if a["entropy"] is not None and a["entropy"] > 7.5 and len(sample) >= 2048 and not fam_compressed:
                a["high_entropy"] = True
            text, info = extract_text(path, a["type"], it["size"])
            a.update(info)
            a["indicators"] = find_indicators(text[:8 << 20], keywords)
            a["excerpt"] = re.sub(r"\s+", " ", text[:3000]).strip()[:600]
            if a["type"] == "jpg":
                ex = exif(path)
                if ex:
                    a["exif"] = ex
            if a["sha256"] in by_hash:
                a["duplicate_of"] = by_hash[a["sha256"]]
            else:
                by_hash[a["sha256"]] = it["id"]
        for key in ("modified", "created", "changed"):
            t = parse_time(it.get(key))
            if t and t[3] < 5:
                a["off_hours"] = True
        a["risk"], a["reasons"] = score(a)
        results.append(a)

    # 시간대별 활동: 같은 시간(시 단위)에 기록이 몰린 구간을 찾는다(중앙값 + 3×MAD 초과)
    buckets = {}
    for it in items:
        t = parse_time(it.get("modified") or it.get("created"))
        if t:
            key = "%04d-%02d-%02d %02d시" % t[:4]
            buckets[key] = buckets.get(key, 0) + 1
    bursts = []
    if len(buckets) >= 4:
        vals = list(buckets.values())
        med = statistics.median(vals)
        mad = statistics.median([abs(v - med) for v in vals]) or 1
        bursts = sorted(([k, v] for k, v in buckets.items() if v > med + 3 * mad and v >= 5), key=lambda x: -x[1])[:10]

    status = {}
    for it in items:
        status[it["status"]] = status.get(it["status"], 0) + 1
    summary = {
        "total": len(items),
        "recovered": sum(1 for it in items if it.get("out")),
        "status": status,
        "high": sum(1 for a in results if a["risk"] >= 60),
        "medium": sum(1 for a in results if 30 <= a["risk"] < 60),
        "timeline": sorted(buckets.items()),
        "bursts": bursts,
    }
    out = {"summary": summary, "files": results}
    with open(os.path.join(case_dir, "analysis.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    if on_progress:
        on_progress(100, "분석 완료")
    return out


def load_analysis(case_dir):
    p = os.path.join(case_dir, "analysis.json")
    if not os.path.isfile(p):
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)
