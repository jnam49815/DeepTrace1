"""분석 결과를 한 장짜리 HTML 보고서와 CSV 로 내보내는 모듈"""
import csv
import html
import os
import time

from .analysis import local_time

STATUS_KO = {"good": "복구 양호", "partial": "일부 손상", "overwritten": "덮어쓰여짐", "unsupported": "미지원",
             "empty": "빈 파일", "carved": "카빙"}
METHOD_KO = {"fat": "FAT 삭제 기록", "exfat": "exFAT 삭제 기록", "ntfs": "NTFS MFT", "carve": "시그니처 카빙"}
IND_KO = {"emails": "이메일", "phones": "전화번호", "urls": "URL", "ips": "IP", "resident_ids": "주민등록번호",
          "cards": "카드번호", "accounts": "계좌번호 형식", "keywords": "키워드"}


def human(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


def level(risk):
    return "높음" if risk >= 60 else ("중간" if risk >= 30 else "낮음")


def write_csv(case_dir, manifest, analysis):
    by_id = {a["id"]: a for a in analysis["files"]} if analysis else {}
    path = os.path.join(case_dir, "files.csv")
    with open(path, "w", newline="", encoding="utf-8-sig") as f:          # 엑셀에서 한글이 깨지지 않게 BOM 포함
        w = csv.writer(f)
        w.writerow(["id", "위험도", "상태", "방식", "이름", "원래 경로", "크기", "실제 형식", "생성", "수정", "SHA-256", "판단 근거", "복구 파일"])
        for it in manifest["items"]:
            a = by_id.get(it["id"], {})
            w.writerow([it["id"], a.get("risk", ""), STATUS_KO.get(it["status"], it["status"]), METHOD_KO.get(it["method"], it["method"]),
                        it["name"], it["path"], it["size"], a.get("type", ""), local_time(it["created"]), local_time(it["modified"]),
                        a.get("sha256", ""), "; ".join(a.get("reasons", [])), it["out"]])
    return path


def write_html(case_dir, manifest, analysis, ai_text=""):
    e = html.escape
    by_id = {a["id"]: a for a in analysis["files"]} if analysis else {}
    items = sorted(manifest["items"], key=lambda it: -by_id.get(it["id"], {}).get("risk", 0))
    s = analysis["summary"] if analysis else {"total": len(items), "recovered": 0, "high": 0, "medium": 0, "status": {}, "bursts": [], "timeline": []}
    rows = []
    for it in items:
        a = by_id.get(it["id"], {})
        risk = a.get("risk", 0)
        ind = a.get("indicators", {})
        ind_html = "".join("<div><b>%s</b> %s</div>" % (IND_KO.get(k, k), e(", ".join(v[:6]))) for k, v in ind.items())
        if a.get("exif"):
            ind_html += "<div><b>EXIF</b> %s</div>" % e(", ".join("%s=%s" % kv for kv in a["exif"].items()))
        link = '<a href="%s">%s</a>' % (e(it["out"]), e(it["name"])) if it["out"] else e(it["name"])
        rows.append(
            "<tr class='r%s'><td>%d</td><td class='risk'>%d<br><small>%s</small></td><td>%s</td><td>%s</td>"
            "<td>%s<br><small>%s</small></td><td class='n'>%s</td><td>%s</td><td>%s</td><td>%s%s</td><td><code>%s</code></td></tr>"
            % ("h" if risk >= 60 else ("m" if risk >= 30 else "l"), it["id"], risk, level(risk),
               STATUS_KO.get(it["status"], it["status"]), METHOD_KO.get(it["method"], it["method"]), link, e(it["path"]),
               human(it["size"]), e(a.get("type", "")), e(local_time(it["modified"] or it["created"])),
               "".join("<div>• %s</div>" % e(r) for r in a.get("reasons", [])), ind_html, a.get("sha256", "")[:16]))
    parts = "".join("<tr><td>%d</td><td>%s</td><td>%s</td><td class='n'>%s</td><td class='n'>%d</td></tr>"
                    % (p["index"], e(p["fs"] or "알 수 없음"), e(p["scheme"]), human(p["size"]), p["start"])
                    for p in manifest.get("partitions", []))
    bursts = "".join("<li>%s — 기록 %d건</li>" % (e(k), v) for k, v in s.get("bursts", [])) or "<li>기록이 몰린 시간대가 발견되지 않았습니다.</li>"
    unchanged = manifest.get("source_unchanged")
    integrity = "" if unchanged is None else ("<p class='%s'>원본 무결성: 작업 전후 SHA-256 %s</p>" % (("ok", "일치(원본 변경 없음)") if unchanged else ("bad", "불일치 — 원본이 바뀌었습니다")))
    doc = """<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>DeepTrace 분석 보고서</title><style>
body{font-family:'Malgun Gothic','맑은 고딕',sans-serif;margin:28px;color:#1c2430;background:#f6f7f9;line-height:1.5}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:26px 0 8px;border-left:4px solid #2b5c8a;padding-left:8px}
.cards{display:flex;gap:10px;flex-wrap:wrap}.card{background:#fff;border:1px solid #d8dde4;border-radius:6px;padding:10px 16px;min-width:110px}
.card b{display:block;font-size:22px}table{border-collapse:collapse;width:100%%;background:#fff;font-size:13px}
th,td{border:1px solid #d8dde4;padding:5px 7px;vertical-align:top;text-align:left}th{background:#e9edf2}
td.n{text-align:right;white-space:nowrap}td.risk{text-align:center;font-weight:bold}tr.rh td.risk{background:#f6c9c4}tr.rm td.risk{background:#fbe6b5}
small{color:#5a6675}code{font-size:11px}.ok{color:#17703a}.bad{color:#b3261e;font-weight:bold}
.ai{background:#fff;border:1px solid #d8dde4;border-radius:6px;padding:14px;white-space:pre-wrap}.note{color:#5a6675;font-size:12px}
</style></head><body>
<h1>DeepTrace 분석 보고서</h1>
<div class="note">생성 시각 %s · 원본 %s · 크기 %s%s</div>%s
<h2>요약</h2><div class="cards">
<div class="card">발견 항목<b>%d</b></div><div class="card">복구된 파일<b>%d</b></div>
<div class="card">위험도 높음<b>%d</b></div><div class="card">위험도 중간<b>%d</b></div><div class="card">읽기 실패<b>%s</b></div></div>
<h2>파티션</h2><table><tr><th>번호</th><th>파일 시스템</th><th>방식</th><th>크기</th><th>시작 위치(바이트)</th></tr>%s</table>
<h2>기록이 몰린 시간대</h2><ul>%s</ul>
%s
<h2>파일 목록 (위험도 순)</h2>
<table><tr><th>id</th><th>위험도</th><th>상태</th><th>방식</th><th>이름 / 원래 경로</th><th>크기</th><th>형식</th><th>수정 시각</th><th>판단 근거 · 발견 정보</th><th>SHA-256</th></tr>
%s</table>
<p class="note">위험도와 판단 근거는 규칙·통계 기반의 자동 판정으로, 조사의 우선순위를 정하기 위한 단서입니다. 전체 해시는 files.csv 와 analysis.json 에 있습니다.
'카빙' 항목은 파일 이름과 시각 정보가 없으며, 조각난 파일은 내용이 온전하지 않을 수 있습니다.</p>
</body></html>""" % (
        time.strftime("%Y-%m-%d %H:%M:%S"), e(manifest.get("source", "")), human(manifest.get("source_size", 0)),
        (" · SHA-256 <code>%s</code>" % manifest["source_sha256"]) if manifest.get("source_sha256") else "", integrity,
        s["total"], s["recovered"], s["high"], s["medium"], human(manifest.get("bad_bytes", 0)), parts, bursts,
        ("<h2>AI 보고서 초안 (LLM 생성 — 사람이 검토해야 합니다)</h2><div class='ai'>%s</div>" % e(ai_text)) if ai_text else "",
        "\n".join(rows))
    path = os.path.join(case_dir, "report.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return path


def build(case_dir, manifest, analysis):
    ai = ""
    p = os.path.join(case_dir, "ai_report.md")
    if os.path.isfile(p):
        with open(p, encoding="utf-8") as f:
            ai = f.read()
    if analysis:
        write_csv(case_dir, manifest, analysis)
    return write_html(case_dir, manifest, analysis, ai)
