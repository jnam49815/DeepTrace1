"""LLM(Claude API)으로 분석 결과를 종합해 수사 보고서 초안을 만드는 모듈

외부 패키지 없이 표준 라이브러리(urllib)만 쓴다.
API 키는 환경 변수 ANTHROPIC_API_KEY 또는 화면 입력으로 받으며 디스크에 저장하지 않는다.

주의: 이 기능을 쓰면 파일 이름, 메타데이터, (선택 시) 본문 발췌가 인터넷을 통해 Anthropic 서버로 전송된다.
"""
import json
import os
import urllib.error
import urllib.request

API_URL = "https://api.anthropic.com/v1/messages"
DEFAULT_MODEL = "claude-sonnet-5-5"

SYSTEM = (
    "당신은 디지털 포렌식 분석을 돕는 보조자입니다. 삭제 파일 복구 도구가 만든 분석 결과(JSON)를 받아 "
    "한국어로 조사 보고서 초안을 작성합니다. 규칙: (1) 제공된 데이터에 있는 사실만 쓰고, 추정은 반드시 "
    "'추정'이라고 표시합니다. (2) 근거가 되는 항목의 id 를 [#id] 형태로 붙입니다. (3) 도구의 위험도 점수는 "
    "규칙 기반 단서일 뿐이므로 결론처럼 쓰지 않습니다. (4) 사람에 대한 유죄 판단이나 단정은 하지 않습니다. "
    "구성: 1. 개요 2. 주요 발견 3. 시간 흐름 4. 추가로 확인할 사항 5. 한계."
)


def build_payload(manifest, analysis, include_text=False, top=40):
    by_id = {a["id"]: a for a in analysis["files"]}
    rows = []
    for it in manifest["items"]:
        a = by_id.get(it["id"], {})
        row = {
            "id": it["id"], "name": it["name"], "path": it["path"], "size": it["size"], "method": it["method"],
            "status": it["status"], "created": it["created"], "modified": it["modified"],
            "type": a.get("type", ""), "risk": a.get("risk", 0), "reasons": a.get("reasons", []),
            "indicators": a.get("indicators", {}), "sha256": a.get("sha256", ""),
        }
        if a.get("exif"):
            row["exif"] = a["exif"]
        if include_text and a.get("excerpt"):
            row["excerpt"] = a["excerpt"][:400]
        rows.append(row)
    rows.sort(key=lambda r: -r["risk"])
    return {
        "source": manifest.get("source", ""),
        "source_sha256": manifest.get("source_sha256", ""),
        "partitions": manifest.get("partitions", []),
        "summary": analysis["summary"],
        "items_shown": min(top, len(rows)),
        "items_total": len(rows),
        "items": rows[:top],
    }


def ask(api_key, payload, model=DEFAULT_MODEL, timeout=180):
    body = json.dumps({
        "model": model,
        "max_tokens": 4000,
        "system": SYSTEM,
        "messages": [{"role": "user", "content": "다음은 분석 결과입니다. 보고서 초안을 작성해 주세요.\n\n"
                      + json.dumps(payload, ensure_ascii=False)}],
    }).encode("utf-8")
    req = urllib.request.Request(API_URL, data=body, method="POST", headers={
        "content-type": "application/json",
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")
        try:
            detail = json.loads(detail)["error"]["message"]
        except Exception:
            pass
        hint = {401: " (API 키를 확인해 주세요)", 404: " (모델 이름을 확인해 주세요)", 429: " (요청 한도 초과, 잠시 후 다시)"}.get(e.code, "")
        raise RuntimeError("API 오류 %d: %s%s" % (e.code, detail[:300], hint))
    except urllib.error.URLError as e:
        raise RuntimeError("API 서버에 연결하지 못했습니다: %s" % e.reason)
    return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")


def make_report(case_dir, manifest, analysis, api_key=None, model=DEFAULT_MODEL, include_text=False):
    api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        raise RuntimeError("API 키가 없습니다. 화면에 입력하거나 환경 변수 ANTHROPIC_API_KEY 를 설정해 주세요.")
    text = ask(api_key, build_payload(manifest, analysis, include_text), model or DEFAULT_MODEL)
    with open(os.path.join(case_dir, "ai_report.md"), "w", encoding="utf-8") as f:
        f.write(text)
    return text
