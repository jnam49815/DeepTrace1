"""복구 엔진 검증: 테스트 이미지를 만들고, 복구 결과를 원본 SHA-256 과 비교한다.

    python run_tests.py <recover 실행 파일 경로>
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


for _s in (sys.stdout, sys.stderr):          # 콘솔 코드페이지에 없는 글자 때문에 멈추지 않게
    try:
        _s.reconfigure(errors="replace")
    except AttributeError:
        pass


def main():
    exe = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "engine", "recover.exe"))
    work = tempfile.mkdtemp(prefix="deeptrace_test_")
    img_dir = os.path.join(work, "images")
    subprocess.check_call([sys.executable, os.path.join(HERE, "make_test_images.py"), img_dir])
    expected = json.load(open(os.path.join(img_dir, "expected.json"), encoding="utf-8"))
    fails = 0
    total = 0
    for img, wants in expected.items():
        out = os.path.join(work, "out_" + img)
        before = hashlib.sha256(open(os.path.join(img_dir, img), "rb").read()).hexdigest()
        r = subprocess.run([exe, "recover", os.path.join(img_dir, img), out], capture_output=True)
        if r.returncode != 0:
            print("FAIL", img, "engine exit", r.returncode, r.stderr[-300:])
            fails += 1
            continue
        after = hashlib.sha256(open(os.path.join(img_dir, img), "rb").read()).hexdigest()
        man = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
        print("== %s  partitions: %s  items: %d" % (img, [p["fs"] or "?" for p in man["partitions"]], len(man["items"])))
        total += 1
        if before != after:
            print("  FAIL source image was modified"); fails += 1
        hashes = {}
        for it in man["items"]:
            if it["out"]:
                data = open(os.path.join(out, it["out"]), "rb").read()
                hashes.setdefault(hashlib.sha256(data).hexdigest(), []).append(it)
        for w in wants:
            total += 1
            if w.get("absent"):
                bad = [i for i in hashes.get(w["sha256"], []) if i["method"] == "carve" and i["part"] == 0 and "min_offset" not in w]
                # 살아 있는 파일은 카빙 결과에 나오면 안 된다(해당 파티션 안에서)
                live_hits = [i for i in bad if i["offset"] < 41 * (1 << 20)]
                ok = not live_hits
                label = "live file not carved"
            elif "sha256" in w:
                hits = [i for i in hashes.get(w["sha256"], []) if i["method"] == w["method"]]
                if "min_offset" in w:
                    hits = [i for i in hits if i["offset"] >= w["min_offset"]]
                if w["method"] != "carve":
                    hits = [i for i in hits if i["name"] == w["name"] and i["status"] == w["status"]]
                ok = bool(hits)
                label = "recovered byte-identical"
            else:
                hits = [i for i in man["items"] if i["method"] == w["method"] and i["name"] == w["name"]]
                ok = bool(hits) and hits[0]["status"] == w["status"] and not hits[0]["out"]
                label = "flagged " + w["status"]
            print("  %s  [%s] %s — %s" % ("ok  " if ok else "FAIL", w["method"], w["name"], label))
            fails += 0 if ok else 1
    print("\n%d checks, %d failed" % (total, fails))
    if not fails:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print("work dir kept:", work)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
