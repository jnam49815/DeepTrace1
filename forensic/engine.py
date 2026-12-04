"""C++ 복구 엔진(recover.exe)을 실행하고 진행 상황을 받아 오는 모듈"""
import hashlib
import json
import os
import subprocess
import sys
import time

if getattr(sys, "frozen", False):
    # 하나의 EXE 로 묶인 경우: 엔진은 EXE 안(임시로 풀린 폴더)에, 설정 파일은 EXE 옆에 있다
    ROOT = os.path.dirname(os.path.abspath(sys.executable))
    BUNDLE = getattr(sys, "_MEIPASS", ROOT)
else:
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    BUNDLE = ROOT


class EngineError(Exception):
    pass


def find_engine():
    names = ["recover.exe", "recover"] if os.name == "nt" else ["recover", "recover.exe"]
    for d in (os.path.join(BUNDLE, "engine"), BUNDLE, os.path.join(ROOT, "engine"), ROOT):
        for n in names:
            p = os.path.join(d, n)
            if os.path.isfile(p):
                return p
    raise EngineError("복구 엔진(engine\\recover.exe)이 없습니다. 먼저 build.bat 을 실행해 주세요.")


def is_admin():
    if os.name != "nt":
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_device(path):
    return path.startswith("\\\\.\\") or path.startswith("/dev/")


def _popen(args):
    flags = 0x08000000 if os.name == "nt" else 0          # CREATE_NO_WINDOW: 검은 콘솔 창이 뜨지 않게
    return subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=flags)


def run(args, on_progress=None):
    """엔진 실행. 표준 오류의 'PROGRESS <퍼센트> <메시지>' 줄을 콜백으로 넘긴다."""
    p = _popen([find_engine()] + list(args))
    err = ""
    for raw in p.stderr:
        line = raw.decode("utf-8", "replace").strip()
        if line.startswith("PROGRESS "):
            parts = line.split(" ", 2)
            if on_progress:
                try:
                    on_progress(int(parts[1]), parts[2] if len(parts) > 2 else "")
                except ValueError:
                    pass
        elif line.startswith("ERROR "):
            err = line[6:]
    out = p.stdout.read()
    p.wait()
    if p.returncode != 0:
        msg = err or "엔진이 오류 코드 %d 로 끝났습니다." % p.returncode
        if "cannot open source" in msg:
            msg = "원본을 열 수 없습니다. 드라이브를 읽으려면 프로그램을 '관리자 권한으로 실행'해야 합니다."
        elif "write failed" in msg:
            msg = "파일을 쓰지 못했습니다. 저장할 디스크 공간이 부족한지 확인해 주세요."
        raise EngineError(msg)
    return out


def list_drives():
    try:
        return json.loads(run(["drives"]).decode("utf-8", "replace"))
    except (EngineError, ValueError):
        return []


def sha256_file(path, on_progress=None):
    h = hashlib.sha256()
    total = os.path.getsize(path)
    done = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(4 << 20)
            if not b:
                break
            h.update(b)
            done += len(b)
            if on_progress and total:
                on_progress(done * 100 // total, "원본 해시 계산")
    return h.hexdigest()


def log(case_dir, text):
    """사건 폴더의 작업 기록(case_log.txt)에 한 줄 남긴다."""
    os.makedirs(case_dir, exist_ok=True)
    with open(os.path.join(case_dir, "case_log.txt"), "a", encoding="utf-8") as f:
        f.write("%s  %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), text))


def make_image(source, image_path, on_progress=None):
    """드라이브를 이미지 파일로 복사하고 SHA-256 을 기록한다."""
    case_dir = os.path.dirname(os.path.abspath(image_path))
    log(case_dir, "이미지 생성 시작: %s → %s" % (source, image_path))
    run(["image", source, image_path], on_progress)
    digest = sha256_file(image_path, on_progress)
    log(case_dir, "이미지 생성 완료: SHA-256 %s" % digest)
    return digest


def scan(source, case_dir, carve=True, carve_all=False, list_only=False, hash_source=True, on_progress=None):
    """삭제 파일 검색·복구. 결과는 case_dir/manifest.json 과 case_dir/files/ 에 생긴다."""
    os.makedirs(case_dir, exist_ok=True)
    digest = ""
    if hash_source and not is_device(source) and os.path.isfile(source):
        digest = sha256_file(source, on_progress)
        log(case_dir, "원본 이미지 SHA-256(작업 전): %s" % digest)
    args = ["recover", source, case_dir]
    if not carve:
        args.append("--no-carve")
    if carve_all:
        args.append("--carve-all")
    if list_only:
        args.append("--list-only")
    log(case_dir, "스캔 시작: %s (카빙=%s, 전체카빙=%s, 목록만=%s)" % (source, carve, carve_all, list_only))
    run(args, on_progress)
    man = load_manifest(case_dir)
    man["source_sha256"] = digest
    if digest:
        after = sha256_file(source, on_progress)
        man["source_unchanged"] = after == digest
        log(case_dir, "원본 이미지 SHA-256(작업 후): %s (%s)" % (after, "변경 없음" if after == digest else "변경됨!"))
    with open(os.path.join(case_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(man, f, ensure_ascii=False, indent=1)
    log(case_dir, "스캔 완료: 항목 %d 개" % len(man["items"]))
    return man


def load_manifest(case_dir):
    with open(os.path.join(case_dir, "manifest.json"), encoding="utf-8") as f:
        return json.load(f)


if __name__ == "__main__":
    print(find_engine(), is_admin(), file=sys.stderr)
