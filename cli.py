"""화면 없이 명령줄로 쓰는 방법

    python cli.py scan    <원본 이미지 또는 \\\\.\\E:> <사건폴더> [--no-carve] [--carve-all] [--list-only]
    python cli.py analyze <사건폴더>
    python cli.py ai      <사건폴더> [--with-text] [--model 이름]     (환경 변수 ANTHROPIC_API_KEY 필요)
    python cli.py report  <사건폴더>
    python cli.py image   <드라이브> <이미지 파일>
"""
import sys

from forensic import analysis, engine, llm, report


def progress(pct, msg):
    sys.stderr.write("\r[%3d%%] %-50s" % (pct, msg[:50]))
    sys.stderr.flush()


for _s in (sys.stdout, sys.stderr):          # 콘솔 코드페이지에 없는 글자 때문에 멈추지 않게
    try:
        _s.reconfigure(errors="replace")
    except AttributeError:
        pass


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 1
    cmd = argv[1]
    try:
        if cmd == "scan" and len(argv) >= 4:
            man = engine.scan(argv[2], argv[3], carve="--no-carve" not in argv, carve_all="--carve-all" in argv,
                              list_only="--list-only" in argv, on_progress=progress)
            print("\n항목 %d개 → %s" % (len(man["items"]), argv[3]))
        elif cmd == "analyze":
            res = analysis.analyze_case(argv[2], progress)
            print("\n위험도 높음 %d, 중간 %d → %s" % (res["summary"]["high"], res["summary"]["medium"],
                                               report.build(argv[2], engine.load_manifest(argv[2]), res)))
        elif cmd == "ai":
            model = argv[argv.index("--model") + 1] if "--model" in argv else llm.DEFAULT_MODEL
            man, res = engine.load_manifest(argv[2]), analysis.load_analysis(argv[2])
            if res is None:
                res = analysis.analyze_case(argv[2], progress)
            print(llm.make_report(argv[2], man, res, model=model, include_text="--with-text" in argv))
            report.build(argv[2], man, res)
        elif cmd == "report":
            print(report.build(argv[2], engine.load_manifest(argv[2]), analysis.load_analysis(argv[2])))
        elif cmd == "image" and len(argv) >= 4:
            print("\nSHA-256", engine.make_image(argv[2], argv[3], progress))
        else:
            print(__doc__)
            return 1
    except (engine.EngineError, RuntimeError, OSError) as e:
        print("\n오류:", e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
