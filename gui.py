"""DeepTrace 화면 프로그램 (tkinter — 파이썬에 기본 포함, 추가 설치 불필요)

실행:  python gui.py      (드라이브를 직접 읽으려면 관리자 권한으로 실행)
"""
import os
import queue
import shutil
import subprocess
import sys
import threading
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk

from forensic import analysis, engine, llm, report

ENGINE_MSG = {"partitions": "파티션 확인", "filesystem": "파일 시스템 분석", "ntfs-mft": "NTFS MFT 읽는 중",
              "carve": "카빙(시그니처 검색) — 찾은 파일", "image": "이미지 만드는 중", "done": "완료"}
COLUMNS = [("id", "번호", 55), ("risk", "위험도", 60), ("status", "상태", 85), ("method", "찾은 방식", 110),
           ("name", "이름", 280), ("size", "크기", 85), ("type", "실제 형식", 75), ("time", "수정 시각", 140), ("path", "원래 경로", 300)]


class App:
    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        self.busy = False
        self.manifest = None
        self.analysis = None
        self.drive_map = {}
        self.sort_key = ("risk", True)
        root.title("DeepTrace — 삭제 파일 복구·분석")
        root.geometry("1220x780")
        self.build()
        self.refresh_drives()
        root.after(100, self.poll)

    # ───────────── 화면 구성 ─────────────
    def build(self):
        pad = {"padx": 6, "pady": 3}
        top = ttk.LabelFrame(self.root, text=" 1. 원본과 사건 폴더 ")
        top.pack(fill="x", padx=8, pady=(8, 4))
        self.src = tk.StringVar()
        self.case = tk.StringVar(value=os.path.join(os.path.expanduser("~"), "DeepTrace_사건"))
        ttk.Label(top, text="원본 (이미지 파일 또는 드라이브)").grid(row=0, column=0, sticky="w", **pad)
        self.src_box = ttk.Combobox(top, textvariable=self.src, width=78)
        self.src_box.grid(row=0, column=1, sticky="we", **pad)
        ttk.Button(top, text="이미지 파일 찾기", command=self.pick_image).grid(row=0, column=2, **pad)
        ttk.Button(top, text="드라이브 새로고침", command=self.refresh_drives).grid(row=0, column=3, **pad)
        ttk.Label(top, text="사건 폴더 (결과 저장 위치)").grid(row=1, column=0, sticky="w", **pad)
        ttk.Entry(top, textvariable=self.case).grid(row=1, column=1, sticky="we", **pad)
        ttk.Button(top, text="폴더 선택", command=self.pick_case).grid(row=1, column=2, **pad)
        ttk.Button(top, text="기존 결과 불러오기", command=self.load_case).grid(row=1, column=3, **pad)
        top.columnconfigure(1, weight=1)

        opt = ttk.LabelFrame(self.root, text=" 2. 복구와 분석 ")
        opt.pack(fill="x", padx=8, pady=4)
        self.v_carve = tk.BooleanVar(value=True)
        self.v_all = tk.BooleanVar(value=False)
        self.v_list = tk.BooleanVar(value=False)
        self.v_hash = tk.BooleanVar(value=True)
        self.v_dup = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt, text="시그니처 카빙", variable=self.v_carve).grid(row=0, column=0, **pad)
        ttk.Checkbutton(opt, text="사용 중인 영역까지 카빙(느림, 삭제되지 않은 파일도 나옴)", variable=self.v_all).grid(row=0, column=1, **pad)
        ttk.Checkbutton(opt, text="목록만 보기(파일로 꺼내지 않음)", variable=self.v_list).grid(row=0, column=2, **pad)
        ttk.Checkbutton(opt, text="원본 이미지 해시 기록", variable=self.v_hash).grid(row=0, column=3, **pad)
        btn = ttk.Frame(opt)
        btn.grid(row=1, column=0, columnspan=5, sticky="w")
        self.buttons = []
        for text, cmd in (("드라이브 → 이미지 만들기", self.do_image), ("스캔 · 복구 · 분석", self.do_scan),
                          ("분석만 다시", self.do_analyze), ("보고서 열기", self.open_report), ("복구 폴더 열기", self.open_folder)):
            b = ttk.Button(btn, text=text, command=cmd)
            b.pack(side="left", padx=6, pady=4)
            self.buttons.append(b)
        if os.name == "nt" and not engine.is_admin():
            ttk.Button(btn, text="관리자 권한으로 다시 실행", command=self.elevate).pack(side="left", padx=6)
            ttk.Label(btn, text="※ 지금은 이미지 파일만 읽을 수 있습니다(드라이브는 관리자 권한 필요)", foreground="#a04000").pack(side="left")

        ai = ttk.LabelFrame(self.root, text=" 3. AI 보고서 (선택 — 분석 결과가 인터넷으로 Anthropic API 에 전송됩니다) ")
        ai.pack(fill="x", padx=8, pady=4)
        self.api_key = tk.StringVar(value=os.environ.get("ANTHROPIC_API_KEY", ""))
        self.model = tk.StringVar(value=llm.DEFAULT_MODEL)
        self.v_text = tk.BooleanVar(value=False)
        ttk.Label(ai, text="API 키").pack(side="left", padx=6)
        ttk.Entry(ai, textvariable=self.api_key, show="*", width=44).pack(side="left", padx=4, pady=4)
        ttk.Label(ai, text="모델").pack(side="left", padx=6)
        ttk.Entry(ai, textvariable=self.model, width=22).pack(side="left", padx=4)
        ttk.Checkbutton(ai, text="본문 발췌도 전송", variable=self.v_text).pack(side="left", padx=8)
        b = ttk.Button(ai, text="AI 보고서 만들기", command=self.do_ai)
        b.pack(side="left", padx=6)
        self.buttons.append(b)

        bar = ttk.Frame(self.root)
        bar.pack(fill="x", padx=8, pady=2)
        self.progress = ttk.Progressbar(bar, maximum=100, length=320)
        self.progress.pack(side="left")
        self.status = tk.StringVar(value="준비됨")
        ttk.Label(bar, textvariable=self.status).pack(side="left", padx=10)
        self.filter = tk.StringVar()
        ttk.Checkbutton(bar, text="내용이 같은 중복 숨기기", variable=self.v_dup, command=self.fill).pack(side="right", padx=6)
        e = ttk.Entry(bar, textvariable=self.filter, width=24)
        e.pack(side="right")
        e.bind("<KeyRelease>", lambda _ev: self.fill())
        ttk.Label(bar, text="이름 검색").pack(side="right", padx=4)

        pane = ttk.PanedWindow(self.root, orient="vertical")
        pane.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        tf = ttk.Frame(pane)
        self.tree = ttk.Treeview(tf, columns=[c[0] for c in COLUMNS], show="headings", selectmode="browse")
        for key, title, width in COLUMNS:
            self.tree.heading(key, text=title, command=lambda k=key: self.sort_by(k))
            self.tree.column(key, width=width, anchor="e" if key in ("id", "risk", "size") else "w")
        self.tree.tag_configure("high", background="#f8d2cd")
        self.tree.tag_configure("mid", background="#fcefc9")
        self.tree.tag_configure("lost", foreground="#8a8f98")
        sy = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        sx = ttk.Scrollbar(tf, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        sy.grid(row=0, column=1, sticky="ns")
        sx.grid(row=1, column=0, sticky="we")
        tf.rowconfigure(0, weight=1)
        tf.columnconfigure(0, weight=1)
        self.tree.bind("<<TreeviewSelect>>", lambda _ev: self.show_detail())
        self.tree.bind("<Double-1>", lambda _ev: self.reveal())
        pane.add(tf, weight=3)
        df = ttk.Frame(pane)
        self.detail = tk.Text(df, height=11, wrap="word", font=("Malgun Gothic", 10))
        ds = ttk.Scrollbar(df, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=ds.set)
        self.detail.pack(side="left", fill="both", expand=True)
        ds.pack(side="right", fill="y")
        pane.add(df, weight=1)
        self.say("원본을 고르고 [스캔 · 복구 · 분석]을 누르세요. 목록의 항목을 누르면 자세한 내용이, 두 번 누르면 복구된 파일 위치가 열립니다.\n\n"
                 "주의: 결과를 저장하는 사건 폴더는 반드시 복구하려는 드라이브가 아닌 다른 드라이브에 두세요. 같은 드라이브에 쓰면 지워진 데이터가 덮어쓰여 사라집니다.")

    def say(self, text):
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)

    # ───────────── 입력 ─────────────
    def refresh_drives(self):
        self.drive_map = {}
        try:
            drives = engine.list_drives()
        except Exception:
            drives = []
        kind = {"removable": "이동식", "fixed": "고정", "physical": "디스크 전체"}
        for d in drives:
            name = d["letter"] or d["label"]
            text = "%s  [%s] %s %s  %s" % (name, kind.get(d["kind"], d["kind"]), d["fs"], d["label"] if d["letter"] else "", report.human(d["size"]))
            self.drive_map[text] = d["path"]
        self.src_box["values"] = list(self.drive_map)

    def source(self):
        v = self.src.get().strip()
        return self.drive_map.get(v, v)

    def pick_image(self):
        p = filedialog.askopenfilename(title="디스크 이미지 파일", filetypes=[("디스크 이미지", "*.img *.dd *.raw *.bin *.001 *.iso"), ("모든 파일", "*.*")])
        if p:
            self.src.set(os.path.normpath(p))

    def pick_case(self):
        p = filedialog.askdirectory(title="사건 폴더")
        if p:
            self.case.set(os.path.normpath(p))
            if os.path.isfile(os.path.join(p, "manifest.json")):
                self.load_case()

    def load_case(self):
        case = self.case.get().strip()
        try:
            self.manifest = engine.load_manifest(case)
        except (OSError, ValueError):
            messagebox.showinfo("DeepTrace", "이 폴더에는 저장된 결과(manifest.json)가 없습니다.")
            return
        self.analysis = analysis.load_analysis(case)
        self.fill()
        self.status.set("불러옴: 항목 %d개" % len(self.manifest["items"]))

    def same_drive(self, path):
        """결과 저장 위치가 복구 대상 드라이브와 같은지(윈도우 드라이브 문자 기준)"""
        src = self.source()
        if os.name != "nt" or not src.startswith("\\\\.\\") or len(src) < 6 or src[5] != ":":
            return False
        return os.path.abspath(path)[:2].upper() == src[4:6].upper()

    # ───────────── 작업 실행(별도 스레드) ─────────────
    def start(self, label, fn, done):
        if self.busy:
            return
        self.busy = True
        for b in self.buttons:
            b.state(["disabled"])
        self.status.set(label + " …")
        self.progress["value"] = 0

        def work():
            try:
                self.q.put(("done", done, fn()))
            except Exception as e:
                self.q.put(("error", label, str(e) or type(e).__name__))
        threading.Thread(target=work, daemon=True).start()

    def on_progress(self, pct, msg):
        self.q.put(("progress", pct, msg))

    def poll(self):
        try:
            while True:
                kind, a, b = self.q.get_nowait()
                if kind == "progress":
                    head = b.split(" ")[0]
                    text = ENGINE_MSG.get(head, None)
                    self.progress["value"] = a
                    self.status.set("%s %s  (%d%%)" % (text, b[len(head):], a) if text else "%s  (%d%%)" % (b, a))
                else:
                    self.busy = False
                    for btn in self.buttons:
                        btn.state(["!disabled"])
                    self.progress["value"] = 100 if kind == "done" else 0
                    if kind == "done":
                        a(b)
                    else:
                        self.status.set("실패: " + a)
                        messagebox.showerror("DeepTrace", b)
        except queue.Empty:
            pass
        finally:
            self.root.after(100, self.poll)      # 처리 중 오류가 나도 화면 갱신은 계속되게 한다

    def do_image(self):
        src = self.source()
        if not engine.is_device(src):
            messagebox.showinfo("DeepTrace", "원본 칸에서 드라이브를 고른 뒤 눌러 주세요. 이미지 파일은 이미 이미지이므로 이 단계가 필요 없습니다.")
            return
        out = filedialog.asksaveasfilename(title="이미지 파일 저장 위치", defaultextension=".img", filetypes=[("디스크 이미지", "*.img")])
        if not out:
            return
        if self.same_drive(out):
            messagebox.showerror("DeepTrace", "이미지를 복구 대상 드라이브에 저장할 수 없습니다. 다른 드라이브를 골라 주세요.")
            return

        def done(digest):
            self.src.set(os.path.normpath(out))
            self.status.set("이미지 완성")
            self.say("이미지를 만들었습니다.\n%s\nSHA-256: %s\n\n이제 이 이미지 파일을 원본으로 [스캔 · 복구 · 분석]을 진행하세요. 원래 드라이브는 더 건드리지 않아도 됩니다." % (out, digest))
        self.start("이미지 생성", lambda: engine.make_image(src, out, self.on_progress), done)

    def do_scan(self):
        src, case = self.source(), self.case.get().strip()
        if not src or not case:
            messagebox.showinfo("DeepTrace", "원본과 사건 폴더를 먼저 정해 주세요.")
            return
        if not engine.is_device(src) and not os.path.isfile(src):
            messagebox.showerror("DeepTrace", "원본 파일을 찾을 수 없습니다:\n" + src)
            return
        if self.same_drive(case):
            messagebox.showerror("DeepTrace", "사건 폴더가 복구 대상 드라이브 안에 있습니다.\n복구한 파일이 지워진 데이터를 덮어쓰게 되므로, 다른 드라이브의 폴더를 골라 주세요.")
            return
        old = os.path.join(case, "files")
        if os.path.isdir(old):
            if not messagebox.askyesno("DeepTrace", "이 사건 폴더에 이전 결과가 있습니다.\n이전에 복구한 파일(files 폴더)과 분석 결과를 지우고 새로 시작할까요?"):
                return
            shutil.rmtree(old, ignore_errors=True)
            for name in ("analysis.json", "ai_report.md", "report.html", "files.csv"):
                try:
                    os.remove(os.path.join(case, name))
                except OSError:
                    pass
        carve, carve_all, list_only, hash_source = self.v_carve.get(), self.v_all.get(), self.v_list.get(), self.v_hash.get()

        def work():
            man = engine.scan(src, case, carve, carve_all, list_only, hash_source, self.on_progress)
            res = analysis.analyze_case(case, self.on_progress)
            report.build(case, man, res)
            return man, res

        def done(result):
            self.manifest, self.analysis = result
            self.fill()
            s = self.analysis["summary"]
            self.status.set("완료: 발견 %d개, 복구 %d개, 위험도 높음 %d개" % (s["total"], s["recovered"], s["high"]))
            note = ""
            if self.manifest.get("source_unchanged") is False:
                note = "\n\n경고: 작업 전후 원본 해시가 다릅니다. 다른 프로그램이 원본을 바꾸고 있는지 확인하세요."
            self.say("스캔과 분석이 끝났습니다. 위험도가 높은 항목부터 정렬되어 있습니다.\n결과 폴더: %s%s" % (case, note))
        self.start("스캔·복구·분석", work, done)

    def do_analyze(self):
        case = self.case.get().strip()
        if not os.path.isfile(os.path.join(case, "manifest.json")):
            messagebox.showinfo("DeepTrace", "먼저 스캔을 하거나, 결과가 있는 사건 폴더를 골라 주세요.")
            return

        def work():
            man = engine.load_manifest(case)
            res = analysis.analyze_case(case, self.on_progress)
            report.build(case, man, res)
            return man, res

        def done(result):
            self.manifest, self.analysis = result
            self.fill()
            self.status.set("분석 완료")
        self.start("분석", work, done)

    def do_ai(self):
        case = self.case.get().strip()
        if not self.manifest or not self.analysis:
            messagebox.showinfo("DeepTrace", "먼저 스캔과 분석을 끝내 주세요.")
            return
        key, model, with_text = self.api_key.get().strip(), self.model.get().strip(), self.v_text.get()
        if not key:
            messagebox.showinfo("DeepTrace", "Anthropic API 키를 입력해 주세요. (console.anthropic.com 에서 발급)")
            return
        what = "파일 이름·경로·시각·해시·탐지된 연락처/키워드" + (" 와 문서 본문 발췌" if with_text else "")
        if not messagebox.askyesno("DeepTrace", "위험도 상위 40개 항목의 %s 가 인터넷을 통해 Anthropic API 로 전송됩니다.\n민감한 증거라면 전송해도 되는지 먼저 확인하세요.\n\n계속할까요?" % what):
            return
        man, res = self.manifest, self.analysis

        def work():
            engine.log(case, "AI 보고서 요청: 모델 %s, 본문 발췌 전송=%s" % (model, with_text))
            text = llm.make_report(case, man, res, key, model, with_text)
            report.build(case, man, res)
            return text

        def done(text):
            self.status.set("AI 보고서 완성 (ai_report.md, report.html 에 저장됨)")
            self.say("[AI 보고서 초안 — LLM 이 생성한 글이므로 반드시 사람이 검토해야 합니다]\n\n" + text)
        self.start("AI 보고서", work, done)

    # ───────────── 목록 ─────────────
    def rows(self):
        by_id = {a["id"]: a for a in self.analysis["files"]} if self.analysis else {}
        word = self.filter.get().strip().lower()
        out = []
        for it in self.manifest["items"]:
            a = by_id.get(it["id"], {})
            if self.v_dup.get() and a.get("duplicate_of"):
                continue
            if word and word not in it["name"].lower() and word not in it["path"].lower():
                continue
            out.append((it, a))
        key, rev = self.sort_key
        def val(row):
            it, a = row
            if key == "risk":
                return a.get("risk", 0)
            if key == "type":
                return a.get("type", "")
            if key == "time":
                return it["modified"] or it["created"]
            return it[key]
        out.sort(key=val, reverse=rev)
        return out

    def fill(self):
        self.tree.delete(*self.tree.get_children())
        if not self.manifest:
            return
        for it, a in self.rows():
            risk = a.get("risk", 0)
            tag = "high" if risk >= 60 else ("mid" if risk >= 30 else "")
            tags = [t for t in (tag, "lost" if not it["out"] else "") if t]
            self.tree.insert("", "end", iid=str(it["id"]), tags=tags, values=(
                it["id"], risk if a else "", report.STATUS_KO.get(it["status"], it["status"]),
                report.METHOD_KO.get(it["method"], it["method"]), it["name"], report.human(it["size"]), a.get("type", ""),
                analysis.local_time(it["modified"] or it["created"]), it["path"]))

    def sort_by(self, key):
        self.sort_key = (key, not self.sort_key[1] if self.sort_key[0] == key else key in ("risk", "size"))
        self.fill()

    def selected(self):
        sel = self.tree.selection()
        if not sel or not self.manifest:
            return None, {}
        iid = int(sel[0])
        it = next((x for x in self.manifest["items"] if x["id"] == iid), None)
        a = next((x for x in self.analysis["files"] if x["id"] == iid), {}) if self.analysis else {}
        return it, a

    def show_detail(self):
        it, a = self.selected()
        if not it:
            return
        lines = ["[%d] %s" % (it["id"], it["name"]),
                 "원래 경로: %s    크기: %s (%d 바이트)" % (it["path"], report.human(it["size"]), it["size"]),
                 "상태: %s    찾은 방식: %s    원본 내 위치: %d" % (report.STATUS_KO.get(it["status"], it["status"]),
                                                       report.METHOD_KO.get(it["method"], it["method"]), it["offset"]),
                 "생성 %s   수정 %s   접근 %s" % tuple(analysis.local_time(it[k]) or "-" for k in ("created", "modified", "accessed"))]
        if it["note"]:
            lines.append("엔진 메모: " + it["note"])
        if not it["out"]:
            lines.append("※ 파일 내용은 복구하지 못했습니다(기록만 남아 있음).")
        if a:
            if a.get("sha256"):
                lines.append("SHA-256: %s\nMD5: %s    실제 형식: %s    엔트로피: %s" % (a["sha256"], a["md5"], a["type"], a["entropy"]))
            lines.append("위험도 %d (%s)" % (a["risk"], report.level(a["risk"])))
            lines += ["  • " + r for r in a["reasons"]]
            for k, v in a.get("indicators", {}).items():
                lines.append("%s: %s" % (report.IND_KO.get(k, k), ", ".join(v)))
            if a.get("exif"):
                lines.append("EXIF: " + ", ".join("%s=%s" % kv for kv in a["exif"].items()))
            if a.get("duplicate_of"):
                lines.append("내용이 %d번 항목과 같습니다." % a["duplicate_of"])
            if a.get("excerpt"):
                lines.append("\n본문 일부: " + a["excerpt"])
        self.say("\n".join(lines))

    def reveal(self):
        """복구된 파일을 탐색기에서 선택해 보여 준다(파일을 바로 실행하지는 않는다)."""
        it, _a = self.selected()
        if not it or not it["out"]:
            return
        path = os.path.normpath(os.path.join(self.case.get().strip(), it["out"]))
        if os.name == "nt":
            subprocess.Popen(["explorer", "/select,", path], stdin=subprocess.DEVNULL)
        else:
            webbrowser.open("file://" + os.path.dirname(path))

    def open_report(self):
        p = os.path.join(self.case.get().strip(), "report.html")
        if not os.path.isfile(p):
            messagebox.showinfo("DeepTrace", "아직 보고서가 없습니다. 스캔과 분석을 먼저 해 주세요.")
            return
        if os.name == "nt":
            os.startfile(p)
        else:
            webbrowser.open("file://" + p)

    def open_folder(self):
        p = os.path.join(self.case.get().strip(), "files")
        if not os.path.isdir(p):
            messagebox.showinfo("DeepTrace", "아직 복구된 파일이 없습니다.")
            return
        if os.name == "nt":
            os.startfile(p)
        else:
            webbrowser.open("file://" + p)

    def elevate(self):
        import ctypes
        if getattr(sys, "frozen", False):           # EXE 로 실행 중이면 EXE 자신을 다시 띄운다
            args, cwd = None, os.path.dirname(os.path.abspath(sys.executable))
        else:
            script = os.path.abspath(__file__)
            args, cwd = '"%s"' % script, os.path.dirname(script)
        r = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, args, cwd, 1)
        if r > 32:
            self.root.destroy()


def main():
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)      # 고해상도 화면에서 글자가 흐려지지 않게
        except Exception:
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
