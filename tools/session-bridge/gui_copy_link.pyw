# -*- coding: utf-8 -*-
"""Switch native engine background copy-then-link GUI launcher.

- One click confirm -> closes WorkBuddy (graceful first) so session data is flushed,
  backs up auth file locally, then runs Switch's native copy + link + sync engine in
  the background with NO console window.
- Never touches login tokens, never writes auth state, never refreshes tokens,
  never opens WorkBuddy automatically.
- Pops up a completion window when everything is finished, leaving manual login
  to the user.
"""
import ctypes
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import winsound
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox

HOME = os.path.expanduser('~')
WBS_DIR = os.path.join(HOME, '.wb-switch')
ACCOUNTS_FILE = os.path.join(WBS_DIR, 'accounts.json')
BACKUP_DIR = os.path.join(WBS_DIR, 'backups')
REPORT_DIR = os.path.join(WBS_DIR, 'bridge-reports')
BRIDGE_DIR = os.path.dirname(os.path.abspath(__file__))
RUN_JOB = os.path.join(BRIDGE_DIR, 'run_job.mjs')


def find_node_exe():
    if os.environ.get('WB_NODE_EXE') and os.path.exists(os.environ['WB_NODE_EXE']):
        return os.environ['WB_NODE_EXE']
    import shutil, glob
    w = shutil.which('node')
    if w:
        return w
    bundled = sorted(glob.glob(os.path.join(HOME, '.workbuddy', 'binaries', 'node', 'versions', '*', 'node.exe')), reverse=True)
    if bundled:
        return bundled[0]
    return 'node'


NODE_EXE = find_node_exe()
CREATE_NO_WINDOW = 0x08000000

AUTH_FILES = [
    os.path.join(HOME, '.workbuddy', 'auth', 'workbuddy-desktop.info'),
    os.path.join(HOME, 'AppData', 'Local', 'CodeBuddyExtension', 'Data', 'Public', 'auth', 'workbuddy-desktop.info'),
]


def ts_tag():
    return datetime.now().strftime('%Y%m%d-%H%M%S')


def load_accounts():
    with open(ACCOUNTS_FILE, encoding='utf-8') as f:
        return json.load(f)


def disp(a):
    return a.get('nickname') or a.get('email') or (a.get('uid') or '')[:8] or a['id']


def read_current_uid():
    existing = [p for p in AUTH_FILES if os.path.exists(p)]
    if not existing:
        return None
    existing.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    try:
        with open(existing[0], encoding='utf-8') as f:
            d = json.load(f)
        acc = d.get('account') or {}
        return acc.get('uid') or acc.get('id')
    except Exception:
        return None


def workbuddy_pids():
    """Return set of PIDs belonging to WorkBuddy.exe / WorkBuddy-app.exe."""
    import ctypes.wintypes as wt
    pids = set()
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    try:
        out = subprocess.check_output(['tasklist', '/FO', 'CSV', '/NH'], creationflags=CREATE_NO_WINDOW).decode('gbk', errors='ignore')
        import csv, io
        for row in csv.reader(io.StringIO(out)):
            if len(row) >= 2 and row[0].lower() in ('workbuddy.exe', 'workbuddy-app.exe'):
                try:
                    pids.add(int(row[1]))
                except Exception:
                    pass
    except Exception:
        pass
    return pids


def close_workbuddy_gracefully():
    pids = workbuddy_pids()
    if not pids:
        return True
    # 1) Send WM_CLOSE to all visible top-level windows owned by those PIDs
    user32 = ctypes.windll.user32
    WM_CLOSE = 0x0010
    hwnds = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def enum_proc(hwnd, lparam):
        pid = ctypes.c_ulong(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value in pids and user32.IsWindowVisible(hwnd):
            hwnds.append(hwnd)
        return True

    user32.EnumWindows(enum_proc, 0)
    for h in hwnds:
        user32.PostMessageW(h, WM_CLOSE, 0, 0)

    deadline = time.time() + 12
    while time.time() < deadline:
        if not workbuddy_pids():
            return True
        time.sleep(0.5)

    # 2) Gentle tree terminate for lingering tray helpers, then force if needed
    for img in ('WorkBuddy.exe', 'WorkBuddy-app.exe'):
        subprocess.run(['taskkill', '/IM', img, '/T'], creationflags=CREATE_NO_WINDOW, capture_output=True)
    time.sleep(4)
    for img in ('WorkBuddy.exe', 'WorkBuddy-app.exe'):
        subprocess.run(['taskkill', '/IM', img, '/T', '/F'], creationflags=CREATE_NO_WINDOW, capture_output=True)
    time.sleep(1)
    return not workbuddy_pids()


def backup_auth_files():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    saved = []
    for p in AUTH_FILES:
        if os.path.exists(p):
            dst = os.path.join(BACKUP_DIR, 'workbuddy-desktop.pre-bgcopy.' + ts_tag() + '.info')
            shutil.copy2(p, dst)
            saved.append(dst)
            break
    return saved[0] if saved else None


def format_summary(report_obj, target_names, src_name):
    lines = []
    lines.append(f'来源账号：{src_name}')
    lines.append('')
    rep = report_obj.get('report') or {}
    results = rep.get('results') or []
    name_by_id = {tid: tname for tid, tname in target_names.items()}
    for r in results:
        tid = r.get('targetAccountId')
        tname = name_by_id.get(tid, str(tid)[:8])
        lines.append(f'【目标：{tname}】')
        if not r.get('ok'):
            lines.append(f'  失败：{r.get("error") or r.get("fatalError") or "未知错误"}')
            continue
        c = r.get('copy') or {}
        if c.get('fatalError'):
            lines.append(f'  复制报错：{c["fatalError"]}')
        else:
            copied = len(c.get('copied') or [])
            already = len(c.get('alreadyLinked') or [])
            errs = len(c.get('errors') or [])
            lines.append(f'  1. 新复制并建立关联：{copied} 个会话')
            lines.append(f'  2. 已有副本跳过（不重复建）：{already} 个会话')
            if errs:
                lines.append(f'  3. 未复制条目：{errs} 个（多为内容缺失或不支持复制的工作区）')
        s = r.get('sync') or {}
        if 'synced' in s or 'skipped' in s:
            sn = len(s.get('synced') or [])
            sk = len(s.get('skipped') or [])
            se = len(s.get('errors') or [])
            lines.append(f'  4. 已关联会话增量同步：同步 {sn} 个 / 跳过 {sk} 个 / 失败 {se} 个')
        lines.append('')
    return '\n'.join(lines)


class App:
    def __init__(self, root):
        self.root = root
        root.title('Switch 先复制再关联 · 后台自动执行')
        root.geometry('580x560')
        root.minsize(520, 480)
        try:
            root.tk.call('tk', 'scaling', 1.15)
        except Exception:
            pass

        self.accounts = load_accounts()
        cur_uid = read_current_uid()
        self.source_var = tk.StringVar()
        src_default = None
        for a in self.accounts:
            if cur_uid and a.get('uid') == cur_uid:
                src_default = a
                break
        if src_default is None and self.accounts:
            src_default = self.accounts[0]

        self.names_map = {disp(a): a for a in self.accounts}
        self.source_box = ttk.Combobox(
            root, textvariable=self.source_var, state='readonly',
            values=[disp(a) for a in self.accounts], width=36
        )
        if src_default:
            self.source_var.set(disp(src_default))
        self.source_box.bind('<<ComboboxSelected>>', lambda e: self.refresh_target_list())

        self.vars = {}
        self.auto_close_var = tk.BooleanVar(value=True)

        pad = {'padx': 16}
        tk.Label(root, text='先复制会话，再建立关联', font=('Microsoft YaHei UI', 15, 'bold')).pack(anchor='w', pady=(14, 4), **pad)
        tk.Label(
            root,
            text='点一次确认后全程后台自动跑，完成后弹窗通知你。\n不碰登录态、不刷新 Token、不自动打开 WorkBuddy，最后由你手动切换登录。',
            justify='left', fg='#444444', wraplength=540
        ).pack(anchor='w', pady=(0, 10), **pad)

        frm_src = ttk.LabelFrame(root, text='来源账号（退出前正在登录的号，会话从它复制出来）')
        frm_src.pack(fill='x', padx=14, pady=4)
        self.source_box.pack(in_=frm_src, anchor='w', padx=10, pady=8)

        frm_tgt = ttk.LabelFrame(root, text='目标账号（勾选一个或多个，要复制并关联到哪些号）')
        frm_tgt.pack(fill='both', expand=True, padx=14, pady=8)

        bar = ttk.Frame(frm_tgt)
        bar.pack(fill='x', padx=8, pady=(6, 0))
        ttk.Button(bar, text='全选目标', command=self.select_all).pack(side='left')
        ttk.Button(bar, text='清空选择', command=self.select_none).pack(side='left', padx=6)

        self.canvas = tk.Canvas(frm_tgt, highlightthickness=0, height=190)
        sb = ttk.Scrollbar(frm_tgt, orient='vertical', command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self.inner.bind('<Configure>', lambda e: self.canvas.configure(scrollregion=self.canvas.bbox('all')))
        self.canvas.create_window((0, 0), window=self.inner, anchor='nw')
        self.canvas.configure(yscrollcommand=sb.set)
        self.canvas.pack(side='left', fill='both', expand=True, padx=(8, 0), pady=6)
        sb.pack(side='right', fill='y', padx=(0, 6), pady=6)

        ttk.Checkbutton(
            root,
            text='执行前自动关闭正在运行的 WorkBuddy（推荐：防止会话没落盘或数据库锁定；不会自动重开）',
            variable=self.auto_close_var
        ).pack(anchor='w', padx=16, pady=(4, 4))

        self.btn = ttk.Button(root, text='确认并后台自动执行（完成后弹窗通知）', command=self.on_confirm)
        self.btn.pack(fill='x', padx=16, pady=(8, 14), ipady=6)

        self.refresh_target_list(preselect_source_only=True)

    def refresh_target_list(self, preselect_source_only=False):
        for w in self.inner.winfo_children():
            w.destroy()
        src_id = self.current_source()['id']
        new_vars = {}
        for a in self.accounts:
            if a['id'] == src_id:
                continue
            tag = '加密快照' if a.get('workbuddy_auth') else '明文凭据'
            v = tk.BooleanVar(value=False)
            old = self.vars.get(a['id'])
            if isinstance(old, tk.BooleanVar):
                v.set(old.get())
            ttk.Checkbutton(self.inner, text=f'{disp(a)}   （{tag}）', variable=v).pack(anchor='w', pady=2, padx=4)
            new_vars[a['id']] = v
        self.vars = new_vars

    def select_all(self):
        for v in self.vars.values():
            v.set(True)

    def select_none(self):
        for v in self.vars.values():
            v.set(False)

    def current_source(self):
        return self.names_map.get(self.source_var.get()) or self.accounts[0]

    def on_confirm(self):
        src = self.current_source()
        targets = [a for a in self.accounts if self.vars.get(a['id']) and self.vars[a['id']].get()]
        if not targets:
            messagebox.showwarning('未选择目标账号', '请至少勾选一个目标账号。')
            return
        # Ensure we never write into the account that is currently logged in while WorkBuddy is running
        if not self.auto_close_var.get() and workbuddy_pids():
            cur_uid = read_current_uid()
            for t in targets:
                if cur_uid and t.get('uid') == cur_uid:
                    messagebox.showwarning(
                        '目标正是当前运行中的登录账号',
                        f'「{disp(t)}」正在 WorkBuddy 中登录运行，直接写会话会被数据库锁拦截。\n请勾选“自动关闭 WorkBuddy”或手动退出后再确认。'
                    )
                    return
        self.btn.configure(state='disabled')
        self.root.withdraw()  # run in background, no console window, no lingering UI
        threading.Thread(target=self.run_worker, args=(src, targets), daemon=True).start()

    def run_worker(self, src, targets):
        status = {'ok': False, 'summary': '', 'err': ''}
        try:
            # Step 0: keep Switch session-only mode ON so it never races for token refresh
            with open(os.path.join(WBS_DIR, 'session_only.json'), 'w', encoding='utf-8') as f:
                json.dump({'enabled': True}, f)
            # Close normal Switch GUI if open (single-instance lock); our bridge exe runs hidden.
            for img in ('wb-switch-rust.exe', 'wb-switch-bridge.exe'):
                subprocess.run(['taskkill', '/IM', img, '/T', '/F'], creationflags=CREATE_NO_WINDOW, capture_output=True)
            time.sleep(0.5)

            # Step 1: pre-copy step -> ensure WorkBuddy closed so latest messages are flushed
            if self.auto_close_var.get():
                ok_closed = close_workbuddy_gracefully()
            else:
                ok_closed = not workbuddy_pids()
            if not ok_closed:
                raise RuntimeError('WorkBuddy 仍未能完全退出，为防数据损坏已取消本次复制（未修改任何数据）。')

            # Step 2: local auth file backup only (never written back)
            backup_auth_files()

            os.makedirs(REPORT_DIR, exist_ok=True)
            tag = ts_tag()
            job_file = os.path.join(REPORT_DIR, f'job-{tag}.json')
            res_file = os.path.join(REPORT_DIR, f'result-{tag}.json')
            with open(job_file, 'w', encoding='utf-8') as f:
                json.dump({
                    'sourceAccountId': src['id'],
                    'targetAccountIds': [t['id'] for t in targets],
                    'dryRun': False,
                }, f, ensure_ascii=False)

            # Step 3: run Switch native engine (copy first, then link/sync), hidden window
            p = subprocess.run(
                [NODE_EXE, RUN_JOB, job_file, res_file],
                cwd=BRIDGE_DIR,
                creationflags=CREATE_NO_WINDOW,
                capture_output=True,
                text=True,
                timeout=1800,
            )
            if not os.path.exists(res_file):
                raise RuntimeError(f'桥接程序异常退出（code={p.returncode}）：{(p.stderr or p.stdout or "")[-400:]}')
            with open(res_file, encoding='utf-8') as f:
                result_obj = json.load(f)
            if not result_obj.get('ok') and not (result_obj.get('report') or {}).get('results'):
                raise RuntimeError(result_obj.get('error') or '桥接任务失败')

            name_map = {t['id']: disp(t) for t in targets}
            summary = format_summary(result_obj, name_map, disp(src))
            summary += '\n' + '=' * 30 + '\n账号会话数据已就绪。\n本次未改动登录文件、未自动登录，现在可以由你手动切换/登录账号了。\n'
            full_text = summary + f'\n报告文件：{res_file}\n'
            with open(os.path.join(REPORT_DIR, '上次复制关联结果.txt'), 'w', encoding='utf-8') as f:
                f.write(full_text)
            with open(os.path.join(HOME, 'Desktop', '上次复制关联结果.txt'), 'w', encoding='utf-8') as f:
                f.write(full_text)
            status = {'ok': True, 'summary': summary, 'res_file': res_file}
        except Exception as e:
            status = {'ok': False, 'err': str(e)}
        self.root.after(0, lambda: self.show_done(status))

    def show_done(self, status):
        try:
            winsound.MessageBeep(0x40)
        except Exception:
            pass
        self.root.deiconify()
        self.root.lift()
        self.root.attributes('-topmost', True)
        self.root.after(1500, lambda: self.root.attributes('-topmost', False))
        if status['ok']:
            lines = status['summary'].splitlines()
            head = '\n'.join(lines[:26])
            more = '\n（更多明细见桌面旁的 上次复制关联结果.txt）' if len(lines) > 26 else ''
            messagebox.showinfo(
                '先复制、再关联 已全部完成',
                head + more + '\n\n现在可以由你手动切换 / 登录账号了。\n点击“确定”关闭本窗口。'
            )
        else:
            messagebox.showerror('后台复制关联任务未完成', '执行中遇到错误：\n' + status['err'][:600])
        self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == '__main__':
    main()
