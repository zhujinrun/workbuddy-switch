# -*- coding: utf-8 -*-
"""Create a desktop shortcut (.lnk) for gui_copy_link.pyw using pythonw.exe (no console)."""
import os
import sys
import win32com.client

here = os.path.dirname(os.path.abspath(__file__))
desktop = os.path.join(os.path.expanduser('~'), 'Desktop')
pyw = os.path.join(os.path.dirname(sys.executable), 'pythonw.exe')
if not os.path.exists(pyw):
    pyw = sys.executable

lnk_path = os.path.join(desktop, 'Switch先复制再关联（后台自动+完成弹窗）.lnk')
sh = win32com.client.Dispatch('WScript.Shell')
lnk = sh.CreateShortcut(lnk_path)
lnk.TargetPath = pyw
lnk.Arguments = f'"{os.path.join(here, "gui_copy_link.pyw")}"'
lnk.WorkingDirectory = here
sw_exe = os.path.join(os.environ.get('LOCALAPPDATA', ''), 'workbuddy-switch', 'wb-switch-rust.exe')
if os.path.exists(sw_exe):
    lnk.IconLocation = sw_exe + ',0'
lnk.Description = '先复制再关联，后台自动执行，完成弹窗通知，不自动登录'
lnk.Save()
print('已创建桌面快捷方式：', lnk_path)
