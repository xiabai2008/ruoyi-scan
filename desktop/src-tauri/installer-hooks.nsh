; Ruoyi-Scan NSIS 安装钩子（Tauri 2 installerHooks）
; 背景：引擎 exe（ruoyi-scan-engine.exe，~30MB）是壳首次运行时自解压到
;   %LOCALAPPDATA%\Ruoyi-Scan\engine\ 的运行时产物，NSIS 卸载器只删安装清单内的
;   文件，不认识运行时生成的子目录 → 卸载后残留 30MB 缓存。
; 此钩子在卸载完成后清掉引擎缓存与空目录；%USERPROFILE%\Ruoyi-Scan\（任务库/
;   报告 = 用户扫描历史）刻意保留，不做静默清除。
;
; 另：Tauri NSIS 模板卸载段用 IsShortcutTarget 判断快捷方式是否指向本程序后再删，
;   实测本机（Windows 11，2026-12-21）该判断未命中，卸载后桌面与开始菜单残留指向
;   已删除 exe 的 Ruoyi-Scan.lnk（artifacts/v260_clean_uninstall.json）。这里按产品名
;   兜底删除用户级快捷方式；卸载项/安装目录仍由模板处理，用户数据不受影响。

!macro NSIS_HOOK_POSTUNINSTALL
  DetailPrint "清理运行时引擎缓存..."
  RMDir /r "$LOCALAPPDATA\Ruoyi-Scan\engine"
  RMDir "$LOCALAPPDATA\Ruoyi-Scan"
  DetailPrint "清理快捷方式..."
  Delete "$DESKTOP\Ruoyi-Scan.lnk"
  Delete "$SMPROGRAMS\Ruoyi-Scan.lnk"
  Delete "$SMPROGRAMS\Ruoyi-Scan\Ruoyi-Scan.lnk"
  RMDir "$SMPROGRAMS\Ruoyi-Scan"
!macroend
