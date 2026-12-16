"""冻结版 exe 的 OCR 打包契约（v2.5 桌面手测发现的真实缺陷）。

背景：ddddocr 的 ONNX 模型是包内数据文件，不是 Python 模块。两个 PyInstaller spec 若只写
hiddenimports，冻结后的 exe 能 import ddddocr 但初始化/识别失败，真实若依 R2 的验证码登录
全部失败；源码 CLI 却因为本机装了 ddddocr 而成功。本测试锁住「spec 收模型 + 构建装依赖 +
发布 workflow 校验归档」三件事，避免以后再次漏打包。
"""

from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def test_pyinstaller_specs_collect_ddddocr_default_model():
    for rel in ("desktop/engine/ruoyi-scan-engine.spec", "tools/cli_build/ruoyi-scan.spec"):
        text = (REPO / rel).read_text(encoding="utf-8")
        assert 'collect_data_files("ddddocr"' in text, f"{rel} 未收集 ddddocr 模型数据"
        assert "common_old.onnx" in text, f"{rel} 未指定 ddddocr 默认旧模型"
        assert '"ddddocr"' in text and '"onnxruntime"' in text, f"{rel} 缺 OCR hiddenimports"


def test_engine_and_cli_build_scripts_install_ocr():
    for rel in ("desktop/engine/build-engine.cmd", "tools/cli_build/build-cli.cmd"):
        text = (REPO / rel).read_text(encoding="utf-8")
        assert "ddddocr" in text, f"{rel} 未安装 ddddocr（冻结 exe 会无 OCR 后端）"
        assert "onnxruntime" in text, f"{rel} 未安装 onnxruntime"


def test_release_workflow_pins_ocr_and_checks_archive():
    text = (REPO / ".github/workflows/desktop-release.yml").read_text(encoding="utf-8")
    assert "ddddocr==1.6.1" in text, "发布 workflow 未固定 ddddocr 版本"
    assert "onnxruntime==1.31.1" in text, "发布 workflow 未固定 onnxruntime 版本"
    assert "common_old.onnx" in text, "发布 workflow 未校验冻结 exe 内含 OCR 模型"
    assert "Verify OCR models embedded in engine exe" in text
    assert "Verify OCR models embedded in CLI exe" in text
