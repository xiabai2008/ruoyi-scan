"""插件发现与加载（内置包 / 外部目录 / 用户目录 / entry_points / nuclei）。

层：能力层（core）｜上游：router/orchestrator/api｜下游：plugins/*
先读：docs/CONCEPTS.md#4-插件发现五条路径
"""

# 插件动态发现与加载
import hashlib
import importlib
import importlib.util
import os
import sys
from typing import Any, List, Optional


def load_plugins(package_name: str = "plugins.ruoyi") -> List[type]:
    """加载插件包内 plugin_list 显式声明的插件类（保持执行顺序）

    各插件包需在 __init__.py 中定义 plugin_list = [PluginClass1, ...]（元素为插件类对象）。
    兼容字符串形式（类名），自动 getattr 取回类对象。
    """
    package = importlib.import_module(package_name)
    result = []
    for cls in getattr(package, "plugin_list", []):
        # 契约：plugin_list 必须是类对象（字符串形式已无使用者，v1.8 起不再兼容）
        _validate_capability_flags(cls)
        result.append(cls)
    return result


def _validate_capability_flags(cls: type) -> None:
    """校验插件的能力声明是否自相矛盾。

    `requires_auth` 与 `anonymous_probe` 语义互斥：
      - requires_auth=True    ：我需要登录才能测
      - anonymous_probe=True  ：我必须**不登录**才能测
    同时为 True 的插件，引擎无论给不给凭据都测不出有效结论——
    与其在扫描时给出一堆无法解释的 UNKNOWN，不如在加载期直接报错。

    做成加载期硬校验而不是扫描期警告：这类矛盾是**作者写错**，
    不是运行环境问题，越早暴露越好（与 plugins/*/__init__.py 必须显式登记
    plugin_list 是同一个思路：静默失败比报错更难查）。
    """
    if getattr(cls, "requires_auth", False) and getattr(cls, "anonymous_probe", False):
        raise ValueError(
            f"插件 {getattr(cls, 'name', cls.__name__)} 同时声明了 "
            f"requires_auth=True 与 anonymous_probe=True——两者语义互斥"
            f"（前者要求带凭据，后者要求无凭据），只能选其一。"
        )


def load_external_plugins(plugin_paths: Optional[List[str]] = None) -> List[type]:
    """从外部目录加载插件（P0: 插件生态扩展）

    支持两种外部插件格式：
    1. 目录形式：/path/to/my_plugins/  含 __init__.py + plugin_list
    2. 单文件形式：/path/to/my_plugin.py  含 PluginBase 子类

    用法：
        # CLI: --plugin-path /path/to/plugins --plugin-path /path/to/extra.py
        plugins = load_external_plugins(["/path/to/my_plugins", "/path/to/extra.py"])

    Args:
        plugin_paths: 外部插件目录/文件路径列表

    Returns:
        插件类列表
    """
    if not plugin_paths:
        return []

    from common.logger import get_logger

    logger = get_logger(__name__)
    result = []

    for path in plugin_paths:
        path = os.path.abspath(path)
        if not os.path.exists(path):
            logger.debug("外部插件路径不存在: %s", path)
            continue

        if os.path.isdir(path):
            # 目录形式：尝试作为包导入
            result.extend(_load_external_dir(path, logger))
        elif path.endswith(".py"):
            # 单文件形式
            result.extend(_load_external_file(path, logger))

    return result


def _load_external_dir(dir_path: str, logger: Any) -> List[type]:
    """从目录加载插件包"""
    init_file = os.path.join(dir_path, "__init__.py")
    if not os.path.isfile(init_file):
        # 无 __init__.py，扫描目录下所有 .py 文件
        result = []
        for fname in sorted(os.listdir(dir_path)):
            if fname.endswith(".py") and not fname.startswith("_"):
                fpath = os.path.join(dir_path, fname)
                result.extend(_load_external_file(fpath, logger))
        return result

    # 有 __init__.py，作为包导入
    pkg_name = os.path.basename(dir_path)
    parent = os.path.dirname(dir_path)
    # 临时把父目录加入 sys.path 以便按包名导入，导入结束必须还原：
    # 永久留在 sys.path 首位会遮蔽已安装包（同名包被外部目录抢先解析）
    inserted = parent not in sys.path
    if inserted:
        sys.path.insert(0, parent)
    try:
        return load_plugins(pkg_name)
    except Exception as e:
        logger.debug("加载外部插件目录失败 %s: %s", dir_path, e)
        return []
    finally:
        if inserted:
            try:
                sys.path.remove(parent)
            except ValueError:  # pragma: no cover - 其他线程已移除
                pass


def _load_external_file(file_path: str, logger: Any) -> List[type]:
    """从单个 .py 文件加载插件"""
    from plugins.base import PluginBase

    # 模块名加前缀隔离命名空间，并用绝对路径哈希去重：不同目录下的同名文件
    # （如两个 util.py）若沿用 basename 会在 sys.modules 中互相覆盖
    _stem = os.path.splitext(os.path.basename(file_path))[0]
    _digest = hashlib.md5(os.path.abspath(file_path).encode("utf-8")).hexdigest()[:8]
    module_name = "_external_plugin_%s_%s" % (_stem, _digest)

    # 使用 importlib 加载
    import importlib.util

    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        return []
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as e:
        # 导入失败时不把半初始化模块留在 sys.modules（否则后续加载会拿到坏模块，
        # 而不是重新执行本文件）
        sys.modules.pop(module_name, None)
        logger.debug("加载外部插件文件失败 %s: %s", file_path, e)
        return []
    sys.modules[module_name] = module

    # 方式1：文件中定义了 plugin_list
    plugin_list = getattr(module, "plugin_list", [])
    if plugin_list:
        result = []
        for item in plugin_list:
            if isinstance(item, str):
                cls = getattr(module, item, None)
            else:
                cls = item
            if cls is not None:
                result.append(cls)
        return result

    # 方式2：自动发现 PluginBase 子类
    result = []
    for attr_name in dir(module):
        attr = getattr(module, attr_name)
        if (
            isinstance(attr, type)
            and issubclass(attr, PluginBase)
            and attr is not PluginBase
            # __module__ 限定本文件定义的类，排除 import 进模块的第三方插件类
            and attr.__module__ == module_name
        ):
            result.append(attr)
    return result


def discover_plugin_packages() -> List[str]:
    """自动发现所有插件包（消除硬编码，P1: 插件自动发现）

    扫描 plugins/ 目录下所有含 __init__.py 的子目录，
    返回包名列表（如 ['plugins.common', 'plugins.ruoyi', 'plugins.spring']）。

    排除 plugins.chain（链专用步骤插件，不参与主扫描引擎路由）。
    新增 CMS 框架时只需在 plugins/ 下建包，无需修改任何代码。
    """
    # chain 包是链专用步骤插件，不注册到主扫描引擎
    _EXCLUDED = {"chain"}
    # onefile 解压后的根目录是 sys._MEIPASS；不能用源码树的 __file__ 路径
    if getattr(sys, "frozen", False):
        base_dir = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    else:
        base_dir = os.path.dirname(os.path.dirname(__file__))
    plugins_dir = os.path.join(base_dir, "plugins")
    packages: List[str] = []
    if os.path.isdir(plugins_dir):
        for name in sorted(os.listdir(plugins_dir)):
            if name in _EXCLUDED:
                continue
            pkg_path = os.path.join(plugins_dir, name)
            if os.path.isdir(pkg_path) and os.path.isfile(os.path.join(pkg_path, "__init__.py")):
                packages.append(f"plugins.{name}")
    # 兜底：PyInstaller onefile 若因数据目录缺失导致磁盘扫描为空，
    # 但插件包已作为 hiddenimports 打进 PYZ，仍可按已知包名加载。
    if not packages and getattr(sys, "frozen", False):
        # 必须与 plugins/ 下的框架包保持同步（v1.6 加 yudao 时此处漏改，
        # 冻结环境会静默少一个包；新增框架时同步本元组并跑 check_framework_registration.py）
        for pkg_name in ("plugins.ruoyi", "plugins.spring", "plugins.common", "plugins.jeecgboot", "plugins.yudao"):
            try:
                if importlib.util.find_spec(pkg_name) is not None:
                    packages.append(pkg_name)
            except (ImportError, AttributeError, ValueError):
                continue
    return packages


def known_categories() -> List[str]:
    """已安装的插件类别名（`ruoyi` / `spring` / `jeecgboot` / ...）。

    用于替换散落各处的硬编码三元组 `("ruoyi", "spring", "common")`。
    **新增框架时不需要再改这些地方**——这正是 v1.6 WP-R 要还的债。

    背景：JeecgBoot 接入时只改了扫描路径，配套清单全漏了，导致
    `--cms jeecgboot` 被 argparse 拒绝、`--plugin-init --framework jeecgboot` 抛错、
    `export_plugins()` 导不出 jeecg 插件（模板仓库与 Ed25519 签名分发链路里没有它）、
    nightly acceptance 不跑 jeecg。每条都是「新框架接了一半」。

    现在统一从包发现派生，并配套 scripts/check_framework_registration.py 做门禁。
    顺序保持 discover 的字母序，保证 `--help` 输出稳定（测试会断言）。
    """
    return [pkg.split(".", 1)[1] for pkg in discover_plugin_packages()]


def load_entry_point_plugins() -> List[type]:
    """通过 entry_points 加载第三方注册的插件（P1: pip install 插件包）

    第三方插件包在自身 pyproject.toml 中声明：
        [project.entry-points."ruoyi_scan.plugins"]
        my-plugin = "my_plugin_pkg:plugin_list"

    安装后 ruoyi-scan 自动发现，无需 --plugin-path。

    Returns:
        插件类列表
    """
    from common.logger import get_logger

    logger = get_logger(__name__)
    result: List[type] = []

    try:
        # Python 3.8+ 使用 importlib.metadata
        try:
            from importlib.metadata import entry_points
        except ImportError:
            from importlib_metadata import entry_points  # type: ignore[no-redef]

        # Python 3.10+ 的 entry_points() 支持 group 参数（返回 EntryPoints）；
        # 3.8/3.9 没有 group 参数，会抛 TypeError，只能取全量再筛。
        try:
            eps = entry_points(group="ruoyi_scan.plugins")
        except TypeError:
            # 不用 entry_points().get(...)：typeshed 在 3.10+ 把无参调用标成
            # SelectableGroups/EntryPoints，3.12 的 typeshed 上该对象已无 .get 属性
            # （"EntryPoints" has no attribute "get"），写死属性访问等于把类型检查
            # 绑死在 3.10。getattr 兜底在三种版本上都成立，且不依赖任何 type: ignore。
            getter = getattr(entry_points(), "get", None)
            eps = getter("ruoyi_scan.plugins", []) if getter else []

        for ep in eps:
            try:
                loaded = ep.load()
                if not isinstance(loaded, list):
                    # 加载的是模块，尝试取 plugin_list 属性
                    loaded = getattr(loaded, "plugin_list", [])
                if isinstance(loaded, list):
                    before = len(result)
                    result.extend(loaded)
                    # 计数用本次 entry_point 新增的插件数，而非累计总数（后者会误导排查）
                    logger.debug("entry_point 插件加载成功: %s (%d 个)", ep.name, len(result) - before)
            except Exception as e:
                # 第三方插件导入失败会被静默丢弃，debug 默认不可见：升为 warning 并带堆栈
                logger.warning("entry_point 插件加载失败 %s: %s", ep.name, e, exc_info=True)
    except Exception as e:
        logger.debug("entry_points 发现失败: %s", e)

    return result
