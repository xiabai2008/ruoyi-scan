"""插件工厂可行性验证原型（草稿 → 自动验证 → 人工审核闸门）。

隔离目录：草稿默认写入 plugin_factory/drafts/<id>/，不进入 plugins/，
扫描器 loader / export_plugin_list / check_plugin_freshness 都不会加载。
"""
