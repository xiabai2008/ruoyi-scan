# D11 SQLite 持久层：任务历史 + 事件落盘
#
# 设计目标：
#   1. 标准库 sqlite3，零新增依赖
#   2. WAL 模式，读写不互斥
#   3. TaskRegistry 启动时从 SQLite 恢复历史任务
#   4. notify() 同步写盘（轻量，不阻塞主流程）
#
# 表结构：
#   tasks(task_id, status, target, task_dict_json, created_at, finished_at)
#   events(task_id, event_type, payload_json, timestamp)
import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

# 默认数据库路径
DEFAULT_DB_PATH = os.path.join("data", "tasks.db")


class Storage:
    """SQLite 持久层（线程安全）

    用法：
        storage = Storage('data/tasks.db')
        storage.save_task(task_id, task_dict)
        storage.save_event(task_id, event_type, payload)
        tasks = storage.list_tasks(limit=50)
    """

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = db_path
        self._lock = threading.Lock()
        # 确保目录存在
        db_dir = os.path.dirname(db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)
        # 初始化表结构
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        """创建连接（统一入口）：SQLite 默认不启用外键，且 PRAGMA 是连接级设置，
        必须在每个连接上打开，否则 events.task_id 的外键约束形同虚设"""
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        """初始化表结构 + WAL 模式"""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS tasks (
                        task_id TEXT PRIMARY KEY,
                        status TEXT NOT NULL DEFAULT 'pending',
                        target TEXT,
                        task_dict TEXT,
                        created_at REAL,
                        finished_at REAL
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        task_id TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        payload TEXT,
                        timestamp REAL,
                        FOREIGN KEY (task_id) REFERENCES tasks(task_id)
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_task ON events(task_id)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status)")
                # D11：扫描结果明细落盘。
                # 事件表只保留每任务 max_events_per_task 条（默认 500），长任务的
                # result 事件会被截断；且只有计数没有明细时，重启后结果页只能显示 0。
                # 结果按 seq 保序存整份 ScanResult.to_dict()，与报告/详情共用同一形状。
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS findings (
                        task_id TEXT NOT NULL,
                        seq INTEGER NOT NULL,
                        payload TEXT NOT NULL,
                        PRIMARY KEY (task_id, seq),
                        FOREIGN KEY (task_id) REFERENCES tasks(task_id)
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id)")
                # E9：定时扫描任务表
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS schedules (
                        job_id TEXT PRIMARY KEY,
                        cron TEXT NOT NULL,
                        target TEXT NOT NULL,
                        mode TEXT NOT NULL DEFAULT 'u',
                        payload TEXT,
                        created_at REAL
                    )
                """)
                # v2.6 WP-I：AI 侧车独立表（不改 findings / 核心报告契约）
                # 旧库（v2.5 及 M1 早期）自动迁移：CREATE IF NOT EXISTS + 缺列 ALTER。
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ai_analyses (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        task_id TEXT NOT NULL,
                        feature TEXT NOT NULL,
                        envelope_json TEXT NOT NULL,
                        model TEXT DEFAULT '',
                        prompt_version TEXT DEFAULT '',
                        created_at REAL
                    )
                """)
                existing_cols = {row[1] for row in conn.execute("PRAGMA table_info(ai_analyses)").fetchall()}
                if "model" not in existing_cols:
                    conn.execute("ALTER TABLE ai_analyses ADD COLUMN model TEXT DEFAULT ''")
                if "prompt_version" not in existing_cols:
                    conn.execute("ALTER TABLE ai_analyses ADD COLUMN prompt_version TEXT DEFAULT ''")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_analyses_task ON ai_analyses(task_id)")
                # v2.8 复扫计划落库：确定性计划与 AI 说明分开存。
                # 判定权在引擎——plan_json 永远是规则排序的确定性计划（可复算），
                # AI 说明只作为解释层走既有 ai_analyses 侧车表（feature=rescan_plan）。
                # 旧库（v2.5 及更早）没有这张表：CREATE IF NOT EXISTS 直接补建，
                # 不动任何既有表与既有数据。
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS rescan_plans (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        task_id TEXT NOT NULL DEFAULT '',
                        source TEXT NOT NULL DEFAULT '',
                        report_hash TEXT NOT NULL DEFAULT '',
                        plan_json TEXT NOT NULL,
                        envelope_json TEXT NOT NULL DEFAULT '',
                        created_at REAL
                    )
                """)
                conn.execute("CREATE INDEX IF NOT EXISTS idx_rescan_plans_task ON rescan_plans(task_id)")
                # 早期实验分支可能已建过同名表但缺 envelope_json 列：缺列补齐（与 ai_analyses 同口径）
                plan_cols = {row[1] for row in conn.execute("PRAGMA table_info(rescan_plans)").fetchall()}
                if "envelope_json" not in plan_cols:
                    conn.execute("ALTER TABLE rescan_plans ADD COLUMN envelope_json TEXT NOT NULL DEFAULT ''")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ai_audit (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL,
                        task_id TEXT,
                        feature TEXT,
                        provider TEXT,
                        profile TEXT,
                        model TEXT,
                        prompt_version TEXT,
                        data_level TEXT,
                        input_tokens INTEGER DEFAULT 0,
                        output_tokens INTEGER DEFAULT 0,
                        latency_ms INTEGER DEFAULT 0,
                        cache_hit INTEGER DEFAULT 0,
                        error TEXT DEFAULT '',
                        refusal INTEGER DEFAULT 0,
                        fallback INTEGER DEFAULT 0,
                        status TEXT DEFAULT '',
                        http_status INTEGER,
                        attempts INTEGER DEFAULT 0,
                        knowledge_sources TEXT DEFAULT '[]'
                    )
                """)
                audit_cols = {row[1] for row in conn.execute("PRAGMA table_info(ai_audit)").fetchall()}
                if "knowledge_sources" not in audit_cols:
                    conn.execute("ALTER TABLE ai_audit ADD COLUMN knowledge_sources TEXT DEFAULT '[]'")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_audit_task ON ai_audit(task_id)")
                conn.commit()
            finally:
                conn.close()

    def save_task(self, task_id: str, task_dict: Dict[str, Any]) -> None:
        """保存或更新任务（upsert）"""
        status = task_dict.get("status", "pending")
        target = task_dict.get("target", "")
        # 任务字典中的 started_at 对应表的 created_at 列（记录首次创建时间）
        created_at = task_dict.get("started_at", time.time())
        finished_at = task_dict.get("finished_at")
        task_json = json.dumps(task_dict, ensure_ascii=False)

        with self._lock:
            conn = self._connect()
            try:
                # 冲突时仅更新可变字段（状态/快照/结束时间），target 与 created_at 保持首次写入值
                conn.execute(
                    """
                    INSERT INTO tasks (task_id, status, target, task_dict, created_at, finished_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(task_id) DO UPDATE SET
                        status=excluded.status,
                        task_dict=excluded.task_dict,
                        finished_at=excluded.finished_at
                """,
                    (task_id, status, target, task_json, created_at, finished_at),
                )
                conn.commit()
            finally:
                conn.close()

    def save_event(self, task_id: str, event_type: str, payload: Any) -> None:
        """保存事件"""
        # 显式 None 判断：0/False/[]/'' 都是合法 payload，不能被当作空值丢成 {}；
        # 真正缺省（None）仍存 {}，保持读取端 get_events 的默认形状
        payload_json = json.dumps(payload, ensure_ascii=False) if payload is not None else "{}"
        ts = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO events (task_id, event_type, payload, timestamp)
                    VALUES (?, ?, ?, ?)
                """,
                    (task_id, event_type, payload_json, ts),
                )
                conn.commit()
            finally:
                conn.close()

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        """查询单个任务"""
        with self._lock:
            conn = self._connect()
            try:
                conn.row_factory = sqlite3.Row
                row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
                if row:
                    return json.loads(row["task_dict"]) if row["task_dict"] else {}
                return None
            finally:
                conn.close()

    def list_tasks(self, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        """列出任务（按创建时间倒序）"""
        with self._lock:
            conn = self._connect()
            try:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT * FROM tasks ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)
                ).fetchall()
                return [json.loads(r["task_dict"]) for r in rows if r["task_dict"]]
            finally:
                conn.close()

    def get_events(self, task_id: str, limit: int = 500, canonical: bool = False) -> List[Dict[str, Any]]:
        """查询任务的事件历史

        Args:
            task_id: 任务 ID
            limit: 最多返回条数（取**最后** limit 条，再按时间正序返回）
            canonical: True 时返回 WS/前端契约形状 {type,data,task_id,timestamp}；
                False（默认）保留历史形状 {event_type,payload}，兼容既有调用与测试。

        为什么取最后 N 条：旧实现 ORDER BY timestamp ASC LIMIT N 取的是最早 N 条，
        长任务的最新事件（含终态/结果）会被截掉；而补播最需要的是最近现场。
        """
        with self._lock:
            conn = self._connect()
            try:
                conn.row_factory = sqlite3.Row
                # 子查询按时间倒序取最近 N 条，外层再正序，保证回放顺序正确
                rows = conn.execute(
                    """
                    SELECT * FROM (
                        SELECT * FROM events WHERE task_id = ?
                        ORDER BY timestamp DESC, id DESC LIMIT ?
                    ) ORDER BY timestamp ASC, id ASC
                """,
                    (task_id, limit),
                ).fetchall()
                out: List[Dict[str, Any]] = []
                for r in rows:
                    payload = json.loads(r["payload"]) if r["payload"] else {}
                    if canonical:
                        # payload 正常是 dict（notify 已把非 dict 包成 {"data": ...}）；
                        # 极端脏数据仍保证 data 是 dict，前端不必再做类型判断
                        out.append(
                            {
                                "type": r["event_type"],
                                "data": payload if isinstance(payload, dict) else {"data": payload},
                                "task_id": r["task_id"],
                                "timestamp": r["timestamp"],
                            }
                        )
                    else:
                        out.append(
                            {
                                "task_id": r["task_id"],
                                "event_type": r["event_type"],
                                "payload": payload,
                                "timestamp": r["timestamp"],
                            }
                        )
                return out
            finally:
                conn.close()

    # ── D11：扫描结果明细持久化 ──

    def save_results(self, task_id: str, results: List[Dict[str, Any]]) -> None:
        """全量保存任务结果明细（先删后插，单事务）"""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM findings WHERE task_id = ?", (task_id,))
                conn.executemany(
                    "INSERT INTO findings (task_id, seq, payload) VALUES (?, ?, ?)",
                    [(task_id, i, json.dumps(r, ensure_ascii=False, default=str)) for i, r in enumerate(results)],
                )
                conn.commit()
            finally:
                conn.close()

    def get_results(self, task_id: str) -> List[Dict[str, Any]]:
        """按 seq 读取任务结果明细（文件不存在/未落盘时返回空列表）"""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT payload FROM findings WHERE task_id = ? ORDER BY seq ASC", (task_id,)
                ).fetchall()
                out: List[Dict[str, Any]] = []
                for (payload,) in rows:
                    try:
                        item = json.loads(payload) if payload else {}
                    except (TypeError, ValueError):
                        continue
                    if isinstance(item, dict):
                        out.append(item)
                return out
            finally:
                conn.close()

    # ── v2.6 WP-I：AI 侧车独立存储（ai_analyses / ai_audit）──

    def save_ai_analysis(self, task_id: str, feature: str, envelope: Dict[str, Any]) -> None:
        """保存/更新任务的 AI 侧车信封（同任务同功能覆盖，独立于 findings）。"""
        payload = json.dumps(envelope, ensure_ascii=False, default=str)
        model = str(envelope.get("model", "") or "")
        prompt_version = str(envelope.get("prompt_version", "") or "")
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "DELETE FROM ai_analyses WHERE task_id = ? AND feature = ?",
                    (task_id, feature),
                )
                conn.execute(
                    "INSERT INTO ai_analyses (task_id, feature, envelope_json, model, prompt_version, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (task_id, feature, payload, model, prompt_version, now),
                )
                conn.commit()
            finally:
                conn.close()

    def get_ai_analysis(self, task_id: str, feature: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """读取任务 AI 侧车信封；feature 为空时取最近一条。"""
        with self._lock:
            conn = self._connect()
            try:
                conn.row_factory = sqlite3.Row
                if feature:
                    row = conn.execute(
                        "SELECT envelope_json FROM ai_analyses WHERE task_id = ? AND feature = ? "
                        "ORDER BY id DESC LIMIT 1",
                        (task_id, feature),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT envelope_json FROM ai_analyses WHERE task_id = ? ORDER BY id DESC LIMIT 1",
                        (task_id,),
                    ).fetchone()
                if not row:
                    return None
                try:
                    data = json.loads(row["envelope_json"]) if row["envelope_json"] else None
                except (TypeError, ValueError):
                    return None
                return data if isinstance(data, dict) else None
            finally:
                conn.close()

    def list_ai_analyses(self, task_id: str) -> List[Dict[str, Any]]:
        """列出任务的全部 AI 侧车信封（按写入时间正序）。"""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT envelope_json FROM ai_analyses WHERE task_id = ? ORDER BY id ASC",
                    (task_id,),
                ).fetchall()
                out: List[Dict[str, Any]] = []
                for (payload,) in rows:
                    try:
                        item = json.loads(payload) if payload else None
                    except (TypeError, ValueError):
                        continue
                    if isinstance(item, dict):
                        out.append(item)
                return out
            finally:
                conn.close()

    # ── v2.8：复扫计划落库（确定性计划；AI 说明另存 ai_analyses 侧车）──

    def save_rescan_plan(
        self,
        task_id: str,
        plan: Dict[str, Any],
        *,
        source: str = "",
        report_hash: str = "",
        envelope: Optional[Dict[str, Any]] = None,
    ) -> None:
        """保存复扫计划（同任务同来源覆盖，写整份计划 JSON）。

        envelope：可选的 AI 说明信封。报告来源没有 task_id，AI 说明随计划一起存，
        才能原样读回；任务来源同时写 ai_analyses 侧车表（沿用既有 AI 侧车约定）。
        """
        payload = json.dumps(plan, ensure_ascii=False, default=str)
        env_payload = json.dumps(envelope, ensure_ascii=False, default=str) if isinstance(envelope, dict) else ""
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "DELETE FROM rescan_plans WHERE task_id = ? AND source = ?",
                    (task_id, source),
                )
                conn.execute(
                    "INSERT INTO rescan_plans (task_id, source, report_hash, plan_json, envelope_json, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (task_id, source, report_hash, payload, env_payload, now),
                )
                conn.commit()
            finally:
                conn.close()

    def get_rescan_plan(self, task_id: str, source: str = "") -> Optional[Dict[str, Any]]:
        """读取复扫计划；source 为空时取该任务最近一条。"""
        with self._lock:
            conn = self._connect()
            try:
                conn.row_factory = sqlite3.Row
                if source:
                    row = conn.execute(
                        "SELECT * FROM rescan_plans WHERE task_id = ? AND source = ? ORDER BY id DESC LIMIT 1",
                        (task_id, source),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT * FROM rescan_plans WHERE task_id = ? ORDER BY id DESC LIMIT 1",
                        (task_id,),
                    ).fetchone()
                if not row:
                    return None
                try:
                    plan = json.loads(row["plan_json"]) if row["plan_json"] else {}
                except (TypeError, ValueError):
                    plan = {}
                envelope: Optional[Dict[str, Any]] = None
                env_raw = row["envelope_json"] if "envelope_json" in row.keys() else ""
                if env_raw:
                    try:
                        parsed = json.loads(env_raw)
                    except (TypeError, ValueError):
                        parsed = None
                    envelope = parsed if isinstance(parsed, dict) else None
                return {
                    "task_id": row["task_id"],
                    "source": row["source"],
                    "report_hash": row["report_hash"],
                    "plan": plan if isinstance(plan, dict) else {},
                    "envelope": envelope,
                    "created_at": row["created_at"],
                }
            finally:
                conn.close()

    def list_rescan_plans(self, task_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        """列出复扫计划（按写入时间倒序）。"""
        with self._lock:
            conn = self._connect()
            try:
                conn.row_factory = sqlite3.Row
                if task_id:
                    rows = conn.execute(
                        "SELECT * FROM rescan_plans WHERE task_id = ? ORDER BY id DESC LIMIT ?",
                        (task_id, max(1, min(int(limit), 1000))),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM rescan_plans ORDER BY id DESC LIMIT ?",
                        (max(1, min(int(limit), 1000)),),
                    ).fetchall()
                out: List[Dict[str, Any]] = []
                for r in rows:
                    try:
                        plan = json.loads(r["plan_json"]) if r["plan_json"] else {}
                    except (TypeError, ValueError):
                        plan = {}
                    envelope: Optional[Dict[str, Any]] = None
                    env_raw = r["envelope_json"] if "envelope_json" in r.keys() else ""
                    if env_raw:
                        try:
                            parsed = json.loads(env_raw)
                        except (TypeError, ValueError):
                            parsed = None
                        envelope = parsed if isinstance(parsed, dict) else None
                    out.append(
                        {
                            "task_id": r["task_id"],
                            "source": r["source"],
                            "report_hash": r["report_hash"],
                            "plan": plan if isinstance(plan, dict) else {},
                            "envelope": envelope,
                            "created_at": r["created_at"],
                        }
                    )
                return out
            finally:
                conn.close()

    def save_ai_audit(self, record: Dict[str, Any]) -> None:
        """写入一条 AI 审计记录（仅统计/状态字段，不存 prompt 原文与凭据）。"""
        ts = float(record.get("ts", time.time()))
        refs = record.get("knowledge_sources")
        refs_list = list(refs) if isinstance(refs, list) else []
        knowledge_sources = json.dumps(refs_list, ensure_ascii=False, default=str)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO ai_audit (
                        ts, task_id, feature, provider, profile, model, prompt_version, data_level,
                        input_tokens, output_tokens, latency_ms, cache_hit, error, refusal, fallback,
                        status, http_status, attempts, knowledge_sources
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts,
                        str(record.get("task_id", "") or ""),
                        str(record.get("feature", "") or ""),
                        str(record.get("provider", "") or ""),
                        str(record.get("profile", "") or ""),
                        str(record.get("model", "") or ""),
                        str(record.get("prompt_version", "") or ""),
                        str(record.get("data_level", "") or ""),
                        int(record.get("input_tokens", 0) or 0),
                        int(record.get("output_tokens", 0) or 0),
                        int(record.get("latency_ms", 0) or 0),
                        1 if record.get("cache_hit") else 0,
                        str(record.get("error", "") or ""),
                        1 if record.get("refusal") else 0,
                        1 if record.get("fallback") else 0,
                        str(record.get("status", "") or ""),
                        record.get("http_status"),
                        int(record.get("attempts", 0) or 0),
                        knowledge_sources,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def list_ai_audit(
        self, task_id: Optional[str] = None, feature: Optional[str] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        """按时间倒序读取 AI 审计记录（过滤字段均可选）。"""
        clauses = []
        params: List[Any] = []
        if task_id:
            clauses.append("task_id = ?")
            params.append(task_id)
        if feature:
            clauses.append("feature = ?")
            params.append(feature)
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(max(1, min(int(limit), 1000)))
        with self._lock:
            conn = self._connect()
            try:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT * FROM ai_audit" + where_sql + " ORDER BY ts DESC, id DESC LIMIT ?",
                    tuple(params),
                ).fetchall()
                out: List[Dict[str, Any]] = []
                for r in rows:
                    try:
                        refs_raw = json.loads(r["knowledge_sources"]) if r["knowledge_sources"] else []
                    except (TypeError, ValueError):
                        refs_raw = []
                    refs_list: List[Any] = refs_raw if isinstance(refs_raw, list) else []
                    out.append(
                        {
                            "id": r["id"],
                            "ts": r["ts"],
                            "task_id": r["task_id"],
                            "feature": r["feature"],
                            "provider": r["provider"],
                            "profile": r["profile"],
                            "model": r["model"],
                            "prompt_version": r["prompt_version"],
                            "data_level": r["data_level"],
                            "input_tokens": r["input_tokens"],
                            "output_tokens": r["output_tokens"],
                            "latency_ms": r["latency_ms"],
                            "cache_hit": bool(r["cache_hit"]),
                            "error": r["error"],
                            "refusal": bool(r["refusal"]),
                            "fallback": bool(r["fallback"]),
                            "status": r["status"],
                            "http_status": r["http_status"],
                            "attempts": r["attempts"],
                            "knowledge_sources": refs_list,
                        }
                    )
                return out
            finally:
                conn.close()

    def delete_task(self, task_id: str) -> None:
        """删除任务 + 其事件"""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM events WHERE task_id = ?", (task_id,))
                conn.execute("DELETE FROM tasks WHERE task_id = ?", (task_id,))
                conn.commit()
            finally:
                conn.close()

    def cleanup_expired(self, max_age_seconds: int = 86400) -> None:
        """清理过期任务（默认 24 小时）

        保留期以「完成时间」为准（finished_at，缺失/未落盘时回退 created_at）：
        长任务可能创建很久后才结束，按 created_at 清理会把它刚完成就删除，
        而更早完成的旧任务却留在库里。0.0 是未完成的哨兵值，与 NULL 一样回退。
        """
        cutoff = time.time() - max_age_seconds
        with self._lock:
            conn = self._connect()
            try:
                # 删除旧任务的事件（保留期判定与 tasks 表保持完全一致）
                conn.execute(
                    """
                    DELETE FROM events WHERE task_id IN (
                        SELECT task_id FROM tasks
                        WHERE COALESCE(NULLIF(finished_at, 0), created_at) < ?
                          AND status IN ('done', 'failed', 'cancelled', 'interrupted')
                    )
                """,
                    (cutoff,),
                )
                # 只清理已结束任务：进行中/待执行任务即使超龄也不删除，避免丢失半程状态
                conn.execute(
                    """
                    DELETE FROM tasks
                    WHERE COALESCE(NULLIF(finished_at, 0), created_at) < ?
                      AND status IN ('done', 'failed', 'cancelled', 'interrupted')
                """,
                    (cutoff,),
                )
                conn.commit()
            finally:
                conn.close()

    def count_tasks(self) -> int:
        """任务总数"""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()
                return row[0] if row else 0
            finally:
                conn.close()

    # ── E9：定时扫描任务 ──

    def save_schedule(
        self, job_id: str, cron: str, target: str, mode: str = "u", payload: Optional[Dict[str, Any]] = None
    ) -> None:
        """保存/更新定时扫描任务（upsert）"""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO schedules (job_id, cron, target, mode, payload, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(job_id) DO UPDATE SET
                        cron=excluded.cron, target=excluded.target,
                        mode=excluded.mode, payload=excluded.payload
                """,
                    (job_id, cron, target, mode, json.dumps(payload or {}, ensure_ascii=False), time.time()),
                )
                conn.commit()
            finally:
                conn.close()

    def list_schedules(self) -> List[Dict[str, Any]]:
        """列出全部定时扫描任务"""
        with self._lock:
            conn = self._connect()
            try:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("SELECT * FROM schedules ORDER BY created_at ASC").fetchall()
                return [
                    {
                        "job_id": r["job_id"],
                        "cron": r["cron"],
                        "target": r["target"],
                        "mode": r["mode"],
                        "payload": json.loads(r["payload"]) if r["payload"] else {},
                        "created_at": r["created_at"],
                    }
                    for r in rows
                ]
            finally:
                conn.close()

    def get_schedule(self, job_id: str) -> Optional[Dict[str, Any]]:
        """查询单个定时任务"""
        with self._lock:
            conn = self._connect()
            try:
                conn.row_factory = sqlite3.Row
                row = conn.execute("SELECT * FROM schedules WHERE job_id = ?", (job_id,)).fetchone()
                if row:
                    return {
                        "job_id": row["job_id"],
                        "cron": row["cron"],
                        "target": row["target"],
                        "mode": row["mode"],
                        "payload": json.loads(row["payload"]) if row["payload"] else {},
                        "created_at": row["created_at"],
                    }
                return None
            finally:
                conn.close()

    def delete_schedule(self, job_id: str) -> None:
        """删除定时任务"""
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM schedules WHERE job_id = ?", (job_id,))
                conn.commit()
            finally:
                conn.close()
