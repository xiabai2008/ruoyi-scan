/**
 * 结果明细读取：总览聚合最近几个终态任务、报告中心读单个任务。
 * 都在线才发请求；任务列表变化时重新聚合（任务轮询会替换引用，所以用 task_id 串做依赖）。
 */
import { useEffect, useState } from "react";
import { api, type ScanResultItem, type ScanTask } from "../services/backend";

export interface FindingRow {
  item: ScanResultItem;
  taskId: string;
  taskTarget: string;
  taskFinishedAt: number;
}

/** 最近 N 个有结果的终态任务的结果合集，按「任务结束时间 + 结果序号」倒序 */
export function useRecentFindings(tasks: ScanTask[], online: boolean, limit = 3, max = 400): FindingRow[] {
  const [rows, setRows] = useState<FindingRow[]>([]);
  const candidates = tasks
    .filter((t) => t.status === "done" && (t.result_count || 0) > 0)
    .sort((a, b) => (b.finished_at || 0) - (a.finished_at || 0))
    .slice(0, limit);
  // 依赖用 id 串：轮询每 2.5s 换一批新对象，引用比较会每次都重拉
  const key = candidates.map((t) => t.task_id).join("|");

  useEffect(() => {
    if (!online || candidates.length === 0) {
      setRows([]);
      return;
    }
    let alive = true;
    Promise.all(
      candidates.map(async (t) => {
        try {
          return { t, items: await api.taskResults(t.task_id) };
        } catch {
          return { t, items: [] as ScanResultItem[] };
        }
      }),
    ).then((groups) => {
      if (!alive) return;
      const all = groups
        .flatMap(({ t, items }) =>
          items.map((item, seq) => ({
            item,
            taskId: t.task_id,
            taskTarget: t.target,
            taskFinishedAt: t.finished_at || t.started_at,
            seq,
          })),
        )
        .sort((a, b) => b.taskFinishedAt - a.taskFinishedAt || b.seq - a.seq)
        .slice(0, max);
      setRows(all);
    });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, online]);

  return rows;
}

/** 单个任务的结果明细（报告预览用） */
export function useTaskFindings(taskId: string | null, online: boolean): { items: ScanResultItem[]; loading: boolean } {
  const [items, setItems] = useState<ScanResultItem[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!taskId || !online) {
      setItems([]);
      setLoading(false);
      return;
    }
    let alive = true;
    setLoading(true);
    api.taskResults(taskId)
      .then((r) => {
        if (alive) setItems(r);
      })
      .catch(() => {
        if (alive) setItems([]);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [taskId, online]);

  return { items, loading };
}
