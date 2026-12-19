import { useCallback, useEffect, useState } from 'react';
import { AnalysisResult } from '../types/analysis';
import {
  clearAllReports,
  deleteReport,
  getAllReports,
} from '../services/storageService';

export function useReports() {
  const [reports, setReports] = useState<AnalysisResult[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await getAllReports();
      setReports(list);
    } catch {
      setError('Could not access local IndexedDB storage.');
      setReports([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const removeOne = useCallback(
    async (id: number) => {
      await deleteReport(id);
      await refresh();
    },
    [refresh]
  );

  const clearAll = useCallback(async () => {
    await clearAllReports();
    await refresh();
  }, [refresh]);

  return { reports, loading, error, refresh, removeOne, clearAll };
}
