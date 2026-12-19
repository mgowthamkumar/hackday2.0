import { useCallback, useEffect, useState } from 'react';
import { ModelMetadata } from '../services/onnxPreprocessing';
import { OnnxStatus, onnxWorkerClient } from '../services/onnxWorkerClient';

export function useOnnxStatus(autoInit = true) {
  const [state, setState] = useState<{
    status: OnnxStatus;
    metadata: ModelMetadata | null;
    error: string | null;
  }>(() => onnxWorkerClient.getState());

  useEffect(() => {
    const unsubscribe = onnxWorkerClient.subscribe((status, metadata, error) => {
      setState({
        status,
        metadata: metadata ?? null,
        error: error ?? null,
      });
    });

    if (autoInit && onnxWorkerClient.getState().status === 'idle') {
      onnxWorkerClient.init().catch(() => {
        // Error state is reported via subscribe()
      });
    }

    return unsubscribe;
  }, [autoInit]);

  const retry = useCallback(() => {
    onnxWorkerClient.terminate();
    return onnxWorkerClient.init().catch(() => undefined);
  }, []);

  return { ...state, retry };
}
