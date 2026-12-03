/**
 * Wrapper around `window.pywebview.api` for Purge.
 * Handles pywebview initialization readiness and the uniform `{ ok, data, error }` contract.
 */

let readyPromise = null;

export function waitForBridge() {
  if (window.pywebview && window.pywebview.api) {
    return Promise.resolve(window.pywebview.api);
  }
  if (!readyPromise) {
    readyPromise = new Promise((resolve) => {
      window.addEventListener(
        "pywebviewready",
        () => resolve(window.pywebview.api),
        { once: true }
      );
    });
  }
  return readyPromise;
}

async function invoke(methodName, ...args) {
  const api = await waitForBridge();
  if (typeof api[methodName] !== "function") {
    throw new Error(`API method '${methodName}' is not available.`);
  }
  const response = await api[methodName](...args);
  if (!response || typeof response !== "object") {
    throw new Error(`Invalid response from '${methodName}'.`);
  }
  if (!response.ok) {
    throw new Error(response.error || `Operation '${methodName}' failed.`);
  }
  return response.data;
}

export const bridge = {
  getSystemOverview: () => invoke("get_system_overview"),
  createRestorePoint: (description) => invoke("create_restore_point", description),
  scanInstalledApps: () => invoke("scan_installed_apps"),
  uninstallBatch: (appIds, createRestorePoint, cleanResidues = true) =>
    invoke("uninstall_batch", appIds, createRestorePoint, cleanResidues, false),
  scanTempFiles: () => invoke("scan_temp_files"),
  cleanTempFiles: (permanent = false) => invoke("clean_temp_files", permanent),
  scanHeavyFiles: (minMb = 500, customPath = null) =>
    invoke("scan_heavy_files", minMb, customPath),
  scanDuplicates: (customPath = null) => invoke("scan_duplicates", customPath),
  deleteFiles: (paths, moduleName, permanent = false) =>
    invoke("delete_files", paths, moduleName, permanent),
  getAuditLogs: (limit = 100, actionType = null, status = null) =>
    invoke("get_audit_logs", limit, actionType, status),
  browseFolder: () => invoke("browse_folder"),

  onProgress(handler) {
    const listener = (event) => handler(event.detail);
    window.addEventListener("purge:progress", listener);
    return () => window.removeEventListener("purge:progress", listener);
  },

  onBatchComplete(handler) {
    const listener = (event) => handler(event.detail);
    window.addEventListener("purge:batch-complete", listener);
    return () => window.removeEventListener("purge:batch-complete", listener);
  },
};
