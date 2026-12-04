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
  scanInstalledApps: (includeSystem = true, forceRefresh = false) =>
    invoke("scan_installed_apps", includeSystem, forceRefresh),
  uninstallBatch: (appIds, createRestorePoint, cleanResidues = true, allowCritical = false) =>
    invoke("uninstall_batch", appIds, createRestorePoint, cleanResidues, false, allowCritical),
  skipCurrent: () => invoke("skip_current"),
  cancelBatch: () => invoke("cancel_batch"),
  forcePurgeApp: (appIds) => invoke("force_purge_app", appIds),
  scanTempFiles: (forceRefresh = false) => invoke("scan_temp_files", forceRefresh),
  cleanTempFiles: (permanent = false) => invoke("clean_temp_files", permanent),
  scanHeavyFiles: (minMb = 500, customPath = null) =>
    invoke("scan_heavy_files", minMb, customPath),
  scanDuplicates: (customPath = null) => invoke("scan_duplicates", customPath),
  scanDeepCaches: (forceRefresh = false) => invoke("scan_deep_caches", forceRefresh),
  cleanDeepCaches: (categoryIds) => invoke("clean_deep_caches", categoryIds),
  scanStaleDevEnvs: (days = 60, customPath = null) =>
    invoke("scan_stale_dev_envs", days, customPath),
  cleanStaleEnvs: (paths) => invoke("clean_stale_envs", paths),
  runDismCleanup: () => invoke("run_dism_cleanup"),
  getRecycleBinSize: () => invoke("get_recycle_bin_size"),
  emptyRecycleBin: () => invoke("empty_recycle_bin"),
  deleteFiles: (paths, moduleName, permanent = false) =>
    invoke("delete_files", paths, moduleName, permanent),
  startBulkDelete: (paths, permanent = false, moduleName = "storage") =>
    invoke("start_bulk_delete", paths, permanent, moduleName),
  getDeleteProgress: () => invoke("get_delete_progress"),
  getAuditLogs: (limit = 100, actionType = null, status = null) =>
    invoke("get_audit_logs", limit, actionType, status),
  browseFolder: () => invoke("browse_folder"),
  openInExplorer: (path) => invoke("open_in_explorer", path),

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

  onDismComplete(handler) {
    const listener = (event) => handler(event.detail);
    window.addEventListener("purge:dism-complete", listener);
    return () => window.removeEventListener("purge:dism-complete", listener);
  },

  onAppsEnriched(handler) {
    const listener = (event) => handler(event.detail);
    window.addEventListener("purge:apps-enriched", listener);
    return () => window.removeEventListener("purge:apps-enriched", listener);
  },
};
