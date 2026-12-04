/**
 * Global SPA controller, state management, and event wiring for Purge v1.0.
 */

import { bridge, waitForBridge } from "./bridge_client.js";
import {
  escapeHtml,
  formatBytes,
  formatIsoDate,
  renderAppCategories,
  renderAppRows,
  renderAuditRows,
  renderDeepCacheRows,
  renderDrives,
  renderDuplicateGroups,
  renderHeavyRows,
  renderStaleDevRows,
  renderTempBreakdown,
  showToast,
} from "./components.js";

const VIEW_META = {
  dashboard: {
    title: "Resumen del Sistema",
    subtitle: "Salud de almacenamiento, limpieza rápida y métricas históricas",
  },
  uninstaller: {
    title: "Desinstalador en Lote",
    subtitle: "Desinstalación silenciosa multi-fuente con protección de whitelist y caza de residuos",
  },
  storage: {
    title: "Almacenamiento y Duplicados",
    subtitle: "Detección de archivos pesados y duplicados por tamaño + BLAKE2b",
  },
  audit: {
    title: "Registro de Auditoría",
    subtitle: "Historial transaccional SQLite de cada operación ejecutada o bloqueada",
  },
};

const state = {
  currentView: "dashboard",
  apps: [],
  appViewMode: "grouped",
  appCategoryFilter: "ALL",
  appFilter: "ALL",
  appSearch: "",
  selectedAppIds: new Set(),
  storageTab: "heavy",
  heavyItems: [],
  duplicateGroups: [],
  dupVisibleLimit: 50,
  deepCacheCategories: [],
  selectedDeepCacheIds: new Set(),
  staleDevItems: [],
  selectedStoragePaths: new Set(),
};

function switchView(viewName) {
  state.currentView = viewName;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });
  document.querySelectorAll(".view-section").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `view-${viewName}`);
  });

  const meta = VIEW_META[viewName] || VIEW_META.dashboard;
  document.getElementById("view-heading").textContent = meta.title;
  document.getElementById("view-subheading").textContent = meta.subtitle;

  if (viewName === "audit") {
    loadAuditLogs();
  } else if (viewName === "uninstaller" && state.apps.length === 0) {
    scanApps(false);
  }
}

async function loadOverview() {
  try {
    const data = await bridge.getSystemOverview();
    const uacPill = document.getElementById("uac-status-pill");
    if (data.is_admin) {
      uacPill.className = "uac-pill admin";
      uacPill.querySelector("span").textContent = "Administrador (UAC)";
    } else {
      uacPill.className = "uac-pill limited";
      uacPill.querySelector("span").textContent = "Modo Estándar (Sin UAC)";
    }

    document.getElementById("dashboard-drives").innerHTML = renderDrives(data.drives);
    const stats = data.stats || {};
    document.getElementById("kpi-total-freed").textContent = formatBytes(stats.total_bytes_freed);
    document.getElementById("kpi-actions-count").textContent = `${stats.total_actions || 0} operaciones registradas`;
    document.getElementById("kpi-blocked-count").textContent = String(stats.blocked_actions || 0);
    document.getElementById("kpi-os-label").textContent = `${data.os?.system || "Windows"} ${data.os?.release || ""}`;

    if (stats.last_restore_point) {
      document.getElementById("kpi-restore-date").textContent = formatIsoDate(
        stats.last_restore_point.timestamp
      );
    }

    const rb = data.recycle_bin || {};
    const rbBytes = Number(rb.size_bytes || 0);
    const rbCount = Number(rb.item_count || 0);
    const rbSizeEl = document.getElementById("kpi-recycle-size");
    const rbCountEl = document.getElementById("kpi-recycle-count");
    const rbBtn = document.getElementById("btn-empty-recycle-bin");
    if (rbSizeEl) rbSizeEl.textContent = formatBytes(rbBytes);
    if (rbCountEl) rbCountEl.textContent = `${rbCount} elementos retenidos`;
    if (rbBtn) rbBtn.disabled = rbBytes === 0 && rbCount === 0;
  } catch (err) {
    showToast(`Error cargando resumen: ${err.message}`, "error");
  }
}

async function scanTemp(forceRefresh = true) {
  const btn = document.getElementById("btn-scan-temp");
  const cleanBtn = document.getElementById("btn-clean-temp");
  btn.disabled = true;
  btn.textContent = "Analizando...";
  try {
    const res = await bridge.scanTempFiles(forceRefresh);
    document.getElementById("kpi-temp-size").textContent = formatBytes(res.total_bytes);
    document.getElementById("kpi-temp-count").textContent = `${res.total_files} archivos seguros en ${res.duration_ms} ms`;
    document.getElementById("temp-breakdown").innerHTML = renderTempBreakdown(res.categories);
    cleanBtn.disabled = res.total_files === 0;
    showToast(`Análisis completado: ${formatBytes(res.total_bytes)} detectados.`, "info");
  } catch (err) {
    showToast(`Error escaneando temporales: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Analizar Temporales";
  }
}

async function cleanTemp() {
  const cleanBtn = document.getElementById("btn-clean-temp");
  cleanBtn.disabled = true;
  cleanBtn.textContent = "Limpiando...";
  try {
    const res = await bridge.cleanTempFiles(false);
    showToast(
      `Limpieza completada: ${res.succeeded} elementos enviados a la Papelera (${formatBytes(res.total_bytes_freed)}).`,
      "success"
    );
    document.getElementById("kpi-temp-size").textContent = "0 B";
    document.getElementById("kpi-temp-count").textContent = "Limpio";
    document.getElementById("temp-breakdown").innerHTML = "";
    await loadOverview();
  } catch (err) {
    showToast(`Error limpiando temporales: ${err.message}`, "error");
  } finally {
    cleanBtn.textContent = "Limpiar en 1 Clic (Papelera)";
  }
}

function getFilteredApps() {
  const q = state.appSearch.trim().toLowerCase();
  return state.apps.filter((app) => {
    if (state.appFilter === "REGISTRY" && app.source !== "REGISTRY") return false;
    if (state.appFilter === "MODERN" && app.source === "REGISTRY") return false;
    if (state.appFilter === "PROTECTED" && !(app.is_critical || app.is_protected)) return false;
    if (state.appCategoryFilter !== "ALL" && app.category !== state.appCategoryFilter) {
      return false;
    }

    if (q) {
      const hay = `${app.name} ${app.publisher || ""} ${app.version || ""} ${app.category || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function updateSelectedAppsCount() {
  document.getElementById("selected-apps-count").textContent = String(
    state.selectedAppIds.size
  );
  document.getElementById("btn-uninstall-selected").disabled =
    state.selectedAppIds.size === 0;
}

function refreshAppsTable() {
  const filtered = getFilteredApps();
  const groupedWrap = document.getElementById("apps-grouped-container");
  const flatWrap = document.getElementById("apps-flat-container");
  if (state.appViewMode === "grouped") {
    groupedWrap.classList.remove("hidden");
    flatWrap.classList.add("hidden");
    groupedWrap.innerHTML = renderAppCategories(filtered, state.selectedAppIds);
  } else {
    groupedWrap.classList.add("hidden");
    flatWrap.classList.remove("hidden");
    document.getElementById("apps-table-body").innerHTML = renderAppRows(
      filtered,
      state.selectedAppIds
    );
  }
  updateSelectedAppsCount();
}

async function scanApps(forceRefresh = true) {
  const btn = document.getElementById("btn-scan-apps");
  const includeSystem = Boolean(
    document.getElementById("chk-include-system")?.checked
  );
  btn.disabled = true;
  btn.textContent = "Escaneando...";
  try {
    const apps = await bridge.scanInstalledApps(includeSystem, forceRefresh);
    state.apps = apps;
    state.selectedAppIds.clear();
    refreshAppsTable();
    showToast(`${apps.length} aplicaciones cargadas (enriqueciendo en segundo plano...).`, "info");
  } catch (err) {
    showToast(`Error escaneando aplicaciones: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Escanear Programas";
  }
}

function openProgressModal(title, total) {
  const root = document.getElementById("modal-root");
  root.className = "modal-backdrop";
  root.innerHTML = `
    <div class="modal-card" role="dialog" aria-modal="true">
      <div class="card-header" style="margin-bottom: 0;">
        <div class="card-title">
          <span>${escapeHtml(title)}</span>
        </div>
        <span id="modal-counter" class="mono">0 / ${total}</span>
      </div>
      <div class="progress-track">
        <div id="modal-progress-fill" class="progress-fill" style="width: 0%;"></div>
      </div>
      <div id="modal-current-target" class="kpi-sub">Iniciando cola de ejecución...</div>
      <div id="modal-log" class="modal-log"></div>
      <div id="modal-rescue-card" class="modal-rescue-card hidden">
        <div class="modal-rescue-info">
          <strong>Modo de Rescate: Purga Forzada disponible</strong>
          <p id="modal-rescue-text" class="kpi-sub"></p>
        </div>
        <button id="btn-force-purge" class="btn btn-danger" type="button">Forzar Purga de Residuos</button>
      </div>
      <div class="toolbar-group" style="justify-content: flex-end;">
        <button id="btn-skip-current" class="btn" type="button">Saltar actual</button>
        <button id="btn-cancel-batch" class="btn btn-danger" type="button">Cancelar todo</button>
        <button id="btn-close-modal" class="btn btn-gold hidden" type="button">Cerrar</button>
      </div>
    </div>
  `;
  document.getElementById("btn-skip-current").addEventListener("click", async (e) => {
    const skipBtn = e.currentTarget;
    skipBtn.disabled = true;
    skipBtn.textContent = "Saltando...";
    const target = document.getElementById("modal-current-target");
    if (target) {
      target.textContent = "Omitiendo aplicación actual y continuando cola...";
    }
    try {
      await bridge.skipCurrent();
    } catch (err) {
      showToast(`Error al saltar aplicación: ${err.message}`, "error");
      skipBtn.disabled = false;
      skipBtn.textContent = "Saltar actual";
    }
  });
  document.getElementById("btn-cancel-batch").addEventListener("click", async (e) => {
    const cancelBtn = e.currentTarget;
    const skipBtn = document.getElementById("btn-skip-current");
    cancelBtn.disabled = true;
    cancelBtn.textContent = "Cancelando...";
    if (skipBtn) skipBtn.disabled = true;
    const target = document.getElementById("modal-current-target");
    if (target) {
      target.textContent = "Cancelando todo y deteniendo subproceso activo...";
    }
    try {
      await bridge.cancelBatch();
    } catch (err) {
      showToast(`Error al cancelar todo: ${err.message}`, "error");
      cancelBtn.disabled = false;
      cancelBtn.textContent = "Cancelar todo";
      if (skipBtn) skipBtn.disabled = false;
    }
  });
  document.getElementById("btn-close-modal").addEventListener("click", () => {
    root.className = "hidden";
    root.innerHTML = "";
  });
}

function openCriticalWarningModal(criticalApps, onConfirm) {
  const root = document.getElementById("modal-root");
  root.className = "modal-backdrop";
  const listHtml = criticalApps
    .map(
      (app) =>
        `<div>• <strong>${escapeHtml(app.name)}</strong> <span class="mono">(${escapeHtml(app.category || "Sistema")})</span></div>`
    )
    .join("");

  root.innerHTML = `
    <div class="modal-card modal-danger-card" role="dialog" aria-modal="true">
      <div class="card-header" style="margin-bottom: 0;">
        <div class="card-title" style="color: #EF4444;">
          <span>ADVERTENCIA CRÍTICA DE PELIGRO</span>
        </div>
      </div>
      <div class="danger-alert-box">
        Estás a punto de desinstalar componentes esenciales del sistema o librerías compartidas. Eliminar estos elementos puede provocar que aplicaciones dejen de abrir o dejar tu equipo inutilizable.
      </div>
      <div class="danger-list">${listHtml}</div>
      <label class="switch-label" style="color: #FCA5A5;">
        <input id="chk-confirm-critical" class="checkbox" type="checkbox">
        <span>Entiendo el riesgo y deseo continuar bajo mi responsabilidad</span>
      </label>
      <div class="toolbar-group" style="justify-content: flex-end;">
        <button id="btn-cancel-critical-modal" class="btn" type="button">Cancelar</button>
        <button id="btn-confirm-critical-uninstall" class="btn btn-danger" type="button" disabled>Desinstalar de todas formas</button>
      </div>
    </div>
  `;

  const confirmChk = document.getElementById("chk-confirm-critical");
  const confirmBtn = document.getElementById("btn-confirm-critical-uninstall");
  confirmChk.addEventListener("change", () => {
    confirmBtn.disabled = !confirmChk.checked;
  });
  document.getElementById("btn-cancel-critical-modal").addEventListener("click", () => {
    root.className = "hidden";
    root.innerHTML = "";
  });
  confirmBtn.addEventListener("click", () => {
    onConfirm();
  });
}

async function executeBatchUninstall(ids, createRP, cleanResidues, allowCritical) {
  openProgressModal("Desinstalación Silenciosa en Lote", ids.length);
  try {
    await bridge.uninstallBatch(ids, createRP, cleanResidues, allowCritical);
  } catch (err) {
    showToast(`No se pudo iniciar la desinstalación: ${err.message}`, "error");
    document.getElementById("btn-close-modal")?.classList.remove("hidden");
  }
}

async function startBatchUninstall() {
  const ids = Array.from(state.selectedAppIds);
  if (ids.length === 0) return;

  const createRP = document.getElementById("chk-restore-point").checked;
  const cleanResidues = document.getElementById("chk-clean-residues").checked;

  const selectedSet = new Set(ids);
  const criticalApps = state.apps.filter(
    (app) => selectedSet.has(app.id) && (app.is_critical || app.is_protected)
  );
  if (criticalApps.length > 0) {
    openCriticalWarningModal(criticalApps, () =>
      executeBatchUninstall(ids, createRP, cleanResidues, true)
    );
    return;
  }

  await executeBatchUninstall(ids, createRP, cleanResidues, false);
}

function switchStorageTab(tabName) {
  state.storageTab = tabName;
  state.selectedStoragePaths.clear();
  updateStorageSelectionCount();

  document.querySelectorAll("#storage-tabs .pill-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.getElementById("heavy-threshold-wrap").classList.toggle("hidden", tabName !== "heavy");
  document.getElementById("stale-days-wrap").classList.toggle("hidden", tabName !== "stale-dev");
  document.getElementById("tab-panel-heavy").classList.toggle("hidden", tabName !== "heavy");
  document.getElementById("tab-panel-duplicates").classList.toggle("hidden", tabName !== "duplicates");
  document.getElementById("tab-panel-deep-caches").classList.toggle("hidden", tabName !== "deep-caches");
  document.getElementById("tab-panel-stale-dev").classList.toggle("hidden", tabName !== "stale-dev");
}

function updateDeepCacheSelection() {
  const btn = document.getElementById("btn-clean-deep-caches");
  if (btn) btn.disabled = state.selectedDeepCacheIds.size === 0;
}

function updateStorageSelectionCount() {
  const count = state.selectedStoragePaths.size;
  document.getElementById("selected-storage-count").textContent = String(count);
  document.getElementById("btn-delete-storage-selected").disabled = count === 0;
}

async function runStorageScan(forceRefresh = true) {
  const btn = document.getElementById("btn-run-storage-scan");
  const customPath = document.getElementById("storage-custom-path").value.trim() || null;
  btn.disabled = true;
  btn.textContent = "Escaneando...";
  state.selectedStoragePaths.clear();
  updateStorageSelectionCount();

  try {
    if (state.storageTab === "heavy") {
      const minMb = Number(document.getElementById("select-heavy-threshold").value || 500);
      const res = await bridge.scanHeavyFiles(minMb, customPath);
      state.heavyItems = res.items || [];
      document.getElementById("heavy-table-body").innerHTML = renderHeavyRows(
        state.heavyItems,
        state.selectedStoragePaths
      );
      showToast(
        `Archivos pesados: ${res.total_files} encontrados (${formatBytes(res.total_bytes)}).`,
        "info"
      );
    } else if (state.storageTab === "duplicates") {
      const res = await bridge.scanDuplicates(customPath);
      state.duplicateGroups = res.groups || [];
      state.dupVisibleLimit = 50;
      document.getElementById("dup-summary-label").textContent =
        `${res.groups_found} grupos · Desperdicio recuperable: ${formatBytes(res.total_wasted_bytes)}`;
      document.getElementById("duplicates-list").innerHTML = renderDuplicateGroups(
        state.duplicateGroups,
        state.selectedStoragePaths,
        state.dupVisibleLimit
      );
      document.getElementById("btn-select-dup-copies").disabled =
        state.duplicateGroups.length === 0;
      showToast(
        `Duplicados: ${res.groups_found} grupos (${formatBytes(res.total_wasted_bytes)} recuperables).`,
        "info"
      );
    } else if (state.storageTab === "deep-caches") {
      const res = await bridge.scanDeepCaches(forceRefresh);
      state.deepCacheCategories = res.categories || [];
      state.selectedDeepCacheIds.clear();
      state.deepCacheCategories.forEach((cat) => {
        if (Number(cat.bytes || 0) > 0) state.selectedDeepCacheIds.add(cat.id);
      });
      document.getElementById("deep-caches-table-body").innerHTML = renderDeepCacheRows(
        state.deepCacheCategories,
        state.selectedDeepCacheIds
      );
      updateDeepCacheSelection();
      showToast(
        `Cachés profundas: ${formatBytes(res.total_bytes)} detectados en ${res.duration_ms} ms.`,
        "info"
      );
    } else if (state.storageTab === "stale-dev") {
      const days = Number(document.getElementById("select-stale-days").value || 60);
      const res = await bridge.scanStaleDevEnvs(days, customPath);
      state.staleDevItems = res.items || [];
      document.getElementById("stale-dev-table-body").innerHTML = renderStaleDevRows(
        state.staleDevItems,
        state.selectedStoragePaths
      );
      showToast(
        `Entornos inactivos (${days}+ días): ${res.total_envs} encontrados (${formatBytes(res.total_bytes)}).`,
        "info"
      );
    }
  } catch (err) {
    showToast(`Error en escaneo de almacenamiento: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Iniciar Escaneo";
  }
}

function openDeleteProgressModal(total, modeLabel) {
  const root = document.getElementById("modal-root");
  root.className = "modal-backdrop";
  root.innerHTML = `
    <div class="modal-card" role="dialog" aria-modal="true">
      <div class="card-header" style="margin-bottom: 0;">
        <div class="card-title">
          <span>Eliminación Rápida (${escapeHtml(modeLabel)})</span>
        </div>
        <span id="del-progress-pct" class="mono">0%</span>
      </div>
      <div class="progress-track">
        <div id="del-progress-fill" class="progress-fill" style="width: 0%;"></div>
      </div>
      <div id="del-progress-counter" class="kpi-sub">Eliminando 0 / ${total} archivos · 0 B liberados</div>
      <div id="del-current-file" class="delete-current-file" title="">Preparando archivos...</div>
      <div class="toolbar-group" style="justify-content: flex-end;">
        <button id="btn-close-del-modal" class="btn btn-gold hidden" type="button">Cerrar</button>
      </div>
    </div>
  `;
  document.getElementById("btn-close-del-modal").addEventListener("click", () => {
    root.className = "hidden";
    root.innerHTML = "";
  });
}

async function runBulkDeleteWithProgress(paths, permanent, moduleName, onFinished) {
  const modeLabel = permanent ? "Borrado Permanente" : "Papelera de Reciclaje";
  openDeleteProgressModal(paths.length, modeLabel);

  const startRes = await bridge.startBulkDelete(paths, permanent, moduleName);
  if (!startRes.started) {
    throw new Error(startRes.error || "No se pudo iniciar la eliminación.");
  }

  await new Promise((resolve) => {
    const timer = setInterval(async () => {
      try {
        const prog = await bridge.getDeleteProgress();
        const total = Math.max(1, Number(prog.total || paths.length));
        const processed = Math.min(total, Number(prog.processed || 0));
        const pct = prog.running ? Math.round((processed / total) * 100) : 100;

        const pctEl = document.getElementById("del-progress-pct");
        const fillEl = document.getElementById("del-progress-fill");
        const counterEl = document.getElementById("del-progress-counter");
        const fileEl = document.getElementById("del-current-file");
        const closeBtn = document.getElementById("btn-close-del-modal");

        if (pctEl) pctEl.textContent = `${pct}%`;
        if (fillEl) fillEl.style.width = `${pct}%`;
        if (counterEl) {
          counterEl.textContent = `Eliminando ${processed} / ${total} archivos · ${formatBytes(prog.bytes_freed)} liberados`;
        }
        if (fileEl && prog.current_file) {
          fileEl.textContent = prog.current_file;
          fileEl.title = prog.current_file;
        }

        if (!prog.running) {
          clearInterval(timer);
          if (closeBtn) closeBtn.classList.remove("hidden");
          showToast(
            `Eliminación completada: ${processed} elementos (${formatBytes(prog.bytes_freed)} liberados).`,
            prog.errors > 0 ? "info" : "success"
          );
          if (typeof onFinished === "function") await onFinished();
          const root = document.getElementById("modal-root");
          if (root) {
            root.className = "hidden";
            root.innerHTML = "";
          }
          resolve();
        }
      } catch (err) {
        clearInterval(timer);
        showToast(`Error consultando progreso: ${err.message}`, "error");
        resolve();
      }
    }, 250);
  });
}

async function deleteSelectedStorage() {
  const paths = Array.from(state.selectedStoragePaths);
  if (paths.length === 0) return;

  const isStaleDev = state.storageTab === "stale-dev";
  const permanent = isStaleDev || document.getElementById("chk-permanent-delete").checked;
  if (permanent) {
    const confirmed = window.confirm(
      `ATENCIÓN: Estás por eliminar permanentemente ${paths.length} elemento(s) sin pasar por la Papelera de Reciclaje. ¿Deseas continuar?`
    );
    if (!confirmed) return;
  }

  try {
    await runBulkDeleteWithProgress(
      paths,
      permanent,
      isStaleDev ? "stale_dev" : state.storageTab,
      async () => {
        await runStorageScan(true);
        await loadOverview();
      }
    );
  } catch (err) {
    showToast(`Error eliminando archivos: ${err.message}`, "error");
    document.getElementById("btn-close-del-modal")?.classList.remove("hidden");
  }
}

async function loadAuditLogs() {
  const actionType = document.getElementById("audit-action-filter").value || null;
  const status = document.getElementById("audit-status-filter").value || null;
  try {
    const res = await bridge.getAuditLogs(150, actionType, status);
    document.getElementById("audit-table-body").innerHTML = renderAuditRows(res.logs);
  } catch (err) {
    showToast(`Error cargando auditoría: ${err.message}`, "error");
  }
}

function wireEvents() {
  // Sidebar navigation
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.getElementById("btn-refresh-overview").addEventListener("click", async () => {
    await loadOverview();
    if (state.currentView === "uninstaller") {
      await scanApps(true);
    }
  });
  document.getElementById("btn-scan-temp").addEventListener("click", () => scanTemp(true));
  document.getElementById("btn-clean-temp").addEventListener("click", cleanTemp);

  document.getElementById("btn-goto-heavy").addEventListener("click", () => {
    switchView("storage");
    switchStorageTab("heavy");
  });
  document.getElementById("btn-goto-duplicates").addEventListener("click", () => {
    switchView("storage");
    switchStorageTab("duplicates");
  });

  document.getElementById("btn-manual-restore-point").addEventListener("click", async () => {
    const btn = document.getElementById("btn-manual-restore-point");
    btn.disabled = true;
    try {
      const res = await bridge.createRestorePoint("Purge Manual Restore Point");
      showToast(res.message, res.success ? "success" : "error");
      await loadOverview();
    } catch (err) {
      showToast(`Error creando punto de restauración: ${err.message}`, "error");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("btn-empty-recycle-bin").addEventListener("click", async () => {
    const confirmed = window.confirm(
      "ATENCIÓN: Estás por vaciar definitivamente la Papelera de Reciclaje de Windows. Esta acción no se puede deshacer.\n\n¿Deseas continuar?"
    );
    if (!confirmed) return;

    const btn = document.getElementById("btn-empty-recycle-bin");
    btn.disabled = true;
    btn.textContent = "Vaciando...";
    try {
      const res = await bridge.emptyRecycleBin();
      showToast(
        res.success
          ? `Papelera vaciada: ${formatBytes(res.bytes_freed)} liberados definitivamente.`
          : res.message,
        res.success ? "success" : "error"
      );
      await loadOverview();
    } catch (err) {
      showToast(`Error vaciando Papelera: ${err.message}`, "error");
    } finally {
      btn.textContent = "Liberar Espacio Definitivo (Vaciar Papelera)";
    }
  });

  // Uninstaller view
  document.getElementById("btn-scan-apps").addEventListener("click", () => scanApps(true));
  document.getElementById("chk-include-system").addEventListener("change", () => scanApps(true));
  document.getElementById("btn-uninstall-selected").addEventListener("click", startBatchUninstall);
  document.getElementById("app-search-input").addEventListener("input", (e) => {
    state.appSearch = e.target.value;
    refreshAppsTable();
  });

  document.querySelectorAll("#app-view-mode .pill-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#app-view-mode .pill-btn").forEach((b) =>
        b.classList.remove("active")
      );
      btn.classList.add("active");
      state.appViewMode = btn.dataset.mode;
      refreshAppsTable();
    });
  });

  document.getElementById("app-category-filter").addEventListener("change", (e) => {
    state.appCategoryFilter = e.target.value;
    refreshAppsTable();
  });

  document.querySelectorAll("#app-source-filters .pill-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#app-source-filters .pill-btn").forEach((b) =>
        b.classList.remove("active")
      );
      btn.classList.add("active");
      state.appFilter = btn.dataset.filter;
      refreshAppsTable();
    });
  });

  document.getElementById("chk-select-all-apps").addEventListener("change", (e) => {
    const filtered = getFilteredApps();
    if (e.target.checked) {
      filtered.forEach((app) => {
        if (!(app.is_critical || app.is_protected)) state.selectedAppIds.add(app.id);
      });
    } else {
      filtered.forEach((app) => state.selectedAppIds.delete(app.id));
    }
    refreshAppsTable();
  });

  document.getElementById("view-uninstaller").addEventListener("change", (e) => {
    if (e.target.classList.contains("group-select-chk")) {
      const cat = e.target.dataset.category;
      const filtered = getFilteredApps().filter((a) => (a.category || "General / Otros") === cat);
      if (e.target.checked) {
        filtered.forEach((a) => state.selectedAppIds.add(a.id));
      } else {
        filtered.forEach((a) => state.selectedAppIds.delete(a.id));
      }
      refreshAppsTable();
      return;
    }
    if (!e.target.classList.contains("app-select-chk")) return;
    const id = e.target.dataset.appId;
    if (e.target.checked) {
      state.selectedAppIds.add(id);
    } else {
      state.selectedAppIds.delete(id);
    }
    updateSelectedAppsCount();
  });

  // Storage & Duplicates view
  document.querySelectorAll("#storage-tabs .pill-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchStorageTab(btn.dataset.tab));
  });

  document.getElementById("btn-browse-folder").addEventListener("click", async () => {
    try {
      const folder = await bridge.browseFolder();
      if (folder) {
        document.getElementById("storage-custom-path").value = folder;
      }
    } catch (err) {
      showToast(`No se pudo abrir el selector: ${err.message}`, "error");
    }
  });

  document.getElementById("btn-run-storage-scan").addEventListener("click", () => runStorageScan(true));
  document
    .getElementById("btn-delete-storage-selected")
    .addEventListener("click", deleteSelectedStorage);

  document.getElementById("btn-select-dup-copies").addEventListener("click", () => {
    state.selectedStoragePaths.clear();
    state.duplicateGroups.forEach((group) => {
      (group.files || []).slice(1).forEach((file) => state.selectedStoragePaths.add(file.path));
    });
    document.getElementById("duplicates-list").innerHTML = renderDuplicateGroups(
      state.duplicateGroups,
      state.selectedStoragePaths,
      state.dupVisibleLimit
    );
    updateStorageSelectionCount();
  });

  document.getElementById("duplicates-list").addEventListener("click", async (e) => {
    const loadBtn = e.target.closest("#btn-load-more-dups");
    if (loadBtn) {
      state.dupVisibleLimit += 50;
      document.getElementById("duplicates-list").innerHTML = renderDuplicateGroups(
        state.duplicateGroups,
        state.selectedStoragePaths,
        state.dupVisibleLimit
      );
      return;
    }
    const openBtn = e.target.closest(".btn-open-location");
    if (openBtn) {
      const targetPath = openBtn.dataset.path;
      if (targetPath) {
        try {
          await bridge.openInExplorer(targetPath);
        } catch (err) {
          showToast(`No se pudo abrir la ubicación: ${err.message}`, "error");
        }
      }
    }
  });

  document.getElementById("view-storage").addEventListener("change", (e) => {
    if (e.target.classList.contains("deep-cache-chk")) {
      const cid = e.target.dataset.cacheId;
      if (e.target.checked) {
        state.selectedDeepCacheIds.add(cid);
      } else {
        state.selectedDeepCacheIds.delete(cid);
      }
      updateDeepCacheSelection();
      return;
    }
    if (!e.target.classList.contains("storage-select-chk")) return;
    const path = e.target.dataset.path;
    if (e.target.checked) {
      state.selectedStoragePaths.add(path);
    } else {
      state.selectedStoragePaths.delete(path);
    }
    updateStorageSelectionCount();
  });

  document.getElementById("btn-clean-deep-caches").addEventListener("click", async () => {
    const ids = Array.from(state.selectedDeepCacheIds);
    if (ids.length === 0) return;

    const btn = document.getElementById("btn-clean-deep-caches");
    btn.disabled = true;
    btn.textContent = "Limpiando...";
    try {
      const res = await bridge.cleanDeepCaches(ids);
      showToast(
        `Cachés profundas enviadas a la Papelera (${formatBytes(res.total_bytes_freed)}).`,
        res.failed > 0 ? "info" : "success"
      );
      await runStorageScan();
      await loadOverview();
    } catch (err) {
      showToast(`Error limpiando cachés profundas: ${err.message}`, "error");
    } finally {
      btn.textContent = "Limpiar Seleccionadas (Papelera)";
      updateDeepCacheSelection();
    }
  });

  document.getElementById("btn-run-dism").addEventListener("click", async () => {
    const btn = document.getElementById("btn-run-dism");
    const statusText = document.getElementById("dism-status-text");
    const fill = document.getElementById("dism-progress-fill");
    btn.disabled = true;
    btn.textContent = "Ejecutando DISM...";
    if (fill) fill.style.width = "5%";
    if (statusText) statusText.textContent = "Iniciando limpieza WinSxS...";
    try {
      await bridge.runDismCleanup();
    } catch (err) {
      showToast(`Error iniciando DISM: ${err.message}`, "error");
      btn.disabled = false;
      btn.textContent = "Optimizar WinSxS (DISM)";
    }
  });

  // Audit view
  document.getElementById("btn-refresh-audit").addEventListener("click", loadAuditLogs);
  document.getElementById("audit-action-filter").addEventListener("change", loadAuditLogs);
  document.getElementById("audit-status-filter").addEventListener("change", loadAuditLogs);

  // Real-time Python -> JS events
  bridge.onProgress((detail) => {
    if (detail.module === "dism") {
      const fill = document.getElementById("dism-progress-fill");
      const statusText = document.getElementById("dism-status-text");
      const pct = Math.min(100, Math.max(0, Number(detail.current || 0)));
      if (fill) fill.style.width = `${pct}%`;
      if (statusText) statusText.textContent = `${pct}% — ${detail.target || ""}`;
      return;
    }
    if (detail.module !== "uninstaller") return;
    const counter = document.getElementById("modal-counter");
    const fill = document.getElementById("modal-progress-fill");
    const target = document.getElementById("modal-current-target");
    const log = document.getElementById("modal-log");
    if (!counter || !fill || !target || !log) return;

    const pct = detail.total > 0 ? Math.round((detail.current / detail.total) * 100) : 0;
    counter.textContent = `${detail.current} / ${detail.total}`;
    fill.style.width = `${pct}%`;
    target.textContent = `${detail.status}: ${detail.target}`;

    const skipBtn = document.getElementById("btn-skip-current");
    if (skipBtn && detail.status === "UNINSTALLING") {
      skipBtn.disabled = false;
      skipBtn.textContent = "Saltar actual";
    }

    const entry = document.createElement("div");
    if (detail.status === "TIMEOUT") {
      entry.style.color = "var(--accent-gold)";
      entry.textContent = `[TIMEOUT] ${detail.target} (requiere desinstalación manual)`;
    } else {
      entry.textContent = `[${detail.status}] ${detail.target}`;
    }
    log.appendChild(entry);
    log.scrollTop = log.scrollHeight;
  });

  bridge.onBatchComplete(async (summary) => {
    const skipBtn = document.getElementById("btn-skip-current");
    const cancelBtn = document.getElementById("btn-cancel-batch");
    const closeBtn = document.getElementById("btn-close-modal");
    const target = document.getElementById("modal-current-target");
    const log = document.getElementById("modal-log");
    if (skipBtn) skipBtn.classList.add("hidden");
    if (cancelBtn) cancelBtn.classList.add("hidden");
    if (target) {
      const prefix = summary.cancelled ? "Cola cancelada" : "Completado";
      const skippedText = summary.skipped > 0 ? `, ${summary.skipped} omitidos` : "";
      const timeoutText = summary.timed_out > 0 ? `, ${summary.timed_out} timeout` : "";
      target.textContent = `${prefix}: ${summary.succeeded} exitosos, ${summary.failed} fallidos, ${summary.blocked} bloqueados${skippedText}${timeoutText} (${formatBytes(summary.total_bytes_freed)} liberados).`;
    }
    if (log && Array.isArray(summary.results)) {
      summary.results.forEach((item) => {
        if (item.status === "FAILED" && item.error_message) {
          const errLine = document.createElement("div");
          errLine.style.color = "var(--accent-danger, #F87171)";
          const rc = item.return_code !== null && item.return_code !== undefined ? ` (exit ${item.return_code})` : "";
          errLine.textContent = `[ERROR] ${item.app_name}${rc}: ${item.error_message}`;
          log.appendChild(errLine);
        }
        if (item.residues_removed && item.residues_removed.length > 0) {
          const line = document.createElement("div");
          line.style.color = "var(--accent-cyan)";
          line.textContent = `[RESIDUOS] ${item.app_name}: ${item.residues_removed.length} carpeta(s) movidas a Papelera.`;
          log.appendChild(line);
        }
      });
    }
    if (closeBtn) closeBtn.classList.remove("hidden");

    const rescueCard = document.getElementById("modal-rescue-card");
    const rescueText = document.getElementById("modal-rescue-text");
    const forcePurgeBtn = document.getElementById("btn-force-purge");
    const candidates = Array.isArray(summary.force_purge_candidates)
      ? summary.force_purge_candidates
      : [];

    if (rescueCard && rescueText && forcePurgeBtn && candidates.length > 0) {
      const names = candidates.map((c) => c.app_name).join(", ");
      const recoverable = formatBytes(summary.recoverable_bytes_on_failed || 0);
      rescueText.textContent = `${candidates.length} aplicación(es) fallida(s) (${names}) tienen ${recoverable} recuperables en disco. Se enviarán a la Papelera de Reciclaje y se limpiará su entrada huérfana del Registro.`;
      rescueCard.classList.remove("hidden");

      forcePurgeBtn.onclick = async () => {
        const confirmed = window.confirm(
          `ATENCIÓN: Estás por ejecutar Purga Forzada sobre ${candidates.length} aplicación(es) (${names}).\n\nSe moverán ${recoverable} (carpeta de instalación y residuos en AppData/ProgramData) a la Papelera de Reciclaje y se eliminará su entrada huérfana del Registro.\n\n¿Deseas continuar?`
        );
        if (!confirmed) return;

        forcePurgeBtn.disabled = true;
        forcePurgeBtn.textContent = "Purgando...";
        try {
          const ids = candidates.map((c) => c.app_id).filter(Boolean);
          const purgeRes = await bridge.forcePurgeApp(ids);
          if (log && Array.isArray(purgeRes.results)) {
            purgeRes.results.forEach((item) => {
              const line = document.createElement("div");
              if (item.status === "SUCCESS") {
                line.style.color = "var(--accent-cyan)";
                line.textContent = `[FORCE_PURGE] ${item.app_name}: ${formatBytes(item.bytes_freed)} enviados a la Papelera.`;
              } else {
                line.style.color = "var(--accent-danger, #F87171)";
                line.textContent = `[FORCE_PURGE ${item.status}] ${item.app_name}: ${item.error_message || "No completado"}`;
              }
              log.appendChild(line);
            });
            log.scrollTop = log.scrollHeight;
          }
          if (purgeRes.blocked > 0) {
            showToast(
              "Algunas aplicaciones tienen procesos activos. Ciérralos primero y vuelve a intentar.",
              "error"
            );
            forcePurgeBtn.disabled = false;
            forcePurgeBtn.textContent = "Forzar Purga de Residuos";
          } else {
            rescueCard.classList.add("hidden");
            showToast(
              `Purga forzada completada: ${purgeRes.succeeded} limpiadas (${formatBytes(purgeRes.total_bytes_freed)} a Papelera).`,
              "success"
            );
          }
          await scanApps();
          await loadOverview();
        } catch (err) {
          showToast(`Error en purga forzada: ${err.message}`, "error");
          forcePurgeBtn.disabled = false;
          forcePurgeBtn.textContent = "Forzar Purga de Residuos";
        }
      };
    }

    await scanApps();
    await loadOverview();
  });

  bridge.onDismComplete(async (res) => {
    const btn = document.getElementById("btn-run-dism");
    const fill = document.getElementById("dism-progress-fill");
    const statusText = document.getElementById("dism-status-text");
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Optimizar WinSxS (DISM)";
    }
    if (fill) fill.style.width = res.success ? "100%" : "0%";
    if (statusText) statusText.textContent = res.message || "Finalizado.";
    showToast(res.message || "DISM finalizado.", res.success ? "success" : "error");
    await loadOverview();
  });

  bridge.onAppsEnriched((detail) => {
    if (!detail || !Array.isArray(detail.apps)) return;
    state.apps = detail.apps;
    const validIds = new Set(state.apps.map((a) => a.id));
    for (const id of Array.from(state.selectedAppIds)) {
      if (!validIds.has(id)) state.selectedAppIds.delete(id);
    }
    refreshAppsTable();
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  wireEvents();
  await waitForBridge();
  await loadOverview();
});
