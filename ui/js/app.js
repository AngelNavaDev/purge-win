/**
 * Global SPA controller, state management, and event wiring for Purge v1.0.
 */

import { bridge, waitForBridge } from "./bridge_client.js";
import {
  escapeHtml,
  formatBytes,
  formatIsoDate,
  renderAppRows,
  renderAuditRows,
  renderDrives,
  renderDuplicateGroups,
  renderHeavyRows,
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
  appFilter: "ALL",
  appSearch: "",
  selectedAppIds: new Set(),
  storageTab: "heavy",
  heavyItems: [],
  duplicateGroups: [],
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
  } catch (err) {
    showToast(`Error cargando resumen: ${err.message}`, "error");
  }
}

async function scanTemp() {
  const btn = document.getElementById("btn-scan-temp");
  const cleanBtn = document.getElementById("btn-clean-temp");
  btn.disabled = true;
  btn.textContent = "Analizando...";
  try {
    const res = await bridge.scanTempFiles();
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
    if (state.appFilter === "PROTECTED" && !app.is_protected) return false;

    if (q) {
      const hay = `${app.name} ${app.publisher || ""} ${app.version || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function refreshAppsTable() {
  const filtered = getFilteredApps();
  document.getElementById("apps-table-body").innerHTML = renderAppRows(
    filtered,
    state.selectedAppIds
  );
  document.getElementById("selected-apps-count").textContent = String(
    state.selectedAppIds.size
  );
  document.getElementById("btn-uninstall-selected").disabled =
    state.selectedAppIds.size === 0;
}

async function scanApps() {
  const btn = document.getElementById("btn-scan-apps");
  btn.disabled = true;
  btn.textContent = "Escaneando...";
  try {
    const apps = await bridge.scanInstalledApps();
    state.apps = apps;
    state.selectedAppIds.clear();
    refreshAppsTable();
    showToast(`${apps.length} aplicaciones detectadas.`, "info");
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
      <div class="toolbar-group" style="justify-content: flex-end;">
        <button id="btn-close-modal" class="btn btn-gold hidden" type="button">Cerrar</button>
      </div>
    </div>
  `;
  document.getElementById("btn-close-modal").addEventListener("click", () => {
    root.className = "hidden";
    root.innerHTML = "";
  });
}

async function startBatchUninstall() {
  const ids = Array.from(state.selectedAppIds);
  if (ids.length === 0) return;

  const createRP = document.getElementById("chk-restore-point").checked;
  const cleanResidues = document.getElementById("chk-clean-residues").checked;

  openProgressModal("Desinstalación Silenciosa en Lote", ids.length);
  try {
    await bridge.uninstallBatch(ids, createRP, cleanResidues);
  } catch (err) {
    showToast(`No se pudo iniciar la desinstalación: ${err.message}`, "error");
    document.getElementById("btn-close-modal")?.classList.remove("hidden");
  }
}

function switchStorageTab(tabName) {
  state.storageTab = tabName;
  state.selectedStoragePaths.clear();
  updateStorageSelectionCount();

  document.querySelectorAll("#storage-tabs .pill-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.getElementById("heavy-threshold-wrap").classList.toggle("hidden", tabName !== "heavy");
  document.getElementById("tab-panel-heavy").classList.toggle("hidden", tabName !== "heavy");
  document.getElementById("tab-panel-duplicates").classList.toggle("hidden", tabName !== "duplicates");
}

function updateStorageSelectionCount() {
  const count = state.selectedStoragePaths.size;
  document.getElementById("selected-storage-count").textContent = String(count);
  document.getElementById("btn-delete-storage-selected").disabled = count === 0;
}

async function runStorageScan() {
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
    } else {
      const res = await bridge.scanDuplicates(customPath);
      state.duplicateGroups = res.groups || [];
      document.getElementById("dup-summary-label").textContent =
        `${res.groups_found} grupos · Desperdicio recuperable: ${formatBytes(res.total_wasted_bytes)}`;
      document.getElementById("duplicates-list").innerHTML = renderDuplicateGroups(
        state.duplicateGroups,
        state.selectedStoragePaths
      );
      document.getElementById("btn-select-dup-copies").disabled =
        state.duplicateGroups.length === 0;
      showToast(
        `Duplicados: ${res.groups_found} grupos (${formatBytes(res.total_wasted_bytes)} recuperables).`,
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

async function deleteSelectedStorage() {
  const paths = Array.from(state.selectedStoragePaths);
  if (paths.length === 0) return;

  const permanent = document.getElementById("chk-permanent-delete").checked;
  if (permanent) {
    const confirmed = window.confirm(
      `ATENCIÓN: Estás por eliminar permanentemente ${paths.length} archivo(s) sin pasar por la Papelera de Reciclaje. ¿Deseas continuar?`
    );
    if (!confirmed) return;
  }

  try {
    const res = await bridge.deleteFiles(paths, state.storageTab, permanent);
    showToast(
      `Eliminados: ${res.succeeded} (${formatBytes(res.total_bytes_freed)} liberados).`,
      res.failed > 0 ? "info" : "success"
    );
    await runStorageScan();
    await loadOverview();
  } catch (err) {
    showToast(`Error eliminando archivos: ${err.message}`, "error");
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

  document.getElementById("btn-refresh-overview").addEventListener("click", loadOverview);
  document.getElementById("btn-scan-temp").addEventListener("click", scanTemp);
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

  // Uninstaller view
  document.getElementById("btn-scan-apps").addEventListener("click", scanApps);
  document.getElementById("btn-uninstall-selected").addEventListener("click", startBatchUninstall);
  document.getElementById("app-search-input").addEventListener("input", (e) => {
    state.appSearch = e.target.value;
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
        if (!app.is_protected) state.selectedAppIds.add(app.id);
      });
    } else {
      filtered.forEach((app) => state.selectedAppIds.delete(app.id));
    }
    refreshAppsTable();
  });

  document.getElementById("apps-table-body").addEventListener("change", (e) => {
    if (!e.target.classList.contains("app-select-chk")) return;
    const id = e.target.dataset.appId;
    if (e.target.checked) {
      state.selectedAppIds.add(id);
    } else {
      state.selectedAppIds.delete(id);
    }
    document.getElementById("selected-apps-count").textContent = String(
      state.selectedAppIds.size
    );
    document.getElementById("btn-uninstall-selected").disabled =
      state.selectedAppIds.size === 0;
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

  document.getElementById("btn-run-storage-scan").addEventListener("click", runStorageScan);
  document
    .getElementById("btn-delete-storage-selected")
    .addEventListener("click", deleteSelectedStorage);

  document.getElementById("btn-select-dup-copies").addEventListener("click", () => {
    state.selectedStoragePaths.clear();
    state.duplicateGroups.forEach((group) => {
      group.files.slice(1).forEach((file) => state.selectedStoragePaths.add(file.path));
    });
    document.getElementById("duplicates-list").innerHTML = renderDuplicateGroups(
      state.duplicateGroups,
      state.selectedStoragePaths
    );
    updateStorageSelectionCount();
  });

  document.getElementById("view-storage").addEventListener("change", (e) => {
    if (!e.target.classList.contains("storage-select-chk")) return;
    const path = e.target.dataset.path;
    if (e.target.checked) {
      state.selectedStoragePaths.add(path);
    } else {
      state.selectedStoragePaths.delete(path);
    }
    updateStorageSelectionCount();
  });

  // Audit view
  document.getElementById("btn-refresh-audit").addEventListener("click", loadAuditLogs);
  document.getElementById("audit-action-filter").addEventListener("change", loadAuditLogs);
  document.getElementById("audit-status-filter").addEventListener("change", loadAuditLogs);

  // Real-time Python -> JS events
  bridge.onProgress((detail) => {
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

    const entry = document.createElement("div");
    entry.textContent = `[${detail.status}] ${detail.target}`;
    log.appendChild(entry);
    log.scrollTop = log.scrollHeight;
  });

  bridge.onBatchComplete(async (summary) => {
    const closeBtn = document.getElementById("btn-close-modal");
    const target = document.getElementById("modal-current-target");
    const log = document.getElementById("modal-log");
    if (target) {
      target.textContent = `Completado: ${summary.succeeded} exitosos, ${summary.failed} fallidos, ${summary.blocked} bloqueados (${formatBytes(summary.total_bytes_freed)} liberados).`;
    }
    if (log && Array.isArray(summary.results)) {
      summary.results.forEach((item) => {
        if (item.residues_removed && item.residues_removed.length > 0) {
          const line = document.createElement("div");
          line.style.color = "var(--accent-cyan)";
          line.textContent = `[RESIDUOS] ${item.app_name}: ${item.residues_removed.length} carpeta(s) movidas a Papelera.`;
          log.appendChild(line);
        }
      });
    }
    if (closeBtn) closeBtn.classList.remove("hidden");

    await scanApps();
    await loadOverview();
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  wireEvents();
  await waitForBridge();
  await loadOverview();
});
