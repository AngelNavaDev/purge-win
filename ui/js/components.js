/**
 * Pure DOM rendering helpers and formatters for Purge UI.
 * Zero external libraries, zero emojis — inline SVGs only.
 */

export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function formatBytes(bytes) {
  const num = Number(bytes || 0);
  if (!Number.isFinite(num) || num <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(Math.floor(Math.log(num) / Math.log(1024)), units.length - 1);
  const val = num / Math.pow(1024, idx);
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`;
}

export function formatIsoDate(iso) {
  if (!iso) return "--";
  return String(iso).replace("T", " ").replace("+00:00", " UTC");
}

const SHIELD_SVG = `
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
    <path d="M12 2L4 6v6c0 5.25 3.4 10.15 8 11.5 4.6-1.35 8-6.25 8-11.5V6l-8-4z"/>
  </svg>
`;

export function renderDrives(drives) {
  if (!drives || drives.length === 0) {
    return `<div class="empty-state">No se detectaron unidades locales.</div>`;
  }
  return drives
    .map((drive) => {
      const pct = Math.min(100, Math.max(0, Number(drive.percent_used || 0)));
      const fillClass = pct >= 90 ? "critical" : pct >= 75 ? "warn" : "";
      return `
        <div class="drive-item">
          <div class="drive-meta">
            <span class="drive-name">${escapeHtml(drive.mountpoint)} (${escapeHtml(drive.fstype)})</span>
            <span class="drive-stats">${formatBytes(drive.free_bytes)} libres de ${formatBytes(drive.total_bytes)} (${pct.toFixed(1)}%)</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill ${fillClass}" style="width: ${pct}%"></div>
          </div>
        </div>
      `;
    })
    .join("");
}

export function renderTempBreakdown(categories) {
  if (!categories || categories.length === 0) {
    return `<div class="kpi-sub">Sin categorías analizadas todavía.</div>`;
  }
  return categories
    .slice(0, 5)
    .map(
      (cat) => `
      <div class="drive-item" style="padding: 8px 12px;">
        <div class="drive-meta" style="margin-bottom: 0;">
          <span class="drive-name">${escapeHtml(cat.category)}</span>
          <span class="drive-stats">${cat.count} archivos · ${formatBytes(cat.bytes)}</span>
        </div>
      </div>
    `
    )
    .join("");
}

export function renderAppRows(apps, selectedSet) {
  if (!apps || apps.length === 0) {
    return `<tr><td colspan="7"><div class="empty-state">No se encontraron aplicaciones con los filtros actuales.</div></td></tr>`;
  }

  return apps
    .map((app) => {
      const isCritical = Boolean(app.is_critical || app.is_protected);
      const checked = selectedSet.has(app.id) ? "checked" : "";
      const sourceBadge =
        app.source === "REGISTRY"
          ? `<span class="badge badge-registry">Registro</span>`
          : `<span class="badge badge-winget">${escapeHtml(app.source)}</span>`;

      const stateBadge = isCritical
        ? `<span class="badge badge-critical" title="Desinstalar este componente puede provocar fallos graves en Windows o en otros programas. ${escapeHtml(app.protection_reason || "")}">${SHIELD_SVG} RIESGO CRÍTICO: Componente del Sistema</span>`
        : `<span class="badge badge-success">Listo</span>`;

      const assistantBadge =
        !isCritical && app.requires_interaction
          ? `<span class="badge badge-assistant" title="Este instalador no soporta modo silencioso y abrirá la ventana del fabricante">Asistente</span>`
          : "";

      return `
        <tr class="${isCritical ? "row-critical" : ""}">
          <td>
            <input
              class="checkbox app-select-chk"
              type="checkbox"
              data-app-id="${escapeHtml(app.id)}"
              ${checked}
              aria-label="Seleccionar ${escapeHtml(app.name)}"
            >
          </td>
          <td><div class="app-name-cell"><strong class="${isCritical ? "app-title-critical" : ""}">${escapeHtml(app.name)}</strong>${assistantBadge}</div></td>
          <td class="path-cell">${escapeHtml(app.publisher || "Desconocido")}</td>
          <td class="mono">${escapeHtml(app.version || "--")}</td>
          <td>${sourceBadge}</td>
          <td class="mono">${app.estimated_size_bytes > 0 ? formatBytes(app.estimated_size_bytes) : "--"}</td>
          <td>${stateBadge}</td>
        </tr>
      `;
    })
    .join("");
}

export function renderAppCategories(apps, selectedSet) {
  if (!apps || apps.length === 0) {
    return `<div class="glass-card"><div class="empty-state">No se encontraron aplicaciones con los filtros actuales.</div></div>`;
  }

  const CRITICAL_CAT = "Sistema y Runtimes Críticos";
  const CATEGORY_ORDER = [
    "Edición y Multimedia",
    "Juegos y Gaming",
    "Desarrollo y Datos",
    "Navegadores y Social",
    "Productividad y Ofimática",
    "General / Otros",
    CRITICAL_CAT,
  ];

  const groups = new Map();
  apps.forEach((app) => {
    const cat = app.category || "General / Otros";
    if (!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(app);
  });

  const sortedCats = Array.from(groups.keys()).sort((a, b) => {
    const ia = CATEGORY_ORDER.indexOf(a);
    const ib = CATEGORY_ORDER.indexOf(b);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
  });

  return sortedCats
    .map((cat) => {
      const groupApps = groups.get(cat) || [];
      const totalBytes = groupApps.reduce(
        (sum, a) => sum + Number(a.estimated_size_bytes || 0),
        0
      );
      const isCriticalGroup = cat === CRITICAL_CAT;
      const allSelected =
        !isCriticalGroup &&
        groupApps.length > 0 &&
        groupApps.every((a) => selectedSet.has(a.id));

      const masterCheckbox = isCriticalGroup
        ? `<span class="badge badge-critical" title="Sin selección masiva para evitar desinstalaciones accidentales">Protección Activa</span>`
        : `<input class="checkbox group-select-chk" type="checkbox" data-category="${escapeHtml(cat)}" ${allSelected ? "checked" : ""} aria-label="Seleccionar categoría ${escapeHtml(cat)}">`;

      return `
        <details class="category-accordion ${isCriticalGroup ? "critical-group" : ""}" ${isCriticalGroup ? "" : "open"}>
          <summary class="category-accordion-header">
            <div class="category-accordion-left">
              ${masterCheckbox}
              <span class="${isCriticalGroup ? "app-title-critical" : ""}">${escapeHtml(cat)}</span>
              <span class="badge badge-registry">${groupApps.length}</span>
            </div>
            <div class="category-accordion-right">
              <span class="mono" style="color: var(--accent-cyan);">${formatBytes(totalBytes)}</span>
            </div>
          </summary>
          <div class="table-container" style="border: none; border-top: var(--glass-border); border-radius: 0;">
            <table class="data-table">
              <thead>
                <tr>
                  <th style="width: 40px;"></th>
                  <th>Aplicación</th>
                  <th>Publicador</th>
                  <th>Versión</th>
                  <th>Origen</th>
                  <th>Tamaño Est.</th>
                  <th>Estado</th>
                </tr>
              </thead>
              <tbody>
                ${renderAppRows(groupApps, selectedSet)}
              </tbody>
            </table>
          </div>
        </details>
      `;
    })
    .join("");
}

export function renderHeavyRows(items, selectedPaths) {
  if (!items || items.length === 0) {
    return `<tr><td colspan="6"><div class="empty-state">No se encontraron archivos que superen el umbral seleccionado.</div></td></tr>`;
  }
  return items
    .map((item) => {
      const checked = selectedPaths.has(item.path) ? "checked" : "";
      return `
        <tr>
          <td>
            <input
              class="checkbox storage-select-chk"
              type="checkbox"
              data-path="${escapeHtml(item.path)}"
              ${checked}
            >
          </td>
          <td><strong>${escapeHtml(item.name)}</strong></td>
          <td class="path-cell mono" title="${escapeHtml(item.path)}">${escapeHtml(item.path)}</td>
          <td class="mono">${escapeHtml(item.extension || "--")}</td>
          <td class="mono">${formatIsoDate(item.modified_at)}</td>
          <td class="mono" style="color: var(--accent-gold);">${formatBytes(item.size_bytes)}</td>
        </tr>
      `;
    })
    .join("");
}

export function renderDuplicateGroups(groups, selectedPaths, visibleLimit = 50) {
  if (!Array.isArray(groups) || groups.length === 0) {
    return `<div class="empty-state">No se detectaron archivos duplicados en las rutas analizadas.</div>`;
  }

  const sorted = [...groups].sort(
    (a, b) => Number(b.wasted_bytes || 0) - Number(a.wasted_bytes || 0)
  );
  const limit = Math.max(1, Number(visibleLimit || 50));
  const slice = sorted.slice(0, limit);

  const cardsHtml = slice
    .map((group, groupIdx) => {
      const files = Array.isArray(group.files) ? group.files : [];
      const groupSize = Number(group.size_bytes || 0);
      const repFile = files[0] || {};
      const repName = repFile.name || "Archivo duplicado";
      const repExt = repFile.extension || "archivo";
      const copyCount = group.count || files.length;

      const rows = files
        .map((file, idx) => {
          const checked = selectedPaths.has(file.path) ? "checked" : "";
          const badge =
            idx === 0
              ? `<span class="badge badge-original">ORIGINAL (Conservar)</span>`
              : `<span class="badge badge-redundant">COPIA REDUNDANTE</span>`;
          const fileSize = Number(file.size_bytes || groupSize || 0);
          const fileExt = file.extension || "--";
          return `
            <div class="duplicate-file-row">
              <div class="duplicate-file-info">
                <input
                  class="checkbox storage-select-chk"
                  type="checkbox"
                  data-path="${escapeHtml(file.path)}"
                  ${checked}
                  style="margin-top: 2px;"
                >
                <div class="duplicate-file-meta">
                  <div class="duplicate-file-name-row">
                    <strong>${escapeHtml(file.name || repName)}</strong>
                    <span class="badge badge-registry">${escapeHtml(fileExt)}</span>
                    ${badge}
                  </div>
                  <span class="duplicate-file-path" title="${escapeHtml(file.path)}">${escapeHtml(file.path)}</span>
                </div>
              </div>
              <div class="toolbar-group" style="flex-shrink: 0;">
                <span class="mono" style="color: var(--accent-gold);">${formatBytes(fileSize)}</span>
                <span class="mono" style="color: var(--text-muted);">${formatIsoDate(file.modified_at)}</span>
                <button class="btn btn-sm btn-open-location" type="button" data-path="${escapeHtml(file.path)}" title="Abrir en el Explorador de Windows">
                  Abrir ubicación
                </button>
              </div>
            </div>
          `;
        })
        .join("");

      return `
        <details class="duplicate-group-card" ${groupIdx < 3 ? "open" : ""}>
          <summary class="duplicate-group-head">
            <div class="duplicate-group-title">
              <span class="dup-chevron" aria-hidden="true">▶</span>
              <strong>${escapeHtml(repName)}</strong>
              <span class="badge badge-winget">${escapeHtml(repExt)}</span>
              <span class="kpi-sub">${copyCount} copias idénticas · ${formatBytes(groupSize)} c/u</span>
            </div>
            <span class="mono" style="color: var(--accent-cyan); flex-shrink: 0;">Desperdicio: ${formatBytes(group.wasted_bytes)}</span>
          </summary>
          <div class="duplicate-files-panel">
            ${rows}
          </div>
        </details>
      `;
    })
    .join("");

  const loadMoreHtml =
    sorted.length > slice.length
      ? `<div style="display: flex; justify-content: center; padding: 10px 0;">
          <button id="btn-load-more-dups" class="btn btn-cyan" type="button">
            Cargar más grupos (mostrando ${slice.length} de ${sorted.length})
          </button>
        </div>`
      : "";

  return cardsHtml + loadMoreHtml;
}

export function renderDeepCacheRows(categories, selectedIds) {
  if (!categories || categories.length === 0) {
    return `<tr><td colspan="5"><div class="empty-state">Ejecuta el análisis para calcular el peso de cachés profundas.</div></td></tr>`;
  }
  return categories
    .map((cat) => {
      const hasBytes = Number(cat.bytes || 0) > 0;
      const checked = hasBytes && selectedIds.has(cat.id) ? "checked" : "";
      const pathPreview = (cat.paths || []).join(" · ") || "No detectado";
      return `
        <tr>
          <td>
            <input
              class="checkbox deep-cache-chk"
              type="checkbox"
              data-cache-id="${escapeHtml(cat.id)}"
              ${checked}
              ${!hasBytes ? "disabled" : ""}
            >
          </td>
          <td><strong>${escapeHtml(cat.label)}</strong></td>
          <td class="path-cell mono" title="${escapeHtml(pathPreview)}">${escapeHtml(pathPreview)}</td>
          <td class="mono">${cat.file_count || 0} archivos</td>
          <td class="mono" style="color: var(--accent-cyan);">${hasBytes ? formatBytes(cat.bytes) : "0 B"}</td>
        </tr>
      `;
    })
    .join("");
}

export function renderStaleDevRows(items, selectedPaths) {
  if (!items || items.length === 0) {
    return `<tr><td colspan="5"><div class="empty-state">No se detectaron entornos inactivos que superen el umbral de días.</div></td></tr>`;
  }
  return items
    .map((item) => {
      const checked = selectedPaths.has(item.path) ? "checked" : "";
      return `
        <tr>
          <td>
            <input
              class="checkbox storage-select-chk"
              type="checkbox"
              data-path="${escapeHtml(item.path)}"
              ${checked}
            >
          </td>
          <td><strong>${escapeHtml(item.project_name)}</strong> <span class="badge badge-registry">${escapeHtml(item.name)}</span></td>
          <td class="path-cell mono" title="${escapeHtml(item.project_path)}">${escapeHtml(item.project_path)}</td>
          <td class="mono">${item.inactive_days} días</td>
          <td class="mono" style="color: var(--accent-gold);">${formatBytes(item.size_bytes)}</td>
        </tr>
      `;
    })
    .join("");
}

export function renderAuditRows(logs) {
  if (!logs || logs.length === 0) {
    return `<tr><td colspan="6"><div class="empty-state">No hay registros de auditoría para los filtros seleccionados.</div></td></tr>`;
  }
  return logs
    .map((log) => {
      const statusClass =
        log.status === "SUCCESS"
          ? "badge-success"
          : log.status === "BLOCKED"
          ? "badge-blocked"
          : "badge-failed";
      const detailText = log.error_message
        ? log.error_message
        : log.details && log.details.mode
        ? `Modo: ${log.details.mode}`
        : "Completado";

      return `
        <tr>
          <td class="mono">${formatIsoDate(log.timestamp)}</td>
          <td><span class="badge badge-registry">${escapeHtml(log.action_type)}</span></td>
          <td class="path-cell" title="${escapeHtml(log.target)}">${escapeHtml(log.target)}</td>
          <td class="mono">${log.bytes_freed > 0 ? formatBytes(log.bytes_freed) : "--"}</td>
          <td><span class="badge ${statusClass}">${escapeHtml(log.status)}</span></td>
          <td class="path-cell" title="${escapeHtml(detailText)}">${escapeHtml(detailText)}</td>
        </tr>
      `;
    })
    .join("");
}

export function showToast(message, type = "info") {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const toast = document.createElement("div");
  toast.className = `toast ${type}`;
  toast.textContent = message;
  root.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 4200);
}
