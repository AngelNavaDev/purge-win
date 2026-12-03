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
      const isProtected = Boolean(app.is_protected);
      const checked = !isProtected && selectedSet.has(app.id) ? "checked" : "";
      const sourceBadge =
        app.source === "REGISTRY"
          ? `<span class="badge badge-registry">Registro</span>`
          : `<span class="badge badge-winget">${escapeHtml(app.source)}</span>`;

      const stateBadge = isProtected
        ? `<span class="badge badge-protected" title="${escapeHtml(app.protection_reason)}">${SHIELD_SVG} Protegido</span>`
        : `<span class="badge badge-success">Listo</span>`;

      return `
        <tr class="${isProtected ? "row-protected" : ""}">
          <td>
            <input
              class="checkbox app-select-chk"
              type="checkbox"
              data-app-id="${escapeHtml(app.id)}"
              ${checked}
              ${isProtected ? "disabled" : ""}
              aria-label="Seleccionar ${escapeHtml(app.name)}"
            >
          </td>
          <td><strong>${escapeHtml(app.name)}</strong></td>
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

export function renderDuplicateGroups(groups, selectedPaths) {
  if (!groups || groups.length === 0) {
    return `<div class="empty-state">No se detectaron archivos duplicados en las rutas analizadas.</div>`;
  }
  return groups
    .map((group) => {
      const rows = group.files
        .map((file, idx) => {
          const checked = selectedPaths.has(file.path) ? "checked" : "";
          const badge =
            idx === 0
              ? `<span class="badge badge-registry">Original sugerido</span>`
              : `<span class="badge badge-blocked">Copia</span>`;
          return `
            <div class="dup-file-row">
              <div class="dup-file-info">
                <input
                  class="checkbox storage-select-chk"
                  type="checkbox"
                  data-path="${escapeHtml(file.path)}"
                  ${checked}
                >
                <span class="dup-file-path" title="${escapeHtml(file.path)}">${escapeHtml(file.path)}</span>
              </div>
              <div class="toolbar-group">
                ${badge}
                <span class="mono" style="color: var(--text-muted);">${formatIsoDate(file.modified_at)}</span>
              </div>
            </div>
          `;
        })
        .join("");

      return `
        <div class="dup-group">
          <div class="dup-group-head">
            <span><strong>${group.count} copias idénticas</strong> · ${formatBytes(group.size_bytes)} c/u</span>
            <span class="mono" style="color: var(--accent-cyan);">Desperdicio: ${formatBytes(group.wasted_bytes)}</span>
          </div>
          ${rows}
        </div>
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
