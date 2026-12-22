async function requestJson(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });

  if (res.status === 204) return null;

  let data = null;
  const text = await res.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { detail: text };
    }
  }

  if (!res.ok) {
    const detail = Array.isArray(data?.detail)
      ? data.detail.map((d) => `${d.loc?.slice(-1)[0] || "alan"}: ${d.msg}`).join("; ")
      : data?.detail || `HTTP ${res.status} hatası`;
    throw new Error(detail);
  }
  return data;
}

function buildQuery(params = {}) {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "" && v !== "all") {
      qs.set(k, String(v));
    }
  });
  return qs.toString() ? `?${qs.toString()}` : "";
}

export const Api = {
  getSystemInfo: () => requestJson("/api/system/info"),
  getDashboardStats: () => requestJson("/api/dashboard/stats"),

  listAssets: (params = {}) => requestJson(`/api/assets${buildQuery(params)}`),
  getAssetDetail: (id) => requestJson(`/api/assets/${id}`),
  getAssetSnapshots: (id) => requestJson(`/api/assets/${id}/snapshots`),
  getAssetChanges: (id) => requestJson(`/api/assets/${id}/changes`),
  collectAsset: (id) => requestJson(`/api/assets/${id}/collect`, { method: "POST" }),
  deleteAsset: (id) => requestJson(`/api/assets/${id}`, { method: "DELETE" }),
  batchDeleteAssets: (ids) =>
    requestJson("/api/assets/batch-delete", {
      method: "POST",
      body: JSON.stringify({ asset_ids: ids }),
    }),
  reclassifyAssets: () => requestJson("/api/assets/reclassify", { method: "POST" }),
  updateAsset: (id, payload) =>
    requestJson(`/api/assets/${id}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  ackAlert: (id) => requestJson(`/api/assets/alerts/${id}/ack`, { method: "POST" }),

  getExportUrl: (format, params = {}) => {
    const qs = new URLSearchParams({ format });
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "" && v !== "all") {
        qs.set(k, String(v));
      }
    });
    return `/api/assets/export?${qs.toString()}`;
  },

  getJsonBackupUrl: (params = {}) => `/api/assets/backup${buildQuery(params)}`,
  getDbBackupUrl: () => "/api/assets/db-backup",

  importAssets: (payload) =>
    requestJson("/api/assets/import", { method: "POST", body: JSON.stringify(payload) }),

  listCredentials: () => requestJson("/api/credentials"),
  createCredential: (payload) =>
    requestJson("/api/credentials", { method: "POST", body: JSON.stringify(payload) }),
  deleteCredential: (id) => requestJson(`/api/credentials/${id}`, { method: "DELETE" }),

  listScans: () => requestJson("/api/scans"),
  createScan: (payload) =>
    requestJson("/api/scans", { method: "POST", body: JSON.stringify(payload) }),
  cancelScan: (id) => requestJson(`/api/scans/${id}/cancel`, { method: "POST" }),
  seedDemo: () => requestJson("/api/scans/demo-seed", { method: "POST" }),

  // Active Directory / LDAP & Scan Queue
  listAdDomains: () => requestJson("/api/ad/domains"),
  createAdDomain: (payload) =>
    requestJson("/api/ad/domains", { method: "POST", body: JSON.stringify(payload) }),
  deleteAdDomain: (id) => requestJson(`/api/ad/domains/${id}`, { method: "DELETE" }),
  syncAdDomain: (id) => requestJson(`/api/ad/domains/${id}/sync`, { method: "POST" }),
  listAdOus: (domainId) => requestJson(`/api/ad/ous${buildQuery({ domain_id: domainId })}`),
  listAdQueue: (status = "all") => requestJson(`/api/ad/queue${buildQuery({ status })}`),
  processAdQueue: (maxItems = 25) =>
    requestJson(`/api/ad/queue/process?max_items=${maxItems}`, { method: "POST" }),

  // Snapshot & Change Logs
  listChanges: (params = {}) => requestJson(`/api/changes${buildQuery(params)}`),
  ackChange: (id) => requestJson(`/api/changes/${id}/ack`, { method: "POST" }),
  ackAllChanges: () => requestJson("/api/changes/ack-all", { method: "POST" }),

  // SAM & License Compliance
  listSamCatalog: (params = {}) => requestJson(`/api/sam/catalog${buildQuery(params)}`),
  classifySoftware: (id, payload) =>
    requestJson(`/api/sam/catalog/${id}/classification`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  syncSamCatalog: () => requestJson("/api/sam/sync", { method: "POST" }),
  listLicenses: () => requestJson("/api/sam/licenses"),
  createLicense: (payload) =>
    requestJson("/api/sam/licenses", { method: "POST", body: JSON.stringify(payload) }),
  deleteLicense: (id) => requestJson(`/api/sam/licenses/${id}`, { method: "DELETE" }),
  getSamCompliance: () => requestJson("/api/sam/compliance"),
};
