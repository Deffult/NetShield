// Thin fetch wrapper for the NetShield REST API. Every failure surfaces as an ApiError; nothing is swallowed.
export class ApiError extends Error {
  constructor(status, code, message, details, requestId) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
    // the server's id for this request: what a user quotes to an admin, who greps the JSON log line for it
    this.requestId = requestId || null;
  }
}

export function qs(params) {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== "") u.set(k, String(v));
  }
  const s = u.toString();
  return s ? `?${s}` : "";
}

// Cookie-authenticated state-changing requests must carry this header (the server rejects them otherwise); a cross-site form
// cannot add custom headers, which is what makes it a CSRF defence on top of the SameSite=Strict cookie.
export const CSRF = { "X-NetShield-CSRF": "1" };

export async function api(method, path, { body, query } = {}) {
  let res;
  try {
    res = await fetch(`/api/v1${path}${qs(query)}`, {
      method,
      headers: { ...CSRF, ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (e) {
    throw new ApiError(0, "network", "Cannot reach the NetShield server. Is it running?");
  }
  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch (e) {
      if (res.ok) throw new ApiError(res.status, "bad_response", "The server returned a response that is not valid JSON.");
    }
  }
  if (!res.ok) {
    const err = data && data.error;
    signalAuth(res.status, err && err.code, path);
    throw new ApiError(res.status, (err && err.code) || `http_${res.status}`, (err && err.message) || res.statusText, err && err.details, err && err.request_id);
  }
  return data;
}

// A 401 anywhere (expired session, signed out in another tab) sends the user back to the sign-in screen instead of a wall of errors.
function signalAuth(status, code, path) {
  // /auth/me is the boot probe and /auth/login and /auth/change-password report their own errors; main.js handles both itself.
  const own = ["/auth/login", "/auth/me", "/auth/change-password"].some((p) => path.startsWith(p));
  if (status === 401 && !own) window.dispatchEvent(new CustomEvent("ns:signed-out"));
  if (status === 403 && code === "password_change_required") window.dispatchEvent(new CustomEvent("ns:password-change-required"));
}

export const get = (path, query) => api("GET", path, { query });
export const post = (path, body) => api("POST", path, { body: body === undefined ? {} : body });
export const patch = (path, body) => api("PATCH", path, { body });
export const put = (path, body) => api("PUT", path, { body });
export const del = (path, query) => api("DELETE", path, { query });

// multipart upload with progress (fetch cannot report upload progress)
export function upload(file, fields, onProgress) {
  return new Promise((resolve, reject) => {
    const fd = new FormData();
    for (const [k, v] of Object.entries(fields || {})) fd.append(k, v);
    fd.append("file", file, file.name);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/v1/captures/upload");
    for (const [k, v] of Object.entries(CSRF)) xhr.setRequestHeader(k, v);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total);
    };
    xhr.onerror = () => reject(new ApiError(0, "network", "Upload failed: cannot reach the NetShield server."));
    xhr.onload = () => {
      let data = null;
      try {
        data = JSON.parse(xhr.responseText);
      } catch (e) {
        /* handled below */
      }
      if (xhr.status >= 200 && xhr.status < 300 && data) return resolve(data);
      const err = data && data.error;
      signalAuth(xhr.status, err && err.code, "/captures/upload");
      reject(new ApiError(xhr.status, (err && err.code) || `http_${xhr.status}`, (err && err.message) || "Upload failed", err && err.details, err && err.request_id));
    };
    xhr.send(fd);
  });
}
