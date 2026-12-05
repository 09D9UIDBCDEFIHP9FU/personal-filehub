
"use strict";

document.addEventListener("DOMContentLoaded", () => {

  // Record authenticated user dashboard visits.
  void fetch("/api/activity/page", {
    method: "POST", credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ page: "dashboard" }), keepalive: true
  });

  const $ = id => document.getElementById(id);

  const fileInput = $("fileInput");
  const uploadForm = $("uploadForm");
  const uploadBtn = $("uploadBtn");

  const fileName = $("fileName");
  const uploadMessage = $("uploadMessage");

  const folderDestination = $("folderDestination");
  const existingFolderSelect = $("existingFolderSelect");

  const existingFolderWrap = $("existingFolderWrap");
  const newFolderWrap = $("newFolderWrap");
  const newFolderName = $("newFolderName");

  const folderMessage = $("folderMessage");

  const progressWrap = $("progressWrap");
  const progressBar = $("progressBar");
  const progressText = $("progressText");

  let foldersLoaded = false;


  // =====================================
  // API HELPER
  // =====================================

  async function api(url, options = {}) {

    const response = await fetch(url, {
      credentials: "same-origin",
      ...options
    });

    let data = {};

    try {
      data = await response.json();
    } catch {
      throw new Error("Invalid server response.");
    }

    if (response.status === 401) {
      window.location.replace("/");
      throw new Error("Please login again.");
    }

    if (!response.ok) {
      throw new Error(data.error || "Request failed.");
    }

    return data;
  }


  // =====================================
  // ESCAPE HTML
  // =====================================

  function esc(value) {

    return String(value).replace(/[&<>"']/g, character => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;"
    })[character]);

  }


  // =====================================
  // FILE SIZE FORMAT
  // =====================================

  function formatSize(bytes) {

    const size = Number(bytes || 0);

    if (size < 1024) {
      return size + " B";
    }

    if (size < 1048576) {
      return (size / 1024).toFixed(1) + " KB";
    }

    return (size / 1048576).toFixed(1) + " MB";

  }


  // =====================================
  // DATE FORMAT
  // =====================================

  function formatDate(value) {

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
      return "Date unavailable";
    }

    return date.toLocaleString();

  }


  // =====================================
  // AUTH CHECK
  // =====================================

  async function init() {

    try {

      const data = await api("/api/auth/me");

      if (!data.user) {
        window.location.replace("/");
        return;
      }

      if (data.user.role === "admin") {
        window.location.replace("/admin.html");
        return;
      }

      const sidebarName = $("sidebarUserName");
      const sidebarEmail = $("sidebarUserEmail");
      if (sidebarName) sidebarName.textContent = data.user.name || "User";
      if (sidebarEmail) sidebarEmail.textContent = data.user.email || "";

      await Promise.all([
        loadFolders(),
        loadFiles()
      ]);

    } catch (error) {

      console.error("Dashboard initialization failed:", error);

    }

  }


  // =====================================
  // LOAD EXISTING DRIVE FOLDERS
  // =====================================

  async function loadFolders(preferredFolderId = "") {

    folderMessage.textContent = "";

    existingFolderSelect.innerHTML =
      `<option value="">Loading folders...</option>`;

    try {

      const data = await api("/api/folders");

      existingFolderSelect.innerHTML = "";


      // User's main personal folder
      if (data.rootFolder) {

        const rootOption = document.createElement("option");

        rootOption.value = data.rootFolder.id;

        rootOption.textContent =
          "📁 " + data.rootFolder.name;

        existingFolderSelect.appendChild(rootOption);

      }


      // Existing child folders
      (data.folders || []).forEach(folder => {

        const option = document.createElement("option");

        option.value = folder.id;

        option.textContent = "📁 " + folder.name;

        existingFolderSelect.appendChild(option);

      });


      if (preferredFolderId) {

        existingFolderSelect.value = preferredFolderId;

      }

      foldersLoaded = true;

    } catch (error) {

      foldersLoaded = false;

      existingFolderSelect.innerHTML =
        `<option value="">Unable to load folders</option>`;

      folderMessage.textContent = error.message;

      folderMessage.style.color = "#bd4a4a";

    }

  }


  // =====================================
  // SHOW EXISTING / NEW FOLDER OPTION
  // =====================================

  function updateFolderMode() {

    const selectedMode = document.querySelector(
      'input[name="folderMode"]:checked'
    )?.value || "existing";


    if (selectedMode === "existing") {

      existingFolderWrap.hidden = false;

      newFolderWrap.hidden = true;

      newFolderName.required = false;

    } else {

      existingFolderWrap.hidden = true;

      newFolderWrap.hidden = false;

      newFolderName.required = true;

      newFolderName.focus();

    }

  }


  document
    .querySelectorAll('input[name="folderMode"]')
    .forEach(radio => {

      radio.addEventListener("change", updateFolderMode);

    });


  // =====================================
  // FILE SELECTION
  // =====================================

  fileInput.addEventListener("change", async event => {

    const file = event.target.files[0];

    fileName.textContent = file
      ? file.name
      : "No file selected";

    folderDestination.hidden = !file;

    uploadMessage.textContent = "";

    if (file && !foldersLoaded) {
      await loadFolders();
    }

  });


  // =====================================
  // LOAD RECENT UPLOADS
  // =====================================

  async function loadFiles() {

    const box = $("filesList");

    box.innerHTML = `<p class="empty">Loading files…</p>`;

    try {

      const data = await api("/api/files");

      const files = data.files || [];


      if (!files.length) {

        box.innerHTML = `
          <p class="empty">
            No uploads yet. Your files will appear here.
          </p>
        `;

        return;

      }


      box.innerHTML = files.map(file => {

        const type = file.mime_type || "";

        const icon = type.startsWith("video/")
          ? "▶"
          : type.startsWith("image/")
            ? "▧"
            : "▤";

        return `
          <div class="file-row">

            <div class="file-icon">${icon}</div>

            <div class="file-info">

              <strong>${esc(file.name)}</strong>

              <small>
                ${formatSize(file.size)}
                ·
                ${esc(formatDate(file.created_at))}
              </small>

            </div>

            <div class="file-actions">
              <a
                class="download"
                href="/api/files/${encodeURIComponent(file.id)}/download"
              >
                Download ↓
              </a>
              <button
                class="delete-file-btn"
                type="button"
                data-file-id="${esc(file.id)}"
                data-file-name="${esc(file.name)}"
                aria-label="Delete ${esc(file.name)}"
              >
                Delete
              </button>
            </div>

          </div>
        `;

      }).join("");


    } catch (error) {

      box.innerHTML = `
        <p class="empty">${esc(error.message)}</p>
      `;

    }

  }


  // =====================================
  // DELETE FILE FROM GOOGLE DRIVE
  // =====================================

  $("filesList").addEventListener("click", async event => {
    const button = event.target.closest(".delete-file-btn");
    if (!button) return;

    const fileId = button.dataset.fileId;
    const fileName = button.dataset.fileName || "this file";
    if (!fileId || !window.confirm(`Delete "${fileName}" from Google Drive? This cannot be undone.`)) return;

    button.disabled = true;
    button.textContent = "Deleting...";
    try {
      await api(`/api/files/${encodeURIComponent(fileId)}`, { method: "DELETE" });
      await loadFiles();
      uploadMessage.textContent = "File deleted from Google Drive.";
      uploadMessage.style.color = "#16834a";
    } catch (error) {
      button.disabled = false;
      button.textContent = "Delete";
      uploadMessage.textContent = error.message;
      uploadMessage.style.color = "#bd4a4a";
    }
  });


  // =====================================
  // DIRECT CHUNKED GOOGLE DRIVE UPLOAD
  // =====================================

  function updateProgress(percent, label) {
    const safePercent = Math.max(0, Math.min(100, percent));
    progressBar.style.width = safePercent + "%";
    progressText.textContent = label || `Uploading... ${Math.round(safePercent)}%`;
  }

  function driveRequest(url, options) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open(options.method || "PUT", url, true);
      Object.entries(options.headers || {}).forEach(([key, value]) => xhr.setRequestHeader(key, value));
      xhr.onload = () => resolve({ status: xhr.status, text: xhr.responseText, range: xhr.getResponseHeader("Range") });
      xhr.onerror = () => reject(new Error("Network connection interrupted during upload."));
      xhr.ontimeout = () => reject(new Error("Upload request timed out."));
      xhr.timeout = 0;
      if (options.onProgress) {
        xhr.upload.onprogress = event => {
          if (event.lengthComputable) options.onProgress(event.loaded, event.total);
        };
      }
      xhr.send(options.body || null);
    });
  }

  function parseDriveRange(rangeHeader) {
    if (!rangeHeader) return 0;
    const match = String(rangeHeader).match(/bytes=0-(\d+)/i);
    return match ? Number(match[1]) + 1 : 0;
  }

  async function queryDriveUploadOffset(sessionUrl, fileSize) {
    const status = await driveRequest(sessionUrl, {
      method: "PUT",
      headers: { "Content-Range": `bytes */${fileSize}` }
    });
    if (status.status === 200 || status.status === 201) {
      return { complete: true, metadata: JSON.parse(status.text || "{}") };
    }
    if (status.status !== 308) {
      throw new Error(`Could not resume upload (Google Drive ${status.status}). Start the upload again.`);
    }
    return { complete: false, offset: parseDriveRange(status.range) };
  }

  async function uploadDriveChunks(sessionUrl, file, chunkSize) {
    let offset = 0;
    let completedMetadata = null;
    const maxRetries = 5;

    while (offset < file.size) {
      const end = Math.min(offset + chunkSize, file.size);
      const chunk = file.slice(offset, end);
      let attempt = 0;
      let response;

      while (attempt <= maxRetries) {
        try {
          response = await driveRequest(sessionUrl, {
            method: "PUT",
            headers: {
              "Content-Type": "application/octet-stream",
              "Content-Range": `bytes ${offset}-${end - 1}/${file.size}`
            },
            body: chunk,
            onProgress: (loaded, total) => {
              const percent = ((offset + Math.min(loaded, total)) / file.size) * 100;
              updateProgress(percent, `Uploading... ${Math.floor(percent)}%`);
            }
          });
          if (response.status >= 500) throw new Error(`Google Drive temporary error (${response.status}).`);
          break;
        } catch (error) {
          attempt += 1;
          if (attempt > maxRetries) throw error;
          updateProgress((offset / file.size) * 100, `Connection interrupted. Checking upload... (retry ${attempt}/${maxRetries})`);
          await new Promise(resolve => setTimeout(resolve, Math.min(1000 * (2 ** (attempt - 1)), 10000)));
          const state = await queryDriveUploadOffset(sessionUrl, file.size);
          if (state.complete) {
            completedMetadata = state.metadata;
            break;
          }
          offset = state.offset;
          if (offset >= end) break;
        }
      }

      if (completedMetadata) break;
      if (!response) continue;

      if (response.status === 308) {
        let nextOffset = parseDriveRange(response.range);
        if (!nextOffset) {
          const state = await queryDriveUploadOffset(sessionUrl, file.size);
          if (state.complete) {
            completedMetadata = state.metadata;
            break;
          }
          nextOffset = state.offset;
        }
        if (nextOffset <= offset) throw new Error("Google Drive did not confirm the uploaded chunk. Please retry.");
        offset = nextOffset;
        updateProgress((offset / file.size) * 100, `Uploading... ${Math.floor((offset / file.size) * 100)}%`);
      } else if (response.status === 200 || response.status === 201) {
        completedMetadata = JSON.parse(response.text || "{}");
        offset = file.size;
      } else {
        let message = `Google Drive upload failed (${response.status}).`;
        try { message = JSON.parse(response.text).error?.message || message; } catch {}
        throw new Error(message);
      }
    }

    if (!completedMetadata) {
      const state = await queryDriveUploadOffset(sessionUrl, file.size);
      if (!state.complete) throw new Error("Upload is not complete yet. Please retry.");
      completedMetadata = state.metadata;
    }
    return completedMetadata;
  }

  uploadForm.addEventListener("submit", async event => {
    event.preventDefault();
    const file = fileInput.files[0];
    if (!file) {
      uploadMessage.textContent = "Please select a file first.";
      return;
    }

    const mode = document.querySelector('input[name="folderMode"]:checked')?.value || "existing";
    if (mode === "existing" && !existingFolderSelect.value) {
      uploadMessage.textContent = "Please select an existing folder.";
      uploadMessage.style.color = "#bd4a4a";
      return;
    }
    if (mode === "new" && !newFolderName.value.trim()) {
      uploadMessage.textContent = "Please enter a new folder name.";
      uploadMessage.style.color = "#bd4a4a";
      newFolderName.focus();
      return;
    }
    if (mode === "new" && newFolderName.value.trim().length > 80) {
      uploadMessage.textContent = "Folder name must not exceed 80 characters.";
      return;
    }

    uploadBtn.disabled = true;
    uploadBtn.textContent = "Preparing upload...";
    uploadMessage.textContent = "";
    progressWrap.hidden = false;
    updateProgress(0, "Preparing secure Google Drive upload...");

    try {
      const sessionPayload = {
        name: file.name,
        mimeType: file.type || "application/octet-stream",
        size: file.size,
        folderMode: mode
      };
      if (mode === "existing") sessionPayload.folderId = existingFolderSelect.value;
      else sessionPayload.newFolderName = newFolderName.value.trim();

      const session = await api("/api/files/upload-session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(sessionPayload)
      });

      uploadBtn.textContent = "Uploading to Google Drive...";
      const driveFile = await uploadDriveChunks(session.sessionUrl, file, session.chunkSize || 8 * 1024 * 1024);
      updateProgress(100, "Upload complete. Saving file details...");

      const result = await api("/api/files/upload-complete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ uploadProof: session.uploadProof, driveFileId: driveFile.id })
      });

      uploadMessage.style.color = "#17865d";
      uploadMessage.textContent = `File uploaded successfully to "${result.destinationFolder}".`;
      uploadForm.reset();
      fileName.textContent = "No file selected";
      folderDestination.hidden = true;
      existingFolderWrap.hidden = false;
      newFolderWrap.hidden = true;
      newFolderName.required = false;
      await Promise.all([loadFolders(), loadFiles()]);
    } catch (error) {
      uploadMessage.style.color = "#bd4a4a";
      uploadMessage.textContent = error.message || "Upload failed. Please try again.";
    } finally {
      uploadBtn.disabled = false;
      uploadBtn.innerHTML = 'Upload to Drive <span>→</span>';
      if (uploadMessage.style.color === "#17865d") {
        setTimeout(() => { progressWrap.hidden = true; updateProgress(0, "Uploading…"); }, 1200);
      }
    }
  });

  // =====================================
  // REFRESH FILES
  // =====================================

  $("refreshFiles").addEventListener("click", loadFiles);


  // =====================================
  // LOGOUT
  // =====================================

  $("logoutBtn").addEventListener("click", async () => {

    const button = $("logoutBtn");

    button.disabled = true;

    button.innerHTML =
      "<span>↪</span><span>Logging out...</span>";

    try {

      const response = await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "same-origin"
      });

      if (!response.ok) {
        throw new Error("Logout failed.");
      }

      window.location.replace("/");

    } catch (error) {

      button.disabled = false;

      button.innerHTML =
        "<span>↪</span><span>Logout</span>";

      alert(error.message);

    }

  });


  // Initialize dashboard
  init();

});
