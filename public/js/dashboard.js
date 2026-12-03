
"use strict";

document.addEventListener("DOMContentLoaded", () => {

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

            <a
              class="download"
              href="/api/files/${encodeURIComponent(file.id)}/download"
            >
              Download ↓
            </a>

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
  // UPLOAD FILE
  // =====================================

  uploadForm.addEventListener("submit", event => {

    event.preventDefault();

    const file = fileInput.files[0];

    if (!file) {

      uploadMessage.textContent = "Please select a file first.";

      return;

    }


    const mode = document.querySelector(
      'input[name="folderMode"]:checked'
    )?.value || "existing";


    // Validate existing folder selection
    if (mode === "existing" && !existingFolderSelect.value) {

      uploadMessage.textContent = "Please select an existing folder.";

      uploadMessage.style.color = "#bd4a4a";

      return;

    }


    // Validate new folder name
    if (mode === "new" && !newFolderName.value.trim()) {

      uploadMessage.textContent = "Please enter a new folder name.";

      uploadMessage.style.color = "#bd4a4a";

      newFolderName.focus();

      return;

    }


    if (mode === "new" && newFolderName.value.trim().length > 80) {

      uploadMessage.textContent =
        "Folder name must not exceed 80 characters.";

      return;

    }


    // Form data
    const formData = new FormData();

    formData.append("file", file);

    formData.append("folderMode", mode);


    if (mode === "existing") {

      formData.append(
        "folderId",
        existingFolderSelect.value
      );

    } else {

      formData.append(
        "newFolderName",
        newFolderName.value.trim()
      );

    }


    // Reset upload messages
    uploadMessage.textContent = "";

    uploadMessage.style.color = "var(--green)";

    progressWrap.hidden = false;

    progressBar.style.width = "0%";

    progressText.textContent = "Uploading...";


    uploadBtn.disabled = true;

    uploadBtn.textContent = "Uploading...";


    const xhr = new XMLHttpRequest();

    xhr.open("POST", "/api/files/upload");

    xhr.withCredentials = true;


    // Upload progress
    xhr.upload.onprogress = event => {

      if (event.lengthComputable) {

        const percentage = Math.round(
          (event.loaded / event.total) * 100
        );

        progressBar.style.width = percentage + "%";

        progressText.textContent =
          `Uploading... ${percentage}%`;

      }

    };


    // Upload complete
    xhr.onload = async () => {

      uploadBtn.disabled = false;

      uploadBtn.innerHTML =
        'Upload to Drive <span>→</span>';

      progressWrap.hidden = true;

      try {

        const result = JSON.parse(xhr.responseText || "{}");

        if (xhr.status < 200 || xhr.status >= 300) {

          throw new Error(
            result.error || "Upload failed."
          );

        }


        uploadMessage.style.color = "#17865d";

        uploadMessage.textContent =
          `File uploaded successfully to "${result.destinationFolder}".`;


        // Reset form
        uploadForm.reset();

        fileName.textContent = "No file selected";

        folderDestination.hidden = true;

        existingFolderWrap.hidden = false;

        newFolderWrap.hidden = true;

        newFolderName.required = false;

        progressBar.style.width = "0%";


        // Reload folder and file list
        await Promise.all([
          loadFolders(),
          loadFiles()
        ]);

      } catch (error) {

        uploadMessage.style.color = "#bd4a4a";

        uploadMessage.textContent = error.message;

      }

    };


    // Network error
    xhr.onerror = () => {

      uploadBtn.disabled = false;

      uploadBtn.innerHTML =
        'Upload to Drive <span>→</span>';

      progressWrap.hidden = true;

      uploadMessage.style.color = "#bd4a4a";

      uploadMessage.textContent =
        "Network error. Please try again.";

    };


    xhr.send(formData);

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
