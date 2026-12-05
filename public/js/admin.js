
"use strict";

// =====================================
// API HELPER
// =====================================

async function api(url, options = {}) {
  const res = await fetch(url, {
    ...options,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {})
    }
  });

  let data;

  try {
    data = await res.json();
  } catch {
    throw new Error("Invalid server response.");
  }

  if (res.status === 401) {
    window.location.replace("/");
    throw new Error("Session expired.");
  }

  if (!res.ok) {
    throw new Error(data.error || "Request failed.");
  }

  return data;
}


// =====================================
// PASSWORD EYE ICON
// =====================================

function setupPasswordToggle(buttonId, inputId, iconId) {
  const button = document.getElementById(buttonId);
  const input = document.getElementById(inputId);
  const icon = document.getElementById(iconId);

  if (!button || !input || !icon) return;

  button.addEventListener("click", () => {
    const showPassword = input.type === "password";

    input.type = showPassword ? "text" : "password";

    button.setAttribute(
      "aria-label",
      showPassword ? "Hide password" : "Show password"
    );

    button.setAttribute(
      "title",
      showPassword ? "Hide password" : "Show password"
    );

    button.setAttribute(
      "aria-pressed",
      String(showPassword)
    );

    icon.innerHTML = showPassword
      ? `
        <path d="M3 3l18 18"></path>
        <path d="M10.6 10.6a2 2 0 0 0 2.8 2.8"></path>
        <path d="M9.9 5.1A10.9 10.9 0 0 1 12 5c5 0 9.3 3.1 11 7a11 11 0 0 1-3.2 4.1"></path>
        <path d="M6.2 6.2A11.5 11.5 0 0 0 1 12c1.7 3.9 6 7 11 7 1.3 0 2.5-.2 3.6-.6"></path>
      `
      : `
        <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"></path>
        <circle cx="12" cy="12" r="3"></circle>
      `;
  });
}


// =====================================
// PASSWORD PREVIEW INITIALIZATION
// =====================================

setupPasswordToggle(
  "toggleInvitePassword",
  "invitePassword",
  "inviteEyeIcon"
);

setupPasswordToggle(
  "toggleCreatedPassword",
  "createdPassword",
  "createdEyeIcon"
);


// =====================================
// INITIALIZE ADMIN
// =====================================

async function init() {
  try {
    const { user } = await api("/api/auth/me");

    if (!user) {
      window.location.replace("/");
      return;
    }

    if (user.role !== "admin") {
      window.location.replace("/dashboard.html");
      return;
    }

    // Record authenticated admin page visits for the audit trail.
    void fetch("/api/activity/page", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ page: "admin" }), keepalive: true
    });
    await loadUsers();

  } catch (error) {
    console.error("Admin initialization failed:", error);
  }
}


// =====================================
// HTML ESCAPE
// =====================================

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}


// =====================================
// LOAD USERS
// =====================================

async function loadUsers() {
  const tbody = document.getElementById("usersTable");

  try {
    const { users } = await api("/api/admin/users");

    document.getElementById("userCount").textContent =
      users.length;

    tbody.innerHTML = users.length
      ? users.map(user => `
        <tr>

          <td>
            <strong>${escapeHtml(user.name)}</strong>
          </td>

          <td>
            ${escapeHtml(user.email)}
          </td>

          <td>
            <span
              class="password-protected"
              title="Password is securely hashed."
            >
              🔒 Protected
            </span>
          </td>

          <td>
            <span class="status ${user.active ? "" : "off"}">
              ${user.active ? "Active" : "Disabled"}
            </span>
          </td>

          <td>
            ${user.createdAt
              ? new Date(user.createdAt).toLocaleDateString()
              : "—"}
          </td>

          <td>${user.lastLoginAt ? new Date(user.lastLoginAt).toLocaleString() : "Never"}</td>
          <td>${user.lastLogoutAt ? new Date(user.lastLogoutAt).toLocaleString() : "—"}</td>

          <td>

            <button
              class="action"
              data-reset-password="${escapeHtml(user.id)}"
              ${user.active ? "" : "disabled"}
            >
              Reset Password
            </button>

            <button
              class="action"
              data-toggle="${escapeHtml(user.id)}"
              data-active="${user.active}"
            >
              ${user.active ? "Disable" : "Enable"}
            </button>

            <button
              class="action"
              data-delete="${escapeHtml(user.id)}"
            >
              Delete
            </button>

          </td>

        </tr>
      `).join("")

      : `
        <tr>
          <td colspan="8" class="empty">
            No invited users yet.
          </td>
        </tr>
      `;

  } catch (error) {
    tbody.innerHTML = `
      <tr>
        <td colspan="8" class="empty">
          ${escapeHtml(error.message)}
        </td>
      </tr>
    `;
  }
}


// =====================================
// CREATE USER / INVITE FORM
// =====================================

const inviteForm = document.getElementById("inviteForm");

inviteForm.addEventListener("submit", async event => {
  event.preventDefault();

  const message = document.getElementById("inviteMessage");

  const submitButton = inviteForm.querySelector(
    'button[type="submit"]'
  );

  const data = Object.fromEntries(
    new FormData(inviteForm).entries()
  );

  message.style.color = "#17865d";
  message.textContent = "Creating account and Drive folder…";

  try {
    submitButton.disabled = true;
    submitButton.style.opacity = "0.6";

    const passwordBytes =
      new TextEncoder().encode(data.password).length;

    if (passwordBytes > 72) {
      throw new Error(
        "Password is too long for bcrypt. Use up to 72 UTF-8 bytes."
      );
    }

    const result = await api("/api/admin/users", {
      method: "POST",
      body: JSON.stringify(data)
    });

    const credentials =
      document.getElementById("createdCredentials");

    document.getElementById("createdEmail").textContent =
      data.email;

    const createdPassword =
      document.getElementById("createdPassword");

    createdPassword.type = "password";
    createdPassword.value = data.password;

    credentials.hidden = false;

    inviteForm.reset();

    message.style.color = "#17865d";
    message.textContent =
      result.message || "Account created successfully.";

    await loadUsers();

  } catch (error) {
    message.style.color = "#bd4a4a";
    message.textContent = error.message;

  } finally {
    submitButton.disabled = false;
    submitButton.style.opacity = "1";
  }
});


// =====================================
// HIDE NEW ACCOUNT CREDENTIALS
// =====================================

document.getElementById("hideCredentials").addEventListener("click", () => {
  const credentials =
    document.getElementById("createdCredentials");

  const password =
    document.getElementById("createdPassword");

  const email =
    document.getElementById("createdEmail");

  password.value = "";
  password.type = "password";

  email.textContent = "";

  credentials.hidden = true;
});


// =====================================
// RESET EMPLOYEE PASSWORD
// =====================================

async function resetEmployeePassword(userId) {
  const newPassword = window.prompt(
    "Enter a new temporary password (minimum 10 characters):"
  );

  // Cancel pressed
  if (newPassword === null) return;

  if (newPassword.length < 10) {
    alert("Password must be at least 10 characters.");
    return;
  }

  const passwordBytes =
    new TextEncoder().encode(newPassword).length;

  if (passwordBytes > 72) {
    alert("Password cannot exceed 72 UTF-8 bytes.");
    return;
  }

  const confirmPassword = window.prompt(
    "Confirm the new temporary password:"
  );

  if (confirmPassword === null) return;

  if (newPassword !== confirmPassword) {
    alert("Passwords do not match.");
    return;
  }

  const confirmed = window.confirm(
    "Update this employee's password? Their next login will require a password change."
  );

  if (!confirmed) return;

  try {
    await api(
      `/api/admin/users/${encodeURIComponent(userId)}/password`,
      {
        method: "PATCH",
        body: JSON.stringify({
          newPassword
        })
      }
    );

    alert(
      "Password updated successfully.\n\nShare the new temporary password securely with the employee. They will be asked to change it at their next login."
    );

    await loadUsers();

  } catch (error) {
    alert(error.message);
  }
}


// =====================================
// ENABLE / DISABLE / DELETE / RESET
// =====================================

document.getElementById("usersTable").addEventListener(
  "click",
  async event => {

    const resetButton = event.target.closest(
      "[data-reset-password]"
    );

    const toggleButton = event.target.closest(
      "[data-toggle]"
    );

    const deleteButton = event.target.closest(
      "[data-delete]"
    );

    try {

      // RESET PASSWORD
      if (resetButton) {
        await resetEmployeePassword(
          resetButton.dataset.resetPassword
        );
        return;
      }

      // ENABLE / DISABLE
      if (toggleButton) {
        await api(
          `/api/admin/users/${encodeURIComponent(toggleButton.dataset.toggle)}/status`,
          {
            method: "PATCH",

            body: JSON.stringify({
              active: toggleButton.dataset.active !== "true"
            })
          }
        );
      }

      // DELETE USER
      if (deleteButton) {

        const confirmed = confirm(
          "Permanently delete this user account AND their Google Drive folder with its contents? This cannot be undone."
        );

        if (!confirmed) return;

        await api(
          `/api/admin/users/${encodeURIComponent(deleteButton.dataset.delete)}`,
          {
            method: "DELETE"
          }
        );
      }

      await loadUsers();

    } catch (error) {
      alert(error.message);
    }

  }
);


// =====================================
// REFRESH USERS
// =====================================

document.getElementById("refreshUsers").addEventListener(
  "click",
  loadUsers
);

// =====================================
// LOGOUT
// =====================================

document.getElementById("logoutBtn").addEventListener(
  "click",
  async () => {

    const button = document.getElementById("logoutBtn");

    button.disabled = true;
    button.textContent = "Logging out...";

    try {
      await fetch("/api/auth/logout", {
        method: "POST",
        credentials: "same-origin"
      });

    } finally {
      window.location.replace("/");
    }

  }
);


// =====================================
// START ADMIN PANEL
// =====================================

init();
