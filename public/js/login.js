"use strict";

document.addEventListener("DOMContentLoaded", () => {

  const form = document.getElementById("loginForm");
  const passwordInput = document.getElementById("password");
  const togglePassword = document.getElementById("togglePassword");
  const eyeIcon = document.getElementById("eyeIcon");
  const error = document.getElementById("loginError");

  const modal = document.getElementById("passwordChangeModal");
  const promptStep = document.getElementById("passwordPromptStep");
  const changeForm = document.getElementById("passwordChangeForm");
  const changeError = document.getElementById("passwordChangeError");

  const startChangeButton = document.getElementById("startPasswordChange");
  const skipChangeButton = document.getElementById("skipPasswordChange");
  const backButton = document.getElementById("backToPasswordPrompt");
  const saveButton = document.getElementById("saveNewPassword");

  // Record login-page visits, including anonymous visitors.
  void fetch("/api/activity/page", {
    method: "POST", credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ page: "login" }), keepalive: true
  });

  let loggedInUser = null;


  // Redirect according to user role
  function redirectByRole() {

    window.location.href =
      loggedInUser?.role === "admin"
        ? "/admin.html"
        : "/dashboard.html";

  }


  // Password show / hide function
  function setEye(button, input, icon) {

    if (!button || !input || !icon) return;

    button.addEventListener("click", () => {

      const show = input.type === "password";

      input.type = show ? "text" : "password";

      button.setAttribute(
        "aria-label",
        show ? "Hide password" : "Show password"
      );

      button.setAttribute(
        "title",
        show ? "Hide password" : "Show password"
      );

      button.setAttribute(
        "aria-pressed",
        String(show)
      );

      icon.innerHTML = show

        ? `<path d="M3 3l18 18"></path>
           <path d="M10.6 10.6a2 2 0 0 0 2.8 2.8"></path>
           <path d="M9.9 5.1A10.9 10.9 0 0 1 12 5c5 0 9.3 3.1 11 7a11 11 0 0 1-3.2 4.1"></path>
           <path d="M6.2 6.2A11.5 11.5 0 0 0 1 12c1.7 3.9 6 7 11 7 1.3 0 2.5-.2 3.6-.6"></path>`

        : `<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"></path>
           <circle cx="12" cy="12" r="3"></circle>`;

    });

  }


  // Enable password visibility toggles
  setEye(togglePassword, passwordInput, eyeIcon);

  setEye(
    document.getElementById("toggleNewPassword"),
    document.getElementById("newPassword"),
    document.getElementById("newPasswordEyeIcon")
  );

  setEye(
    document.getElementById("toggleConfirmPassword"),
    document.getElementById("confirmPassword"),
    document.getElementById("confirmPasswordEyeIcon")
  );


  // Show temporary-password prompt
  function showPasswordPrompt() {

    if (!modal) {
      return redirectByRole();
    }

    promptStep.hidden = false;
    changeForm.hidden = true;
    modal.hidden = false;

    startChangeButton?.focus();

  }


  // User chooses Yes, change password
  startChangeButton?.addEventListener("click", () => {

    promptStep.hidden = true;
    changeForm.hidden = false;

    changeError.textContent = "";

    document.getElementById("newPassword").focus();

  });


  // User chooses Not now
  skipChangeButton?.addEventListener("click", () => {

    // Pending flag is not cleared.
    // The prompt will appear on the next fresh login.

    redirectByRole();

  });


  // Return to first prompt step
  backButton?.addEventListener("click", () => {

    changeForm.reset();

    changeError.textContent = "";

    changeForm.hidden = true;
    promptStep.hidden = false;

    startChangeButton?.focus();

  });


  // =====================================
  // LOGIN FORM SUBMIT
  // =====================================

  form?.addEventListener("submit", async (event) => {

    event.preventDefault();

    error.textContent = "";

    const submitButton = form.querySelector(
      'button[type="submit"]'
    );

    const data = Object.fromEntries(
      new FormData(form).entries()
    );

    try {

      if (submitButton) {

        submitButton.disabled = true;
        submitButton.style.opacity = "0.7";
        submitButton.style.cursor = "wait";

      }

      const response = await fetch("/api/auth/login", {

        method: "POST",

        headers: {
          "Content-Type": "application/json"
        },

        credentials: "same-origin",

        body: JSON.stringify(data)

      });


      let body;

      try {

        body = await response.json();

      } catch {

        throw new Error(
          "The server returned an invalid response. Please try again."
        );

      }


      if (!response.ok) {

        throw new Error(
          body.error || "Login failed."
        );

      }


      if (!body.user || !body.user.role) {

        throw new Error(
          "Login response is missing user details."
        );

      }


      loggedInUser = body.user;


      // Check if admin-created temporary password is pending
      if (body.passwordChangePending === true) {

        showPasswordPrompt();

        return;

      }


      redirectByRole();


    } catch (err) {

      error.textContent =
        err.message || "Unable to sign in. Please try again.";

    } finally {

      if (submitButton) {

        submitButton.disabled = false;
        submitButton.style.opacity = "1";
        submitButton.style.cursor = "pointer";

      }

    }

  });



  // =====================================
  // CHANGE PASSWORD FORM SUBMIT
  // =====================================

  changeForm?.addEventListener("submit", async (event) => {

    event.preventDefault();

    changeError.textContent = "";

    const newPassword = document.getElementById(
      "newPassword"
    ).value;

    const confirmPassword = document.getElementById(
      "confirmPassword"
    ).value;


    if (new TextEncoder().encode(newPassword).length > 72) {

      changeError.textContent =
        "Password is too long. Use up to 72 UTF-8 bytes.";

      return;

    }


    if (newPassword !== confirmPassword) {

      changeError.textContent =
        "New password and confirmation do not match.";

      return;

    }


    if (saveButton) {

      saveButton.disabled = true;
      saveButton.textContent = "Saving...";

    }


    try {

      const response = await fetch(
        "/api/auth/change-password",
        {

          method: "POST",

          headers: {
            "Content-Type": "application/json"
          },

          credentials: "same-origin",

          body: JSON.stringify({
            newPassword,
            confirmPassword
          })

        }
      );


      let body;

      try {

        body = await response.json();

      } catch {

        throw new Error(
          "The server returned an invalid response."
        );

      }


      if (!response.ok) {

        throw new Error(
          body.error || "Could not change password."
        );

      }


      changeError.classList.remove("error");
      changeError.classList.add("password-change-success");

      changeError.textContent =
        body.message || "Password changed successfully.";


      // Prompt cleared by server. Redirect to correct dashboard.
      window.location.href =
        loggedInUser?.role === "admin"
          ? "/admin.html"
          : "/dashboard.html";


    } catch (err) {

      changeError.textContent =
        err.message || "Could not change password.";

    } finally {

      if (saveButton) {

        saveButton.disabled = false;
        saveButton.textContent = "Save new password";

      }

    }

  });

});