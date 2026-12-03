"use strict";

document.addEventListener("DOMContentLoaded", () => {

  const form = document.getElementById("loginForm");

  const passwordInput = document.getElementById("password");

  const togglePassword = document.getElementById("togglePassword");

  const eyeIcon = document.getElementById("eyeIcon");

  const error = document.getElementById("loginError");


  // =====================================
  // PASSWORD SHOW / HIDE
  // =====================================

  if (passwordInput && togglePassword && eyeIcon) {

    togglePassword.addEventListener("click", () => {

      const shouldShowPassword =
        passwordInput.type === "password";

      passwordInput.type =
        shouldShowPassword ? "text" : "password";


      // Update accessibility attributes
      togglePassword.setAttribute(
        "aria-label",
        shouldShowPassword ? "Hide password" : "Show password"
      );

      togglePassword.setAttribute(
        "title",
        shouldShowPassword ? "Hide password" : "Show password"
      );

      togglePassword.setAttribute(
        "aria-pressed",
        String(shouldShowPassword)
      );


      // Change eye icon
      eyeIcon.innerHTML = shouldShowPassword

        // Eye OFF icon
        ? `
          <path d="M3 3l18 18"></path>

          <path d="M10.6 10.6a2 2 0 0 0 2.8 2.8"></path>

          <path d="M9.9 5.1A10.9 10.9 0 0 1 12 5c5 0 9.3 3.1 11 7a11 11 0 0 1-3.2 4.1"></path>

          <path d="M6.2 6.2A11.5 11.5 0 0 0 1 12c1.7 3.9 6 7 11 7 1.3 0 2.5-.2 3.6-.6"></path>
        `

        // Normal eye icon
        : `
          <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"></path>

          <circle cx="12" cy="12" r="3"></circle>
        `;

    });

  }


  // =====================================
  // LOGIN FORM SUBMIT
  // =====================================

  if (form) {

    form.addEventListener("submit", async (event) => {

      event.preventDefault();

      if (error) {
        error.textContent = "";
      }

      const submitButton =
        form.querySelector('button[type="submit"]');

      const formData = new FormData(form);

      const data = Object.fromEntries(formData.entries());


      try {

        // Disable submit button during login
        if (submitButton) {
          submitButton.disabled = true;
          submitButton.style.opacity = "0.7";
          submitButton.style.cursor = "wait";
        }


        // API request
        const response = await fetch("/api/auth/login", {

          method: "POST",

          headers: {
            "Content-Type": "application/json"
          },

          body: JSON.stringify(data)

        });


        // Parse server response
        let body;

        try {
          body = await response.json();

        } catch {
          throw new Error(
            "The server returned an invalid response. Please try again."
          );
        }


        // Check login error
        if (!response.ok) {

          throw new Error(
            body.error || "Login failed."
          );

        }


        // Verify user role
        if (!body.user || !body.user.role) {

          throw new Error(
            "Login succeeded, but the server response is missing the user role."
          );

        }


        // Redirect according to role
        window.location.href =
          body.user.role === "admin"
            ? "/admin.html"
            : "/dashboard.html";


      } catch (err) {

        if (error) {

          error.textContent =
            err.message || "Unable to sign in. Please try again.";

        }

      } finally {

        // Enable button again
        if (submitButton) {

          submitButton.disabled = false;

          submitButton.style.opacity = "1";

          submitButton.style.cursor = "pointer";

        }

      }

    });

  }

});