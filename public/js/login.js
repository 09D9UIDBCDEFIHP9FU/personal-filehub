const form = document.getElementById("loginForm");
form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const error = document.getElementById("loginError");
  error.textContent = "";
  const data = Object.fromEntries(new FormData(form));
  try {
    const res = await fetch("/api/auth/login", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(data) });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || "Login failed.");
    location.href = body.user.role === "admin" ? "/admin.html" : "/dashboard.html";
  } catch (err) { error.textContent = err.message; }
});
