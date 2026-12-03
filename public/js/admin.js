async function api(url, options={}) {
  const res = await fetch(url, { ...options, headers: { "Content-Type":"application/json", ...(options.headers||{}) } });
  const data = await res.json();
  if (res.status === 401) location.href = "/";
  if (!res.ok) throw new Error(data.error || "Request failed.");
  return data;
}
async function init() {
  const {user} = await api("/api/auth/me");
  if (!user) return location.href = "/";
  if (user.role !== "admin") return location.href = "/dashboard.html";
  document.getElementById("adminName").textContent = user.name;
  loadUsers();
}
async function loadUsers() {
  const tbody = document.getElementById("usersTable");
  try {
    const {users} = await api("/api/admin/users");
    document.getElementById("userCount").textContent = users.length;
    tbody.innerHTML = users.length ? users.map(u => `<tr><td><strong>${escapeHtml(u.name)}</strong></td><td>${escapeHtml(u.email)}</td><td><span class="status ${u.active?'':'off'}">${u.active?'Active':'Disabled'}</span></td><td>${new Date(u.createdAt).toLocaleDateString()}</td><td><button class="action" data-toggle="${u.id}" data-active="${u.active}">${u.active?'Disable':'Enable'}</button><button class="action" data-delete="${u.id}">Delete</button></td></tr>`).join("") : `<tr><td colspan="5" class="empty">No invited users yet.</td></tr>`;
  } catch(e) { tbody.innerHTML = `<tr><td colspan="5" class="empty">${escapeHtml(e.message)}</td></tr>`; }
}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
document.getElementById("inviteForm").addEventListener("submit", async e => {
  e.preventDefault(); const msg=document.getElementById("inviteMessage"); msg.textContent="Creating account and Drive folder…";
  const data=Object.fromEntries(new FormData(e.target));
  try { const result=await api("/api/admin/users",{method:"POST",body:JSON.stringify(data)}); msg.textContent=result.message+" Share the temporary password with the user securely."; e.target.reset(); loadUsers(); }
  catch(err){msg.textContent=err.message;msg.style.color="#bd4a4a";}
});
document.getElementById("usersTable").addEventListener("click", async e => {
  const t=e.target.closest("[data-toggle]"), d=e.target.closest("[data-delete]");
  try {
    if(t){await api(`/api/admin/users/${t.dataset.toggle}/status`,{method:"PATCH",body:JSON.stringify({active:t.dataset.active!=="true"})});}
    if(d && confirm("Delete this account from the portal? Existing Drive files are not deleted.")){await api(`/api/admin/users/${d.dataset.delete}`,{method:"DELETE"});}
    loadUsers();
  } catch(err){alert(err.message);}
});
document.getElementById("refreshUsers").onclick=loadUsers;
document.getElementById("logoutBtn").onclick=async()=>{await fetch("/api/auth/logout",{method:"POST"});location.href="/";};
init();
