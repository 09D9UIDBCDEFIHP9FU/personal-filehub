# Personal FileHub Portal

Private, invitation-only portal. Frontend is plain HTML/CSS/Vanilla JS. Backend is Node.js/Express and stores account metadata in SQLite. Files are uploaded to Google Drive into a per-user folder.

## 1. Requirements
- Node.js 22+
- Google Cloud project with Google Drive API enabled
- OAuth 2.0 Web application credentials for the Google account that owns the destination Drive folder

## 2. Install
```bash
npm install
cp .env.example .env
```
Edit `.env`:
- Set a long random `SESSION_SECRET`
- Set `ADMIN_EMAIL` and a strong `ADMIN_PASSWORD` (minimum 10 chars)
- Set Google OAuth values (steps below)
- Optionally set `GOOGLE_DRIVE_ROOT_FOLDER_ID` to the existing Drive folder ID

## 3. Google Drive OAuth setup
1. Open Google Cloud Console and create/select a project.
2. Enable **Google Drive API**.
3. Configure OAuth consent screen. For personal use, add your Google account as a test user if the app is in Testing.
4. Create OAuth Client ID → Web application.
5. Add authorized redirect URI exactly: `http://localhost:3000/auth/google/callback`.
6. Put Client ID, Client Secret and redirect URI into `.env`.
7. Start the app: `npm start`.
8. Sign in as the Admin, then visit `http://localhost:3000/auth/google` in the same browser.
9. Approve Drive access. Copy the refresh token printed in the server terminal into `.env` as `GOOGLE_REFRESH_TOKEN`.
10. Restart the app.

Keep OAuth client secret, refresh token, session secret and `.env` private. Never put them in frontend JavaScript or share the editable Drive link publicly.

## 4. Run
```bash
npm start
```
Open http://localhost:3000

The first admin account is created automatically on first run using `ADMIN_EMAIL` and `ADMIN_PASSWORD`. User creation is Admin-only. Creating a user creates a Google Drive folder named after their email under the optional root folder. The admin shares the temporary password privately.

## Notes / limitations
- This is a starter MVP. Before exposing it to the public internet, deploy behind HTTPS, set `NODE_ENV=production`, use a strong unique session secret, and review rate limits, backups, and security.
- The app stores uploaded files in memory while transferring to Drive; keep file size limits realistic for your server. For very large videos, use resumable uploads / streaming.
- The Google Drive API upload needs OAuth scope `drive`. If the app is in OAuth Testing mode, refresh tokens may expire after 7 days.
- The Google Drive folder itself is not shared with invited users by this app; users upload through the portal. Admin retains Drive ownership.
- Deleting a portal user does not delete their Google Drive folder/files.
- No self-registration route exists.
