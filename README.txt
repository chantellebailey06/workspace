Chantelle's Workspace - Surgeon Education
=========================================

FILES
  index.html, styles.css, app.js   the site
  stryker-logo.png, runner.png     images
  starter-data.json                today's starter items (load with + New > Restore backup)

PASSCODE LOCK (built in)
  The first time you open the site you set a passcode. Everything the workspace saves
  on that device (items and uploaded files) is encrypted with it.
  - It locks when you click Lock, when you reload, and after 30 minutes idle.
  - There is NO reset. If you forget the passcode, that device's data can't be recovered.
    Use + New > Back up data regularly. Backup files are NOT encrypted: store them safely.
  - Each device/browser has its own data and its own passcode.

LOGIN IN FRONT OF THE SITE (Cloudflare, free for up to 50 users)
  This stops anyone else from even loading the page. Visitors enter their email,
  get a 6-digit code, and only emails you approve are let in.

  1. Create a free account at dash.cloudflare.com.
  2. Workers & Pages > Create > Pages > "Upload assets" (direct upload).
     Name the project, drag in all the files above, Deploy.
     You get an address like https://your-project.pages.dev
  3. In the project: Settings > "Enable access policy" (Access).
     This creates a Cloudflare Access application for the site.
  4. Go to Zero Trust (one.dash.cloudflare.com). If asked, pick a team name and the Free plan.
     Settings > Authentication > Login methods: make sure "One-time PIN" is added.
  5. Access > Applications > open the app for your Pages site > Policies:
     Action "Allow", Include "Emails" = your email address. Save.
     Make sure the policy covers your main pages.dev address, not only preview links.
  6. Open the site in a private window: you should see the Cloudflare sign-in,
     enter your email, then the code from your inbox.

  Cloudflare's menus move around; if a step looks different, search their docs for
  "Cloudflare Pages Access policy" and "One-time PIN".

WIX
  Add a button/menu link on your Wix site to the pages.dev address (opens in its own tab).
  Embedding it inside a Wix page can stop the browser saving data, especially on iPhone.
