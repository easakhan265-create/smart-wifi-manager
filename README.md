# Smart WiFi Manager — Android app

This is a thin wrapper. The app only contains a small launcher screen (`www/index.html`).
After you enter your panel address once, it opens the panel from your laptop/Raspberry Pi.

**So the app always shows the latest `static/index.html` from the panel.
Change that file, restart/refresh, and the app updates by itself. No new APK is needed.**

## Build the APK (free, on GitHub)
1. Put this whole project in a GitHub repository (the `.github` folder must be at the repository root).
2. Open the repository > **Actions** > **Build Android APK** > **Run workflow** (it also runs when `android-app/` changes).
3. When it finishes (about 5 minutes) open the run and download the **smart-wifi-manager-apk** artifact. Unzip it and install `app-debug.apk` on the phone
   (allow "Install unknown apps" for your browser/file manager).

## First start
Enter the panel address:
- At home: `http://<laptop IP>:5000` (for example `http://192.168.1.5:5000`)
- From anywhere: your https tunnel link (Cloudflare Tunnel, with `REMOTE_ACCESS=1`)

If the panel cannot be reached, the launcher shows the address screen again so you can fix it. This also covers a changed tunnel link.

## When do you need a new APK?
Only if you change the app name, icon, package id or native settings (`capacitor.config.json`, `www/index.html`).
Changing the panel (`static/index.html`, Python files) never needs a new APK.

## Notes
- The APK is a *debug* build: perfect for your own phones. For Play Store you need a signed release build.
- To change the icon, replace `android-app/icon.png` (a square PNG, 512x512 or larger).
- Android only. On iPhone use the browser's "Add to Home Screen" (PWA).
