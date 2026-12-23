EASY REMOTE ACCESS v3.9.5 — DEPLOYMENT

1. Upload the contents of this cloudflare/ folder to the ROOT of your existing Cloudflare Pages project:
   https://easy-remote-access.pages.dev/
2. Replace the existing extension files with the contents of extension/ and reload it at chrome://extensions.
3. IMPORTANT: Run cloudflare/supabase-migration.sql in the Supabase SQL Editor after deploying these files. This migration adds multi-group device associations and repairs group creation/account deletion. Back up your database first.

Fixes in this build:
- Prevents repeated extension device-info messages from rebuilding the Groups dashboard while menus are open.
- Settings menus close only on a real outside click; menu controls and touch interactions are not treated as outside clicks.
- On the sign-in / Groups landing screen, hides the duplicate global gear and places the page settings gear at the far right of the Groups header row. The settings panel opens beneath that right-aligned gear.
- Connection viewer explicitly exits organization fullscreen mode and hides the group panel before displaying remote video.
- View switching now hides the previous view, including a previously active connection stage.

Validation performed: inline website JavaScript syntax, extension JavaScript syntax, extension manifest JSON, and ZIP integrity.

A live Supabase deployment and a real two-device connection test have not been performed. WebRTC behavior still needs to be verified on two devices and networks.


Version 3.9.9: run the NEW final SQL section in supabase-migration.sql to enable admin-generated join links. Deploy the cloudflare folder and reload the extension from the extension folder. Admins can use Copy join link in a group dashboard. Links expire after 30 days.

Legal pages added: /privacy and /terms. Deploy the entire cloudflare/ folder so privacy.html, terms.html, and _redirects are included.


Multi-group and account deletion update: run the full cloudflare/supabase-migration.sql file in Supabase SQL Editor, then deploy the updated cloudflare/ folder to Cloudflare Pages. Existing single-group device assignments are copied into organization_devices automatically by the migration.


ADMIN SPY CONNECT (v3.9.6)
- Deploy the updated cloudflare/ folder and replace/reload the extension from extension/.
- Run the FULL updated cloudflare/supabase-migration.sql file in Supabase SQL Editor. Back up the database first.
- Admins can request Spy Connect from a member device card. The device owner must approve in the extension popup.
- Approval is separate from regular group-admin connection access. Spy Connect is view-only, per group and device, and can be revoked in the extension popup.
- When a session is active, the device displays an active-session notice, a toolbar badge, and a Chrome debugging indicator. The pinned Spy Connect tab also shows status. The owner can stop a session or revoke access.
- PeerJS is bundled locally in the extension (MV3 does not load remote JavaScript in extension pages). The website uses the PeerJS CDN for the admin viewer. PeerJS Cloud is used for signaling; media is sent peer-to-peer when the network permits.
- This feature has not yet been tested end-to-end on two separate devices. Verify the migration, extension approval prompt, start/stop, and revoke behavior before relying on it in an office environment.
