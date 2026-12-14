# Cybersoft Shield 4.10.0

## Proper app logo

Both desktop apps now show the shield logo correctly:

- The window and taskbar icon uses the multi-size `.ico` on Windows instead of a 1536 px image squeezed by the window manager.
- The VA sidebar shows the real logo mark instead of the "CS" text placeholder.
- On other platforms the logo is scaled down before it is used as the window icon.

## Full desktop menu bar

The VA app now has a working menu bar, not just an Exit entry:

- **File:** New session, Open report, Save report as JSON, Save report bundle (ZIP), Preferences, Exit.
- **Edit:** Copy, Paste, Find, Select all details.
- **View:** Toggle light/dark theme, Full screen, Clear current results.
- **Help:** License activation, Check for updates, Keyboard shortcuts, Documentation, About.

Open report loads any saved JSON report back into the results table. Find searches the visible details or the result list and highlights matches. Copy and paste follow the focused field, so normal text editing still works.

## Preferences

A Preferences dialog stores the theme, the server URL used for updates and licensing, and whether to ask before exiting. Settings live in the user profile and are applied at the next start.

## Shortcuts

Ctrl+N new session, Ctrl+O open report, Ctrl+S save JSON, Ctrl+F find, Ctrl+T theme, Ctrl+, preferences, Ctrl+Q exit, F11 full screen.

## Limits

- Open report reads JSON reports only; HTML and PDF exports are for reading, not re-import.
- Find highlights matches in the details pane, not inside the exported files.
